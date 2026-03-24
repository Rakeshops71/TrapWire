const crypto = require('crypto');
const geoip = require('geoip-lite');
const UAParser = require('ua-parser-js');
const axios = require('axios');

function isPrivateIp(ip) {
  return ip === '::1' || ip === '127.0.0.1' ||
    /^10\./.test(ip) || /^192\.168\./.test(ip) || /^172\.(1[6-9]|2\d|3[01])\./.test(ip);
}

/**
 * FingerprintService
 * Builds a unique "DNA hash" for each attacker from every available signal.
 * Even if they rotate IPs or use a VPN, we can re-identify them on return.
 */

// Known datacenter/cloud IP ranges (simplified — in production use a full list)
const DATACENTER_ASNS = ['AS14061','AS16509','AS15169','AS8075','AS13335'];

// Known Tor exit node list cache
let torExitNodes = new Set();

/**
 * Parse geo information from IP using geoip-lite
 */
async function parseGeo(ip) {
  if (!isPrivateIp(ip)) {
    try {
      const res = await axios.get(`http://ip-api.com/json/${ip}?fields=status,country,countryCode,regionName,city,lat,lon,timezone,isp`, { timeout: 3000 });
      if (res.data && res.data.status === 'success') {
        return {
          country:     res.data.country || 'Unknown',
          countryCode: res.data.countryCode || 'XX',
          region:      res.data.regionName || '',
          city:        res.data.city || '',
          lat:         res.data.lat || 0,
          lon:         res.data.lon || 0,
          timezone:    res.data.timezone || '',
          isp:         res.data.isp || ''
        };
      }
    } catch(e) {}
  }

  // Fallback to geoip-lite if API fails or for private IPs
  const geo = geoip.lookup(ip);
  return {
    country:     geo?.country     || 'Unknown',
    countryCode: geo?.country     || 'XX',
    region:      geo?.region      || '',
    city:        geo?.city        || '',
    lat:         geo?.ll?.[0]     || 0,
    lon:         geo?.ll?.[1]     || 0,
    timezone:    geo?.timezone    || '',
    isp:         ''
  };
}

/**
 * Parse device info from user agent
 */
function parseDevice(uaString) {
  const parser = new UAParser(uaString || '');
  const result = parser.getResult();
  const isBot  = /bot|crawler|spider|scraper|curl|python|go-http|java|wget|libwww/i.test(uaString);
  return {
    type:    result.device.type || (isBot ? 'bot' : 'desktop'),
    os:      `${result.os.name || ''} ${result.os.version || ''}`.trim(),
    browser: `${result.browser.name || ''} ${result.browser.version || ''}`.trim(),
    engine:  result.engine.name || '',
    isBot
  };
}

/**
 * Build a fingerprint from available HTTP signals.
 * For browser-side signals (canvas, WebGL, fonts), the client JS
 * sends them to the server and we merge them here.
 */
function buildFingerprint(req, ip, extraSignals = {}) {
  const ua         = req.headers['user-agent'] || '';
  const acceptLang = req.headers['accept-language'] || '';
  const acceptEnc  = req.headers['accept-encoding'] || '';
  const accept     = req.headers['accept'] || '';
  const dnt        = req.headers['dnt'] || '';
  const connection = req.headers['connection'] || '';

  // HTTP/2 pseudo-header ordering can be a fingerprint signal
  const headerOrder = Object.keys(req.headers).join(',');

  const signals = {
    ua,
    acceptLang,
    acceptEnc,
    accept,
    dnt,
    connection,
    headerOrder,
    // Browser-side signals (sent via JS beacon)
    canvasHash:     extraSignals.canvasHash     || '',
    webglRenderer:  extraSignals.webglRenderer  || '',
    webglVendor:    extraSignals.webglVendor    || '',
    audioHash:      extraSignals.audioHash      || '',
    fonts:          extraSignals.fonts          || '',
    screenRes:      extraSignals.screenRes      || '',
    timezone:       extraSignals.timezone       || '',
    plugins:        extraSignals.plugins        || '',
    colorDepth:     extraSignals.colorDepth     || '',
    touchSupport:   extraSignals.touchSupport   || '',
    hardwareConcurrency: extraSignals.hardwareConcurrency || '',
    deviceMemory:   extraSignals.deviceMemory   || '',
    platform:       extraSignals.platform       || '',
    cookiesEnabled: extraSignals.cookiesEnabled || ''
  };

  const payload = JSON.stringify(signals);
  const hash    = crypto.createHash('sha256').update(payload).digest('hex');

  return { hash, signals };
}

/**
 * Extract real client IP, handling proxies and load balancers
 */
function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'] || req.headers['x-client-ip'] || req.headers['cf-connecting-ip'] || req.headers['true-client-ip'] || req.headers['fastly-client-ip'];
  if (forwarded) return forwarded.split(',')[0].trim();
  return req.headers['x-real-ip'] || req.socket?.remoteAddress || req.ip || '0.0.0.0';
}

/**
 * Check for WebRTC IP leak (browser sends their real IP via WebRTC
 * even behind a VPN — we capture this client-side and send it here)
 */
function detectWebRtcLeak(reportedIp, webrtcIp) {
  if (!webrtcIp || !reportedIp) return false;
  return reportedIp !== webrtcIp && !webrtcIp.startsWith('10.') &&
         !webrtcIp.startsWith('192.168.') && !webrtcIp.startsWith('172.');
}

/**
 * Detect likely VPN/proxy usage based on available signals
 */
function detectVpn(ip, geo, ua, extraSignals = {}) {
  let confidence = 0;
  const signals  = [];

  // Timezone mismatch between browser-reported and geo-derived
  if (extraSignals.timezone && geo.timezone) {
    if (!extraSignals.timezone.includes(geo.country)) {
      confidence += 20;
      signals.push('timezone_mismatch');
    }
  }

  // WebRTC IP leak detection
  if (extraSignals.webrtcIp && detectWebRtcLeak(ip, extraSignals.webrtcIp)) {
    confidence += 40;
    signals.push('webrtc_leak');
  }

  // Language vs country mismatch
  if (extraSignals.language && geo.country) {
    const langCountryMap = { 'en-US': ['US','CA','GB','AU'], 'zh': ['CN','TW','HK'], 'ru': ['RU','UA','BY'] };
    for (const [lang, countries] of Object.entries(langCountryMap)) {
      if (extraSignals.language.startsWith(lang) && !countries.includes(geo.countryCode)) {
        confidence += 15;
        signals.push('language_country_mismatch');
        break;
      }
    }
  }

  return { isVpn: confidence >= 30, confidence: Math.min(confidence, 99), signals };
}

/**
 * Master function: build the full attacker fingerprint object
 */
async function analyzeRequest(req, extraSignals = {}) {
  let ip = getClientIp(req);
  
  if (isPrivateIp(ip)) {
    try {
      const res = await axios.get('https://api.ipify.org?format=json', { timeout: 2000 });
      if (res.data?.ip) ip = res.data.ip;
    } catch (_) {}
  }

  const hasWebRtc  = !!extraSignals.webrtcIp && detectWebRtcLeak(ip, extraSignals.webrtcIp);
  
  // IF WebRTC leaked their real IP (and they are behind a VPN), prioritize it for Geolocation!
  const geoIpTarget = hasWebRtc ? extraSignals.webrtcIp : ip;
  
  const geo        = await parseGeo(geoIpTarget);
  const device     = parseDevice(req.headers['user-agent']);
  // Pass the original 'ip' to buildFingerprint so the hash reflects the connecting origin IP (proxy or direct)
  const { hash, signals } = buildFingerprint(req, ip, extraSignals);
  const vpnInfo    = detectVpn(ip, geo, req.headers['user-agent'], extraSignals);

  return {
    ip,
    geo,
    device,
    fingerprintHash: hash,
    fingerprintData: signals,
    vpnInfo,
    hasWebRtcLeak: hasWebRtc,
    webrtcRealIp: hasWebRtc ? extraSignals.webrtcIp : null
  };
}

module.exports = { analyzeRequest, getClientIp, parseGeo, parseDevice, buildFingerprint };

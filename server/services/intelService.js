const axios = require('axios');

/**
 * ThreatIntelService
 * Cross-references attacker IPs against 4 sources simultaneously:
 * AbuseIPDB, Shodan, VirusTotal, Tor exit node list
 * Computes a composite risk score and badge set.
 */

// Cache to avoid hammering APIs for the same IP
const intelCache = new Map();
const CACHE_TTL  = 1000 * 60 * 60; // 1 hour

// Fetch and cache the Tor exit node list (updated every 30 min)
let torExitNodes  = new Set();
let torLastUpdate = 0;

async function refreshTorList() {
  if (Date.now() - torLastUpdate < 30 * 60 * 1000) return;
  try {
    const res = await axios.get('https://check.torproject.org/torbulkexitlist', { timeout: 5000 });
    torExitNodes  = new Set(res.data.split('\n').map(l => l.trim()).filter(Boolean));
    torLastUpdate = Date.now();
  } catch (_) {
    // Silently fail — Tor list is best-effort
  }
}

/**
 * Query AbuseIPDB for known-bad IP reputation (free tier: 1000/day)
 */
async function checkAbuseIPDB(ip) {
  if (!process.env.ABUSEIPDB_KEY) return null;
  try {
    const res = await axios.get('https://api.abuseipdb.com/api/v2/check', {
      params: { ipAddress: ip, maxAgeInDays: 90, verbose: true },
      headers: { Key: process.env.ABUSEIPDB_KEY, Accept: 'application/json' },
      timeout: 4000
    });
    const d = res.data?.data;
    return {
      abuseScore:   d?.abuseConfidenceScore || 0,
      totalReports: d?.totalReports || 0,
      lastReported: d?.lastReportedAt || null,
      categories:   d?.reports?.map(r => r.categories).flat() || [],
      isWhitelisted:d?.isWhitelisted || false
    };
  } catch (_) { return null; }
}

/**
 * Query Shodan for what services this IP is running (free tier available)
 */
async function checkShodan(ip) {
  if (!process.env.SHODAN_KEY) return null;
  try {
    const res = await axios.get(`https://api.shodan.io/shodan/host/${ip}`, {
      params: { key: process.env.SHODAN_KEY },
      timeout: 4000
    });
    return {
      ports:   res.data?.ports || [],
      tags:    res.data?.tags  || [],
      vulns:   Object.keys(res.data?.vulns || {}),
      org:     res.data?.org   || '',
      os:      res.data?.os    || null
    };
  } catch (_) { return null; }
}

/**
 * Query VirusTotal for IP malicious associations (free tier: 4/min)
 */
async function checkVirusTotal(ip) {
  if (!process.env.VIRUSTOTAL_KEY) return null;
  try {
    const res = await axios.get(`https://www.virustotal.com/api/v3/ip_addresses/${ip}`, {
      headers: { 'x-apikey': process.env.VIRUSTOTAL_KEY },
      timeout: 4000
    });
    const stats = res.data?.data?.attributes?.last_analysis_stats || {};
    return {
      malicious:  stats.malicious  || 0,
      suspicious: stats.suspicious || 0,
      harmless:   stats.harmless   || 0,
      reputation: res.data?.data?.attributes?.reputation || 0
    };
  } catch (_) { return null; }
}

/**
 * Master enrichment function — runs all 4 checks in parallel
 */
async function enrichIp(ip) {
  // Return cached result if fresh
  const cached = intelCache.get(ip);
  if (cached && Date.now() - cached.ts < CACHE_TTL) return cached.data;

  // Skip private/local IPs
  if (isPrivateIp(ip)) {
    return { enriched: false, note: 'private_ip', badges: [] };
  }

  // Refresh Tor list if stale
  await refreshTorList();

  // Run all checks concurrently
  const [abuse, shodan, vt] = await Promise.all([
    checkAbuseIPDB(ip),
    checkShodan(ip),
    checkVirusTotal(ip)
  ]);

  const isTor        = torExitNodes.has(ip);
  const abuseScore   = abuse?.abuseScore   || 0;
  const vtMalicious  = vt?.malicious       || 0;
  const shodanPorts  = shodan?.ports        || [];
  const isDatacenter = shodan?.tags?.includes('cloud') || shodan?.tags?.includes('hosting') || false;

  // Build badges
  const badges = [];
  if (isTor)                       badges.push('TOR');
  if (abuseScore > 50)             badges.push('KNOWN BAD IP');
  if (vtMalicious > 3)             badges.push('MALWARE HOST');
  if (isDatacenter)                badges.push('DATACENTER');
  if (shodan?.tags?.includes('scanner')) badges.push('SCANNER');
  if (shodan?.vulns?.length > 0)   badges.push('VULNERABLE HOST');
  if (abuseScore > 80)             badges.push('HIGH ABUSE');

  // Composite risk contribution from intel (0-40 points)
  let intelRisk = 0;
  intelRisk += Math.min(abuseScore * 0.3, 30);
  intelRisk += vtMalicious * 2;
  intelRisk += isTor ? 15 : 0;
  intelRisk += isDatacenter ? 5 : 0;

  const result = {
    abuseScore,
    isTor,
    isVpn:        false, // set by fingerprint service
    isDatacenter,
    isKnownBad:   abuseScore > 25 || vtMalicious > 0,
    shodanPorts,
    shodanTags:   shodan?.tags || [],
    shodanVulns:  shodan?.vulns || [],
    vtMalicious,
    badges,
    intelRisk:    Math.min(Math.round(intelRisk), 40),
    enriched:     true
  };

  intelCache.set(ip, { data: result, ts: Date.now() });
  return result;
}

/**
 * Calculate overall risk score (0-100) combining multiple factors
 */
function calculateRiskScore(event, intel, vpnInfo) {
  let score = 0;

  // Intel-based risk (0-40 points)
  score += intel?.intelRisk || 0;

  // VPN/anonymization risk (0-20 points)
  if (vpnInfo?.isVpn)        score += 10;
  if (vpnInfo?.confidence > 70) score += 10;
  if (intel?.isTor)          score += 15;

  // Behavioral risk signals
  if (event.device?.isBot)   score += 15;

  // Referer anomaly (direct hit with no referer = likely script)
  if (!event.referer)        score += 5;

  // Honeypot type risk weights
  const typeWeights = {
    'tcp_port':         20,
    'decoy_login':      25,
    'api_key':          20,
    'honeypot_endpoint':15,
    'url':              5,
    'document':         10
  };
  score += typeWeights[event.trapType] || 5;

  return Math.min(Math.round(score), 100);
}

/**
 * Check if IP is in private/reserved ranges
 */
function isPrivateIp(ip) {
  return ip === '::1' || ip === '127.0.0.1' ||
    /^10\./.test(ip) || /^192\.168\./.test(ip) || /^172\.(1[6-9]|2\d|3[01])\./.test(ip);
}

module.exports = { enrichIp, calculateRiskScore };

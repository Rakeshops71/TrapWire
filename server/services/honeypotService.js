const net = require('net');
const Event = require('../models/Event');
const Trap  = require('../models/Trap');
const { analyzeRequest, getClientIp } = require('./fingerprintService');
const { enrichIp, calculateRiskScore } = require('./intelService');

/**
 * TCP Honeypot Service
 * Opens fake TCP ports mimicking real services (SSH, FTP, MySQL, HTTP).
 * Logs every connection attempt, every byte sent, every credential tried.
 * Attackers have NO idea they are being recorded.
 */

// Service banners — fake but realistic
const BANNERS = {
  22:   'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n',
  21:   '220 FTP server ready\r\n',
  3306: '\x4a\x00\x00\x00\x0a\x38\x2e\x30\x2e\x32\x36\x00', // MySQL handshake
  8080: 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n\r\n<html>Internal Panel</html>',
  5432: 'R\x00\x00\x00\x08\x00\x00\x00\x00', // PostgreSQL
  6379: '+PONG\r\n',  // Redis
  27017:'+OK\r\n'     // MongoDB-ish
};

// Human-readable service names
const SERVICE_NAMES = {
  22: 'SSH', 21: 'FTP', 3306: 'MySQL', 8080: 'HTTP',
  5432: 'PostgreSQL', 6379: 'Redis', 27017: 'MongoDB'
};

const activeServers = [];

/**
 * Start all configured honeypot TCP ports
 */
function initHoneypotPorts(io) {
  const ports = (process.env.HONEYPOT_PORTS || '2222,2121,3307,8080')
    .split(',')
    .map(p => parseInt(p.trim()))
    .filter(p => !isNaN(p) && p > 1024);

  for (const port of ports) {
    startHoneypotPort(port, io);
  }
  console.log(`TCP Honeypots active on ports: ${ports.join(', ')}`);
}

function startHoneypotPort(port, io) {
  // Map our fake ports to real service ports for banner selection
  const servicePort = { 2222: 22, 2121: 21, 3307: 3306 }[port] || port;
  const banner      = BANNERS[servicePort] || `Service ready on port ${port}\r\n`;
  const serviceName = SERVICE_NAMES[servicePort] || `PORT_${port}`;

  const server = net.createServer((socket) => {
    const attackerIp = socket.remoteAddress?.replace('::ffff:', '') || '0.0.0.0';
    const dataChunks = [];
    let sessionTimeout;

    // Send fake banner immediately
    socket.write(banner);

    // Capture everything the attacker sends
    socket.on('data', (chunk) => {
      dataChunks.push(chunk.toString('utf8').replace(/\0/g, ''));

      // Keep session alive max 30 seconds — gather as much intel as possible
      clearTimeout(sessionTimeout);
      sessionTimeout = setTimeout(() => socket.destroy(), 30000);

      // For SSH: respond with auth-required to keep them engaged
      if (servicePort === 22 && dataChunks.length === 1) {
        socket.write('Password: ');
      }
    });

    socket.on('close', async () => {
      clearTimeout(sessionTimeout);
      const rawData = dataChunks.join('').substring(0, 2000);
      await logTcpEvent({ ip: attackerIp, port, servicePort, serviceName, rawData, io });
    });

    socket.on('error', () => {}); // silently handle resets
  });

  server.listen(port, '0.0.0.0', () => {
    console.log(`  → Honeypot ${serviceName} listening on :${port}`);
  });

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      console.warn(`  ⚠ Port ${port} already in use — skipping honeypot`);
    }
  });

  activeServers.push(server);
}

/**
 * Log a TCP honeypot connection as a security event
 */
async function logTcpEvent({ ip, port, servicePort, serviceName, rawData, io }) {
  try {
    // Find or create the TCP trap record for this port
    let trap = await Trap.findOne({ type: 'tcp_port', 'decoyConfig.template': `port_${port}` });
    if (!trap) {
      trap = await Trap.create({
        token:       `tcp-${port}-auto`,
        name:        `TCP Honeypot :${port} (${serviceName})`,
        type:        'tcp_port',
        workspace:   null,
        createdBy:   null,
        killChainStage: 'reconnaissance',
        decoyConfig: { template: `port_${port}`, mutate: false },
        isActive:    true
      });
    }

    // Enrich the IP
    const intel = await enrichIp(ip);

    // Parse any credentials from captured data
    const creds = extractCredentials(rawData, servicePort);

    // Risk is inherently high for TCP probes
    const riskScore = calculateRiskScore(
      { trapType: 'tcp_port', device: { isBot: true }, referer: '', ip },
      intel, { isVpn: intel.isVpn }
    );

    const event = await Event.create({
      trap:      trap._id,
      workspace: trap.workspace,
      ip,
      userAgent: `TCP/${serviceName}`,
      method:    'TCP_CONNECT',
      body:      { rawData: rawData.substring(0, 500), capturedCredentials: creds, port, servicePort },
      intel,
      riskScore,
      device:    { type: 'unknown', isBot: true }
    });

    // Emit to all connected dashboards in real time
    io?.emit('new-event', {
      id:        event._id,
      trapName:  trap.name,
      trapType:  'tcp_port',
      ip,
      riskLevel: event.riskLevel,
      riskScore,
      country:   'Unknown',
      badges:    intel.badges,
      service:   serviceName,
      port,
      capturedData: creds,
      timestamp: event.createdAt
    });

  } catch (err) {
    console.error('TCP event log error:', err.message);
  }
}

/**
 * Attempt to extract credentials from raw TCP data
 */
function extractCredentials(raw, servicePort) {
  const found = [];
  if (!raw) return found;

  // SSH auth attempt
  const sshUser = raw.match(/USER\s+([^\r\n]+)/i)?.[1];
  const sshPass = raw.match(/PASS\s+([^\r\n]+)/i)?.[1];
  if (sshUser) found.push({ field: 'username', value: sshUser.trim() });
  if (sshPass) found.push({ field: 'password', value: sshPass.trim() });

  // FTP auth
  const ftpUser = raw.match(/USER ([^\r\n]+)/)?.[1];
  const ftpPass = raw.match(/PASS ([^\r\n]+)/)?.[1];
  if (ftpUser) found.push({ field: 'ftp_user', value: ftpUser.trim() });
  if (ftpPass) found.push({ field: 'ftp_pass', value: ftpPass.trim() });

  // HTTP basic auth header
  const basicAuth = raw.match(/Authorization: Basic ([^\r\n]+)/)?.[1];
  if (basicAuth) {
    try {
      const decoded = Buffer.from(basicAuth, 'base64').toString();
      found.push({ field: 'http_basic_auth', value: decoded });
    } catch (_) {}
  }

  return found;
}

function stopAllHoneypots() {
  activeServers.forEach(s => s.close());
}

module.exports = { initHoneypotPorts, stopAllHoneypots };

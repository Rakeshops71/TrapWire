const crypto = require('crypto');

/**
 * MutationEngine — Moving Target Defense
 * Every time an attacker probes a honeypot endpoint, the response
 * automatically shapeshifts: different server headers, different error
 * messages, different fake data structures.
 * The attacker can NEVER fingerprint the system because it keeps changing.
 */

// Pool of fake server identities to rotate through
const SERVER_IDENTITIES = [
  { server: 'Apache/2.4.41 (Ubuntu)',       xPoweredBy: 'PHP/7.4.3',           lang: 'php' },
  { server: 'nginx/1.18.0',                 xPoweredBy: 'Express',              lang: 'node' },
  { server: 'Microsoft-IIS/10.0',           xPoweredBy: 'ASP.NET',              lang: 'dotnet' },
  { server: 'Apache/2.2.34 (Red Hat)',      xPoweredBy: 'PHP/5.6.40',           lang: 'php_legacy' },
  { server: 'LiteSpeed',                    xPoweredBy: 'PHP/8.1.0',            lang: 'php' },
  { server: 'cloudflare',                   xPoweredBy: null,                   lang: 'generic' },
  { server: 'gunicorn/20.1.0',              xPoweredBy: 'Python/Django 3.2',    lang: 'python' },
  { server: 'Jetty(9.4.z-SNAPSHOT)',        xPoweredBy: 'Servlet/3.1',          lang: 'java' },
];

// Pool of fake error messages per "tech stack"
const ERROR_MESSAGES = {
  php:         ['Fatal error: Uncaught Error', 'Warning: mysqli_connect()', 'Parse error: syntax error'],
  php_legacy:  ['mysql_connect(): No such file', 'Deprecated: mysql_query()', 'Fatal error: Call to undefined function'],
  node:        ['Cannot GET /admin', 'Error: ENOENT: no such file', 'UnhandledPromiseRejectionWarning'],
  dotnet:      ['Server Error in \'/\' Application', 'Object reference not set to an instance', 'A connection was successfully established'],
  python:      ['AttributeError: \'NoneType\'', 'django.db.utils.OperationalError', 'ImportError: No module named'],
  java:        ['java.lang.NullPointerException', 'org.springframework.dao.DataAccessException', 'java.sql.SQLException'],
  generic:     ['Internal Server Error', 'Service Unavailable', 'Gateway Timeout']
};

// Fake DB record generators for decoy data injection
const FAKE_DATA_GENERATORS = {
  users: (n = 5) => Array.from({ length: n }, (_, i) => ({
    id:         crypto.randomInt(1000, 9999),
    username:   randomUsername(),
    email:      `${randomUsername()}@${randomDomain()}`,
    password:   crypto.randomBytes(16).toString('hex'), // fake bcrypt-looking hash
    role:       ['admin','user','moderator'][Math.floor(Math.random() * 3)],
    created_at: randomPastDate()
  })),

  apiKeys: (n = 3) => Array.from({ length: n }, () => ({
    key:        `sk_live_${crypto.randomBytes(24).toString('hex')}`,
    name:       `${['Production','Staging','Internal','Legacy'][Math.floor(Math.random()*4)]} Key`,
    created_at: randomPastDate(),
    last_used:  randomPastDate()
  })),

  configs: () => ({
    db_host:     `db-prod-${crypto.randomInt(1,9)}.internal`,
    db_user:     'app_user',
    db_password: crypto.randomBytes(12).toString('hex'),
    redis_url:   `redis://cache-${crypto.randomInt(1,3)}.internal:6379`,
    jwt_secret:  crypto.randomBytes(32).toString('hex'),
    debug:       false,
    version:     `${crypto.randomInt(1,4)}.${crypto.randomInt(0,9)}.${crypto.randomInt(0,20)}`
  })
};

/**
 * Get a mutated server identity — changes based on time window
 * so repeated probes within an hour get the same identity,
 * but next hour it shifts. Keeps attackers confused.
 */
function getMutatedIdentity(seed = '') {
  const hourSlot = Math.floor(Date.now() / (1000 * 60 * 60));
  const hash     = crypto.createHash('md5').update(`${seed}${hourSlot}`).digest('hex');
  const idx      = parseInt(hash.substring(0, 2), 16) % SERVER_IDENTITIES.length;
  return SERVER_IDENTITIES[idx];
}

/**
 * Get a mutated error response body
 */
function getMutatedErrorBody(identity, path = '/unknown') {
  const messages = ERROR_MESSAGES[identity.lang] || ERROR_MESSAGES.generic;
  const msgIdx   = Math.floor(Math.random() * messages.length);
  const msg      = messages[msgIdx];

  if (identity.lang === 'php' || identity.lang === 'php_legacy') {
    return `<br />\n<b>${msg}</b>: in <b>/var/www/html${path}.php</b> on line <b>${crypto.randomInt(20, 300)}</b><br />\n`;
  }
  if (identity.lang === 'node') {
    return JSON.stringify({ error: msg, stack: `Error: ${msg}\n    at Object.<anonymous> (/app${path}.js:${crypto.randomInt(10,200)}:${crypto.randomInt(5,30)})` });
  }
  if (identity.lang === 'python') {
    return `Traceback (most recent call last):\n  File "${path}.py", line ${crypto.randomInt(10,200)}\n${msg}`;
  }
  return JSON.stringify({ error: msg, path, timestamp: new Date().toISOString() });
}

/**
 * Get mutated response headers
 */
function getMutatedHeaders(identity) {
  const headers = {
    'Server':       identity.server,
    'X-Request-Id': crypto.randomBytes(8).toString('hex'),
    'Date':         new Date().toUTCString()
  };
  if (identity.xPoweredBy) headers['X-Powered-By'] = identity.xPoweredBy;

  // Randomly include some headers to vary the fingerprint
  if (Math.random() > 0.5) headers['X-Frame-Options']    = 'SAMEORIGIN';
  if (Math.random() > 0.7) headers['X-Content-Type-Options'] = 'nosniff';
  if (Math.random() > 0.6) headers['Expires']            = '-1';

  return headers;
}

/**
 * Generate convincing fake data for an endpoint (tar pit / data decoy)
 */
function generateDecoyData(endpoint) {
  if (endpoint.includes('user'))   return FAKE_DATA_GENERATORS.users();
  if (endpoint.includes('key') || endpoint.includes('secret')) return FAKE_DATA_GENERATORS.apiKeys();
  if (endpoint.includes('config') || endpoint.includes('env'))  return FAKE_DATA_GENERATORS.configs();

  // Generic fake JSON response
  return {
    status:    'success',
    data:      FAKE_DATA_GENERATORS.users(3),
    meta:      { total: crypto.randomInt(100, 5000), page: 1 },
    timestamp: new Date().toISOString()
  };
}

// ── Helpers ──────────────────────────────────────────────────────────────────
function randomUsername() {
  const names = ['john','sarah','mike','admin','test','root','deploy','app','service','ops'];
  return `${names[Math.floor(Math.random()*names.length)]}${crypto.randomInt(10,999)}`;
}
function randomDomain() {
  const domains = ['company.com','internal.io','corp.net','enterprise.org'];
  return domains[Math.floor(Math.random()*domains.length)];
}
function randomPastDate() {
  const d = new Date();
  d.setDate(d.getDate() - crypto.randomInt(1, 365));
  return d.toISOString();
}

module.exports = { getMutatedIdentity, getMutatedHeaders, getMutatedErrorBody, generateDecoyData };

// ─── honeypotWeb.js ───────────────────────────────────────────────────────────
const express = require('express');
const router  = express.Router();
const { getMutatedIdentity, getMutatedHeaders, getMutatedErrorBody, generateDecoyData } = require('../services/mutationEngine');
const { analyzeRequest } = require('../services/fingerprintService');
const { enrichIp }       = require('../services/intelService');
const Event  = require('../models/Event');
const Trap   = require('../models/Trap');

// Catch-all: any request to /admin, /wp-admin, /.env, etc.
router.all('*', async (req, res) => {
  const ip       = analyzeRequest(req).ip;
  const identity = getMutatedIdentity(ip);
  const headers  = getMutatedHeaders(identity);
  const path     = req.path;

  // Set mutated headers
  Object.entries(headers).forEach(([k, v]) => res.set(k, v));

  // Log as a honeypot event
  try {
    let trap = await Trap.findOne({ type: 'honeypot_endpoint', isActive: true });
    if (!trap) {
      trap = await Trap.create({
        token: `web-honeypot-auto`, name: 'Web Honeypot (auto)',
        type: 'honeypot_endpoint', workspace: null, createdBy: null,
        killChainStage: 'reconnaissance', isActive: true
      });
    }
    const intel = await enrichIp(ip).catch(() => ({ enriched: false, badges: [] }));
    await Event.create({
      trap: trap._id, workspace: trap.workspace, ip,
      userAgent: req.headers['user-agent'] || '',
      method: req.method,
      body: { path, query: req.query, body: req.body },
      intel, riskScore: 40
    });
    req.app.get('io')?.emit('new-event', { trapType: 'honeypot_endpoint', ip, riskLevel: 'medium', path, timestamp: new Date() });
  } catch (_) {}

  // Return convincing fake response with mutated identity
  const isApiPath = path.includes('api') || req.headers.accept?.includes('json');
  if (isApiPath) {
    return res.status(200).json(generateDecoyData(path));
  }

  res.status(200).send(`<html><head><title>Admin Panel</title></head><body>
    ${getMutatedErrorBody(identity, path)}
    <!-- ${identity.server} -->
  </body></html>`);
});

module.exports = router;

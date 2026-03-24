const express  = require('express');
const router   = express.Router();
const Trap     = require('../models/Trap');
const Event    = require('../models/Event');
const Attacker = require('../models/Attacker');
const AuditLog = require('../models/AuditLog');
const { analyzeRequest, getClientIp } = require('../services/fingerprintService');
const { enrichIp, calculateRiskScore } = require('../services/intelService');
const { generateEventSummary }         = require('../services/aiService');
const { dispatchAlerts }               = require('../services/alertService');
const { evaluatePlaybooks }            = require('../services/playbookEngine');
const { getMutatedIdentity, getMutatedHeaders, generateDecoyData } = require('../services/mutationEngine');
const User = require('../models/User');

/**
 * GET /t/:token
 * The public trap trigger endpoint.
 * Every canary URL points here. Must be fast, silent, and never crash.
 */
router.get('/:token', async (req, res) => {
  const startTime = Date.now();
  const token = req.params.token;

  try {
    // Find the trap — return 404 for unknown tokens to avoid confirmation
    const trap = await Trap.findOne({ token, isActive: true });
    if (!trap) return res.status(404).send('Not found');

    // Build full attacker profile from request
    const extraSignals  = parseExtraSignals(req.query);
    const fingerprint   = await analyzeRequest(req, extraSignals);
    const ip            = fingerprint.ip;

    // Enrich IP against threat intel sources (async, non-blocking)
    const intel = await enrichIp(ip).catch(() => ({ enriched: false, badges: [] }));

    // Calculate risk score
    const riskScore = calculateRiskScore(
      { trapType: trap.type, device: fingerprint.device, referer: req.headers.referer || '', ip },
      intel,
      fingerprint.vpnInfo
    );

    // Merge intel with fingerprint VPN data
    intel.isVpn         = fingerprint.vpnInfo?.isVpn || intel.isVpn || false;
    intel.vpnConfidence = fingerprint.vpnInfo?.confidence || 0;

    // Find or create attacker profile
    const attacker = await upsertAttacker(ip, fingerprint, intel, riskScore, trap);

    // Create the event record
    const event = await Event.create({
      trap:            trap._id,
      workspace:       trap.workspace,
      attacker:        attacker?._id,
      ip,
      userAgent:       req.headers['user-agent'] || '',
      referer:         req.headers.referer || req.headers.referrer || '',
      method:          req.method,
      headers:         sanitizeHeaders(req.headers),
      geo:             fingerprint.geo,
      device:          fingerprint.device,
      fingerprintHash: fingerprint.fingerprintHash,
      fingerprintData: fingerprint.fingerprintData,
      intel,
      riskScore,
      killChainStage:  trap.killChainStage || 'unknown',
      isChained:       trap.chainDepth > 0,
      chainPosition:   trap.chainDepth
    });

    // Update trap stats
    await Trap.findByIdAndUpdate(trap._id, {
      $inc: { triggerCount: 1 },
      $set: { lastTriggered: new Date() }
    });

    // Immutable audit log entry
    await AuditLog.append({
      workspace: trap.workspace,
      action:    'TRAP_TRIGGERED',
      resource:  `Trap:${trap._id}`,
      ip,
      detail:    { eventId: event._id, riskLevel: event.riskLevel, riskScore, token }
    });

    // Emit real-time alert to all connected dashboard clients
    const io = req.app.get('io');
    io?.to(`workspace-${trap.workspace}`).emit('new-event', {
      id:              event._id,
      trapName:        trap.name,
      trapType:        trap.type,
      ip,
      country:         fingerprint.geo.country,
      countryCode:     fingerprint.geo.countryCode,
      city:            fingerprint.geo.city,
      lat:             fingerprint.geo.lat,
      lon:             fingerprint.geo.lon,
      riskLevel:       event.riskLevel,
      riskScore,
      badges:          intel.badges || [],
      isTor:           intel.isTor,
      isVpn:           intel.isVpn,
      device:          fingerprint.device,
      fingerprintHash: fingerprint.fingerprintHash,
      isBot:           fingerprint.device.isBot,
      timestamp:       event.createdAt,
      processingMs:    Date.now() - startTime
    });

    // Background async tasks (don't block the response)
    setImmediate(async () => {
      try {
        // AI threat summary
        const aiData = await generateEventSummary({
          trapType: trap.type, ip, geo: fingerprint.geo, device: fingerprint.device,
          intel, riskScore, killChainStage: trap.killChainStage
        });
        if (aiData) {
          await Event.findByIdAndUpdate(event._id, { aiSummary: aiData });
          io?.to(`workspace-${trap.workspace}`).emit('event-ai-update', {
            eventId: event._id, aiSummary: aiData
          });
        }

        // Evaluate SOAR playbooks
        if (trap.workspace) {
          const users = await User.find({ workspace: trap.workspace });
          await evaluatePlaybooks({ ...event.toObject(), intel, riskScore }, trap, trap.workspace);
          await dispatchAlerts({ ...event.toObject(), riskLevel: event.riskLevel, intel }, trap, users);
        }

        // If this trap has a chained trap, plant it in the response context
        if (trap.chainedTrap) {
          const nextTrap = await Trap.findById(trap.chainedTrap);
          if (nextTrap) {
            io?.to(`workspace-${trap.workspace}`).emit('chain-activated', {
              parentEventId: event._id,
              nextTrapName:  nextTrap.name,
              nextTrapToken: nextTrap.token,
              chainDepth:    trap.chainDepth + 1
            });
          }
        }
      } catch (bgErr) {
        console.error('Background task error:', bgErr.message);
      }
    });

    // Send response to attacker (redirect, decoy data, or silent pixel)
    sendTrapResponse(res, trap, ip);

  } catch (err) {
    console.error('Trigger error:', err.message);
    res.status(200).send(''); // Never reveal errors to attacker
  }
});

/**
 * POST /t/:token/beacon
 * Receives browser-side fingerprint signals (canvas, WebGL, WebRTC, fonts)
 * sent by an invisible JS beacon on decoy pages.
 */
router.post('/:token/beacon', async (req, res) => {
  try {
    const { fingerprintHash, signals } = req.body;
    if (fingerprintHash) {
      await Event.findOneAndUpdate(
        { fingerprintHash: { $exists: false }, ip: getClientIp(req) },
        { $set: { fingerprintHash, fingerprintData: signals } },
        { sort: { createdAt: -1 } }
      );
    }
    res.status(204).send();
  } catch (_) {
    res.status(204).send();
  }
});

// ── Helpers ──────────────────────────────────────────────────────────────────

async function upsertAttacker(ip, fingerprint, intel, riskScore, trap) {
  try {
    const filter = fingerprint.fingerprintHash
      ? { $or: [{ primaryIp: ip }, { fingerprintHash: fingerprint.fingerprintHash }] }
      : { primaryIp: ip };

    const riskLevelMap = { 0: 'low', 35: 'medium', 60: 'high', 80: 'critical' };
    const riskLevel = riskScore >= 80 ? 'critical' : riskScore >= 60 ? 'high' : riskScore >= 35 ? 'medium' : 'low';

    return await Attacker.findOneAndUpdate(
      { ...filter, workspace: trap.workspace },
      {
        $set:      { lastSeen: new Date(), geo: fingerprint.geo, fingerprintHash: fingerprint.fingerprintHash },
        $inc:      { totalEvents: 1 },
        $addToSet: { allIps: ip, trapsTriggered: trap._id, badges: { $each: intel.badges || [] }, killChainStages: trap.killChainStage },
        $max:      { maxRiskScore: riskScore },
        $setOnInsert: { primaryIp: ip, firstSeen: new Date(), workspace: trap.workspace }
      },
      { upsert: true, new: true }
    );
  } catch (_) { return null; }
}

function sendTrapResponse(res, trap, ip) {
  // Transparent 1x1 pixel for image/email beacons
  if (trap.type === 'email_beacon') {
    const pixel = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
    return res.set({ 'Content-Type': 'image/gif', 'Cache-Control': 'no-store' }).send(pixel);
  }

  // Redirect to real site (optional)
  if (trap.redirectUrl) return res.redirect(302, trap.redirectUrl);

  // For document/URL traps: serve a silent 204
  res.status(204).send();
}

function parseExtraSignals(query) {
  // Client-side beacon sends these as query params on the trigger URL
  const fields = ['canvasHash','webglRenderer','webglVendor','audioHash','fonts',
                  'screenRes','timezone','plugins','colorDepth','touchSupport',
                  'hardwareConcurrency','deviceMemory','platform','webrtcIp','language'];
  const signals = {};
  for (const f of fields) if (query[f]) signals[f] = query[f];
  return signals;
}

function sanitizeHeaders(headers) {
  // Remove sensitive proxy headers before storing
  const safe = { ...headers };
  delete safe.cookie;
  delete safe.authorization;
  return safe;
}

module.exports = router;

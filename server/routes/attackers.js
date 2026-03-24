const express  = require('express');
const router   = express.Router();
const Attacker = require('../models/Attacker');
const Event    = require('../models/Event');
const { protect } = require('../middleware/auth');
const { classifyAttackerIntent } = require('../services/aiService');

router.use(protect);

// GET /api/attackers
router.get('/', async (req, res) => {
  try {
    const { status, minRisk, page = 1, limit = 20 } = req.query;
    const filter = { workspace: req.user.workspace };
    if (status)  filter.status  = status;
    if (minRisk) filter.maxRiskScore = { $gte: Number(minRisk) };

    const [attackers, total] = await Promise.all([
      Attacker.find(filter).sort({ lastSeen: -1 })
        .skip((page-1)*limit).limit(Number(limit)),
      Attacker.countDocuments(filter)
    ]);
    res.json({ attackers, total, pages: Math.ceil(total/limit) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// GET /api/attackers/:id — full attacker profile with timeline
router.get('/:id', async (req, res) => {
  try {
    const attacker = await Attacker.findOne({ _id: req.params.id, workspace: req.user.workspace })
      .populate('trapsTriggered', 'name type');
    if (!attacker) return res.status(404).json({ error: 'Attacker not found' });

    const events = await Event.find({ attacker: attacker._id })
      .sort({ createdAt: 1 })
      .populate('trap', 'name type killChainStage');

    res.json({ attacker, timeline: events });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST /api/attackers/:id/classify — run AI intent classification
router.post('/:id/classify', async (req, res) => {
  try {
    const attacker = await Attacker.findById(req.params.id);
    const events   = await Event.find({ attacker: attacker._id }).lean();

    const profile = {
      totalEvents:     attacker.totalEvents,
      trapTypes:       [...new Set(events.map(e => e.trapType))],
      countries:       [...new Set(events.map(e => e.geo?.country))],
      ipCount:         attacker.allIps?.length || 1,
      timeSpanHours:   Math.round((Date.now() - attacker.firstSeen) / 3600000),
      devices:         [...new Set(events.map(e => `${e.device?.os} ${e.device?.browser}`))],
      killChainStages: attacker.killChainStages,
      badges:          attacker.badges,
      isBot:           events.some(e => e.device?.isBot),
      vpnUsage:        events.filter(e => e.intel?.isVpn).length > 0
    };

    const classification = await classifyAttackerIntent(profile);
    if (classification) {
      await Attacker.findByIdAndUpdate(attacker._id, {
        intent:        classification.intent,
        sophistication:classification.sophistication,
        aiProfile:     `${classification.summary}\n\nRecommendation: ${classification.recommendation}`
      });
    }
    res.json({ classification, profile });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// PATCH /api/attackers/:id — update notes/status/tags
router.patch('/:id', async (req, res) => {
  try {
    const { notes, status, tags } = req.body;
    const attacker = await Attacker.findOneAndUpdate(
      { _id: req.params.id, workspace: req.user.workspace },
      { notes, status, tags }, { new: true }
    );
    res.json(attacker);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

module.exports = router;

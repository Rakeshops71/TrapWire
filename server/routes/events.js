const express = require('express');
const router  = express.Router();
const Event   = require('../models/Event');
const { protect } = require('../middleware/auth');
const { findAttackPatterns } = require('../services/aiService');

router.use(protect);

// GET /api/events — paginated event list with filters
router.get('/', async (req, res) => {
  try {
    const { page = 1, limit = 20, riskLevel, trapType, country, search } = req.query;
    const filter = { workspace: req.user.workspace };
    if (riskLevel)  filter.riskLevel = riskLevel;
    if (country)    filter['geo.country'] = country;
    if (search)     filter.ip = { $regex: search, $options: 'i' };

    if (trapType) {
      const Trap = require('../models/Trap');
      const traps = await Trap.find({ type: trapType, workspace: req.user.workspace });
      filter.trap = { $in: traps.map(t => t._id) };
    }

    const [events, total] = await Promise.all([
      Event.find(filter)
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(Number(limit))
        .populate('trap', 'name type')
        .populate('attacker', 'totalEvents maxRiskLevel'),
      Event.countDocuments(filter)
    ]);

    res.json({ events, total, pages: Math.ceil(total / limit), page: Number(page) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// GET /api/events/:id — single event detail
router.get('/:id', async (req, res) => {
  try {
    const event = await Event.findOne({ _id: req.params.id, workspace: req.user.workspace })
      .populate('trap')
      .populate('attacker');
    if (!event) return res.status(404).json({ error: 'Event not found' });
    res.json(event);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// GET /api/events/analysis/patterns — AI pattern clustering
router.get('/analysis/patterns', async (req, res) => {
  try {
    const events = await Event.find({ workspace: req.user.workspace })
      .sort({ createdAt: -1 }).limit(50)
      .populate('trap', 'name type');
    const patterns = await findAttackPatterns(events);
    res.json({ patterns, eventCount: events.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// GET /api/events/analysis/heatmap — attack frequency by hour/day
router.get('/analysis/heatmap', async (req, res) => {
  try {
    const events = await Event.find({ workspace: req.user.workspace })
      .select('createdAt riskLevel').lean();

    const heatmap = Array.from({ length: 7 }, (_, day) =>
      Array.from({ length: 24 }, (_, hour) => ({ day, hour, count: 0, maxRisk: 0 }))
    );

    for (const e of events) {
      const d = new Date(e.createdAt);
      const day  = d.getDay();
      const hour = d.getHours();
      heatmap[day][hour].count++;
      const riskVal = { low:1, medium:2, high:3, critical:4 }[e.riskLevel] || 0;
      heatmap[day][hour].maxRisk = Math.max(heatmap[day][hour].maxRisk, riskVal);
    }
    res.json(heatmap);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

module.exports = router;

const express  = require('express');
const router   = express.Router();
const Event    = require('../models/Event');
const Trap     = require('../models/Trap');
const Attacker = require('../models/Attacker');
const { protect } = require('../middleware/auth');

router.use(protect);

// GET /api/dashboard/stats — main dashboard metrics
router.get('/stats', async (req, res) => {
  try {
    const ws  = req.user.workspace;
    const now = new Date();
    const day = new Date(now - 86400000);
    const week= new Date(now - 7*86400000);

    const [
      totalEvents, eventsToday, eventsWeek,
      criticalEvents, totalTraps, activeTraps,
      totalAttackers, activeAttackers,
      topCountries, topTrapTypes, recentEvents,
      riskBreakdown
    ] = await Promise.all([
      Event.countDocuments({ workspace: ws }),
      Event.countDocuments({ workspace: ws, createdAt: { $gte: day } }),
      Event.countDocuments({ workspace: ws, createdAt: { $gte: week } }),
      Event.countDocuments({ workspace: ws, riskLevel: 'critical' }),
      Trap.countDocuments({ workspace: ws }),
      Trap.countDocuments({ workspace: ws, isActive: true }),
      Attacker.countDocuments({ workspace: ws }),
      Attacker.countDocuments({ workspace: ws, status: 'active' }),
      Event.aggregate([
        { $match: { workspace: ws } },
        { $group: { _id: '$geo.country', count: { $sum: 1 }, countryCode: { $first: '$geo.countryCode' } } },
        { $sort: { count: -1 } }, { $limit: 10 }
      ]),
      Event.aggregate([
        { $match: { workspace: ws } },
        { $lookup: { from: 'traps', localField: 'trap', foreignField: '_id', as: 'trap' } },
        { $unwind: '$trap' },
        { $group: { _id: '$trap.type', count: { $sum: 1 } } },
        { $sort: { count: -1 } }
      ]),
      Event.find({ workspace: ws }).sort({ createdAt: -1 }).limit(10)
        .populate('trap', 'name type'),
      Event.aggregate([
        { $match: { workspace: ws } },
        { $group: { _id: '$riskLevel', count: { $sum: 1 } } }
      ])
    ]);

    // Daily trend — last 14 days
    const trend = await Event.aggregate([
      { $match: { workspace: ws, createdAt: { $gte: new Date(now - 14*86400000) } } },
      { $group: {
        _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt' } },
        count: { $sum: 1 },
        critical: { $sum: { $cond: [{ $eq: ['$riskLevel','critical'] }, 1, 0] } },
        high:     { $sum: { $cond: [{ $eq: ['$riskLevel','high'] },     1, 0] } }
      }},
      { $sort: { _id: 1 } }
    ]);

    res.json({
      totalEvents, eventsToday, eventsWeek, criticalEvents,
      totalTraps, activeTraps, totalAttackers, activeAttackers,
      topCountries, topTrapTypes, recentEvents,
      riskBreakdown: Object.fromEntries(riskBreakdown.map(r => [r._id, r.count])),
      trend
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// GET /api/dashboard/worldmap — lat/lon of all recent events for map
router.get('/worldmap', async (req, res) => {
  try {
    const events = await Event.find({ workspace: req.user.workspace })
      .select('geo.lat geo.lon geo.country geo.city riskLevel intel.badges createdAt')
      .sort({ createdAt: -1 }).limit(500).lean();
    res.json(events);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

module.exports = router;

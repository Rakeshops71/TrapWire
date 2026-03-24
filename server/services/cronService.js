const cron = require('node-cron');
const Event    = require('../models/Event');
const Attacker = require('../models/Attacker');
const { generateWeeklyDigest } = require('./aiService');

function startCronJobs() {
  // Every Monday 9am — generate & log weekly AI digest
  cron.schedule('0 9 * * 1', async () => {
    console.log('[Cron] Generating weekly AI digest...');
    try {
      const now  = new Date();
      const week = new Date(now - 7 * 86400000);
      const events = await Event.find({ createdAt: { $gte: week } }).lean();
      const stats  = {
        totalEvents:  events.length,
        criticalCount:events.filter(e => e.riskLevel === 'critical').length,
        newAttackers: await Attacker.countDocuments({ firstSeen: { $gte: week } }),
        topCountries: [...new Set(events.map(e => e.geo?.country))].slice(0, 5),
        topTrapType:  'url',
        avgRiskScore: Math.round(events.reduce((s, e) => s + (e.riskScore || 0), 0) / (events.length || 1)),
        torCount:     events.filter(e => e.intel?.isTor).length,
        clusters:     0
      };
      const digest = await generateWeeklyDigest(stats);
      if (digest) console.log('[Cron] Weekly digest generated:', digest.substring(0, 100) + '...');
    } catch (err) {
      console.error('[Cron] Weekly digest error:', err.message);
    }
  });

  // Every night midnight — clean up old low-risk events older than 90 days
  cron.schedule('0 0 * * *', async () => {
    try {
      const cutoff = new Date(Date.now() - 90 * 86400000);
      const result = await Event.deleteMany({ riskLevel: 'low', createdAt: { $lt: cutoff } });
      console.log(`[Cron] Cleaned up ${result.deletedCount} old low-risk events`);
    } catch (err) {
      console.error('[Cron] Cleanup error:', err.message);
    }
  });

  console.log('[Cron] Background jobs scheduled');
}

module.exports = { startCronJobs };

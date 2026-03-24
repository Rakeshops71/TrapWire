// ─── intel.js route ───────────────────────────────────────────────────────────
const express = require('express');
const router  = express.Router();
const { enrichIp } = require('../services/intelService');
const AuditLog = require('../models/AuditLog');
const { protect } = require('../middleware/auth');
router.use(protect);

// POST /api/intel/lookup  { ip }
router.post('/lookup', async (req, res) => {
  try {
    const { ip } = req.body;
    if (!ip) return res.status(400).json({ error: 'IP required' });
    const result = await enrichIp(ip);
    await AuditLog.append({ workspace: req.user.workspace, actor: req.user._id, action: 'INTEL_LOOKUP', detail: { ip } });
    res.json(result);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// GET /api/intel/auditlog
router.get('/auditlog', async (req, res) => {
  try {
    const logs = await AuditLog.find({ workspace: req.user.workspace })
      .sort({ createdAt: -1 }).limit(100).populate('actor', 'name email');
    res.json(logs);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

module.exports = router;

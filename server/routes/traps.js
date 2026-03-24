const express  = require('express');
const router   = express.Router();
const Trap     = require('../models/Trap');
const AuditLog = require('../models/AuditLog');
const { protect } = require('../middleware/auth');

router.use(protect);

// GET /api/traps — list all traps for workspace
router.get('/', async (req, res) => {
  try {
    const traps = await Trap.find({ workspace: req.user.workspace })
      .sort({ createdAt: -1 })
      .populate('createdBy', 'name email');
    res.json(traps);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST /api/traps — create a new trap
router.post('/', async (req, res) => {
  try {
    const { name, type, description, redirectUrl, killChainStage, chainedTrap, decoyConfig, tags } = req.body;
    const trap = await Trap.create({
      name, type, description, redirectUrl, killChainStage, chainedTrap, decoyConfig, tags,
      workspace:  req.user.workspace,
      createdBy:  req.user._id
    });
    await AuditLog.append({
      workspace: req.user.workspace, actor: req.user._id,
      action: 'TRAP_CREATED', resource: `Trap:${trap._id}`,
      detail: { name, type }
    });
    const trapUrl = `${process.env.SERVER_URL || 'http://localhost:5000'}/t/${trap.token}`;
    res.status(201).json({ ...trap.toObject(), trapUrl });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// PATCH /api/traps/:id — update trap
router.patch('/:id', async (req, res) => {
  try {
    const trap = await Trap.findOneAndUpdate(
      { _id: req.params.id, workspace: req.user.workspace },
      req.body, { new: true }
    );
    if (!trap) return res.status(404).json({ error: 'Trap not found' });
    res.json(trap);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// DELETE /api/traps/:id
router.delete('/:id', async (req, res) => {
  try {
    await Trap.findOneAndDelete({ _id: req.params.id, workspace: req.user.workspace });
    await AuditLog.append({
      workspace: req.user.workspace, actor: req.user._id,
      action: 'TRAP_DELETED', resource: `Trap:${req.params.id}`
    });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// GET /api/traps/:id/stix — export as STIX 2.1 threat feed
router.get('/:id/stix', async (req, res) => {
  try {
    const trap   = await Trap.findById(req.params.id);
    const Event  = require('../models/Event');
    const events = await Event.find({ trap: trap._id }).limit(50);

    const stixBundle = {
      type:        'bundle',
      id:          `bundle--${trap.token}`,
      spec_version:'2.1',
      objects: events.map(e => ({
        type:            'indicator',
        spec_version:    '2.1',
        id:              `indicator--${e._id}`,
        created:         e.createdAt,
        modified:        e.createdAt,
        name:            `TrapWire: ${trap.name} triggered by ${e.ip}`,
        pattern:         `[ipv4-addr:value = '${e.ip}']`,
        pattern_type:    'stix',
        valid_from:      e.createdAt,
        labels:          ['malicious-activity', ...(e.intel?.badges || []).map(b => b.toLowerCase().replace(' ','-'))],
        confidence:      e.riskScore,
        external_references: [{
          source_name: 'TrapWire',
          url:         `${process.env.CLIENT_URL}/events/${e._id}`
        }]
      }))
    };
    res.set('Content-Type', 'application/json').json(stixBundle);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

module.exports = router;

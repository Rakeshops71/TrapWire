// ─── playbooks.js ─────────────────────────────────────────────────────────────
const express  = require('express');
const router   = express.Router();
const Playbook = require('../models/Playbook');
const { protect } = require('../middleware/auth');
router.use(protect);

router.get('/',    async (req, res) => { try { res.json(await Playbook.find({ workspace: req.user.workspace })); } catch(e){ res.status(500).json({error:e.message}); }});
router.post('/',   async (req, res) => { try { const p = await Playbook.create({ ...req.body, workspace: req.user.workspace }); res.status(201).json(p); } catch(e){ res.status(500).json({error:e.message}); }});
router.patch('/:id', async (req, res) => { try { res.json(await Playbook.findOneAndUpdate({ _id: req.params.id, workspace: req.user.workspace }, req.body, { new: true })); } catch(e){ res.status(500).json({error:e.message}); }});
router.delete('/:id', async (req, res) => { try { await Playbook.findOneAndDelete({ _id: req.params.id, workspace: req.user.workspace }); res.json({ success: true }); } catch(e){ res.status(500).json({error:e.message}); }});

module.exports = router;

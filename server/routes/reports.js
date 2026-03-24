const express  = require('express');
const router   = express.Router();
const PDFDocument = require('pdfkit');
const Event    = require('../models/Event');
const Trap     = require('../models/Trap');
const Attacker = require('../models/Attacker');
const { protect } = require('../middleware/auth');
const { generateWeeklyDigest } = require('../services/aiService');

router.use(protect);

const RISK_COLORS = { low: '#22c55e', medium: '#f59e0b', high: '#ef4444', critical: '#7c3aed' };

// GET /api/reports/pdf — generate branded PDF security report
router.get('/pdf', async (req, res) => {
  try {
    const ws  = req.user.workspace;
    const now = new Date();

    const [events, traps, attackers] = await Promise.all([
      Event.find({ workspace: ws }).sort({ createdAt: -1 }).limit(100).populate('trap','name type').lean(),
      Trap.find({ workspace: ws }).lean(),
      Attacker.find({ workspace: ws }).sort({ maxRiskScore: -1 }).limit(20).lean()
    ]);

    // AI digest (optional — skip if no key)
    const stats = {
      totalEvents:  events.length,
      criticalCount:events.filter(e => e.riskLevel === 'critical').length,
      newAttackers: attackers.length,
      topCountries: [...new Set(events.map(e => e.geo?.country))].slice(0,5),
      topTrapType:  'url',
      avgRiskScore: Math.round(events.reduce((s,e) => s + (e.riskScore||0), 0) / (events.length||1)),
      torCount:     events.filter(e => e.intel?.isTor).length,
      clusters:     0
    };
    const digest = await generateWeeklyDigest(stats).catch(() => null);

    // Build PDF
    const doc = new PDFDocument({ margin: 50, size: 'A4' });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="trapwire-report-${now.toISOString().slice(0,10)}.pdf"`);
    doc.pipe(res);

    // ── Cover page ────────────────────────────────────────────────────────────
    doc.rect(0, 0, doc.page.width, 180).fill('#0f172a');
    doc.fill('#f8fafc').fontSize(28).font('Helvetica-Bold').text('TrapWire', 50, 60);
    doc.fontSize(14).font('Helvetica').text('Threat Detection Report', 50, 96);
    doc.fontSize(10).fill('#94a3b8').text(`Generated: ${now.toLocaleDateString('en-US', { weekday:'long', year:'numeric', month:'long', day:'numeric' })}`, 50, 120);
    doc.fill('#94a3b8').text(`Analyst: ${req.user.name}`, 50, 136);

    doc.moveDown(6);

    // ── Summary stats ─────────────────────────────────────────────────────────
    doc.fill('#0f172a').fontSize(16).font('Helvetica-Bold').text('Executive Summary', 50, 200);
    doc.moveTo(50, 220).lineTo(545, 220).strokeColor('#e2e8f0').stroke();
    doc.moveDown();

    const statBoxes = [
      { label: 'Total Events',    value: events.length },
      { label: 'Critical',        value: stats.criticalCount },
      { label: 'Unique Attackers',value: attackers.length },
      { label: 'Avg Risk Score',  value: `${stats.avgRiskScore}/100` }
    ];

    statBoxes.forEach((s, i) => {
      const x = 50 + i * 125;
      doc.rect(x, 235, 115, 60).fillColor('#f8fafc').fill();
      doc.fill('#0f172a').fontSize(22).font('Helvetica-Bold').text(String(s.value), x + 10, 245);
      doc.fill('#64748b').fontSize(9).font('Helvetica').text(s.label, x + 10, 272);
    });

    doc.moveDown(5);

    // ── AI Digest ─────────────────────────────────────────────────────────────
    if (digest) {
      doc.fill('#0f172a').fontSize(14).font('Helvetica-Bold').text('AI Analysis', 50, 320);
      doc.moveTo(50, 336).lineTo(545, 336).strokeColor('#e2e8f0').stroke();
      doc.fill('#334155').fontSize(10).font('Helvetica').text(digest, 50, 345, { width: 495, lineGap: 4 });
      doc.moveDown(2);
    }

    // ── Top Attackers table ───────────────────────────────────────────────────
    doc.addPage();
    doc.fill('#0f172a').fontSize(16).font('Helvetica-Bold').text('Top Attackers by Risk', 50, 50);
    doc.moveTo(50, 70).lineTo(545, 70).strokeColor('#e2e8f0').stroke();

    const cols = [50, 150, 280, 380, 460];
    doc.fill('#64748b').fontSize(9).font('Helvetica-Bold');
    ['IP Address','Country','Last Seen','Risk Score','Status'].forEach((h, i) => {
      doc.text(h, cols[i], 80);
    });

    attackers.slice(0, 20).forEach((a, idx) => {
      const y = 100 + idx * 22;
      if (idx % 2 === 0) doc.rect(50, y - 3, 495, 20).fillColor('#f8fafc').fill();
      doc.fill('#0f172a').fontSize(9).font('Helvetica');
      doc.text(a.primaryIp || '—',     cols[0], y, { width: 95 });
      doc.text(a.geo?.country || '—',  cols[1], y, { width: 125 });
      doc.text(a.lastSeen ? new Date(a.lastSeen).toLocaleDateString() : '—', cols[2], y, { width: 95 });
      doc.text(String(a.maxRiskScore || 0), cols[3], y, { width: 75 });
      doc.fill(RISK_COLORS[a.maxRiskLevel] || '#gray').text(a.maxRiskLevel || 'low', cols[4], y);
    });

    // ── Recent Events ─────────────────────────────────────────────────────────
    doc.addPage();
    doc.fill('#0f172a').fontSize(16).font('Helvetica-Bold').text('Recent Events', 50, 50);
    doc.moveTo(50, 70).lineTo(545, 70).strokeColor('#e2e8f0').stroke();

    doc.fill('#64748b').fontSize(9).font('Helvetica-Bold');
    ['Time','Trap','IP','Country','Risk'].forEach((h, i) => {
      doc.text(h, [50,140,260,360,470][i], 80);
    });

    events.slice(0, 25).forEach((e, idx) => {
      const y = 100 + idx * 20;
      if (idx % 2 === 0) doc.rect(50, y-2, 495, 18).fillColor('#f8fafc').fill();
      doc.fill('#0f172a').fontSize(8).font('Helvetica');
      doc.text(new Date(e.createdAt).toLocaleString(), 50,  y, { width: 85 });
      doc.text(e.trap?.name || '—',                    140, y, { width: 115 });
      doc.text(e.ip || '—',                            260, y, { width: 95 });
      doc.text(e.geo?.country || '—',                  360, y, { width: 105 });
      doc.fill(RISK_COLORS[e.riskLevel] || '#555')
         .text((e.riskLevel||'').toUpperCase(),         470, y);
    });

    // Footer
    const pages = doc.bufferedPageRange();
    for (let i = 0; i < pages.count; i++) {
      doc.switchToPage(pages.start + i);
      doc.fill('#94a3b8').fontSize(8)
         .text(`TrapWire Confidential — Page ${i+1} of ${pages.count}`, 50, doc.page.height - 30, { align: 'center' });
    }

    doc.end();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/reports/stix — full workspace STIX 2.1 threat feed export
router.get('/stix', async (req, res) => {
  try {
    const events = await Event.find({ workspace: req.user.workspace })
      .sort({ createdAt: -1 }).limit(200).lean();
    const bundle = {
      type: 'bundle', spec_version: '2.1',
      id: `bundle--workspace-${req.user.workspace}`,
      objects: events.map(e => ({
        type: 'indicator', spec_version: '2.1',
        id: `indicator--${e._id}`,
        created: e.createdAt, modified: e.createdAt,
        name: `TrapWire alert from ${e.ip}`,
        pattern: `[ipv4-addr:value = '${e.ip}']`,
        pattern_type: 'stix', valid_from: e.createdAt,
        confidence: e.riskScore,
        labels: ['malicious-activity', ...(e.intel?.badges||[]).map(b=>b.toLowerCase().replace(/ /g,'-'))]
      }))
    };
    res.set({ 'Content-Type':'application/json', 'Content-Disposition':'attachment; filename="trapwire-stix.json"' }).json(bundle);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

module.exports = router;

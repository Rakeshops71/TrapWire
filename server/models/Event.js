const mongoose = require('mongoose');

const EventSchema = new mongoose.Schema({
  trap:      { type: mongoose.Schema.Types.ObjectId, ref: 'Trap', required: true },
  workspace: { type: mongoose.Schema.Types.ObjectId, ref: 'Workspace', required: true },
  attacker:  { type: mongoose.Schema.Types.ObjectId, ref: 'Attacker' },

  // Raw request data
  ip:        { type: String, required: true },
  userAgent: { type: String, default: '' },
  referer:   { type: String, default: '' },
  method:    { type: String, default: 'GET' },
  headers:   { type: mongoose.Schema.Types.Mixed, default: {} },
  body:      { type: mongoose.Schema.Types.Mixed, default: {} }, // captured POST data from decoys

  // Parsed geo + device
  geo: {
    country:    { type: String, default: 'Unknown' },
    countryCode:{ type: String, default: 'XX' },
    region:     { type: String, default: '' },
    city:       { type: String, default: '' },
    lat:        { type: Number, default: 0 },
    lon:        { type: Number, default: 0 },
    isp:        { type: String, default: '' },
    timezone:   { type: String, default: '' }
  },
  device: {
    type:    { type: String, default: 'unknown' }, // desktop/mobile/tablet/bot
    os:      { type: String, default: '' },
    browser: { type: String, default: '' },
    isBot:   { type: Boolean, default: false }
  },

  // DNA fingerprint hash (re-identifies attacker across IPs/VPNs)
  fingerprintHash: { type: String, default: null, index: true },
  fingerprintData: { type: mongoose.Schema.Types.Mixed, default: {} },

  // Threat intelligence enrichment
  intel: {
    abuseScore:    { type: Number, default: null },   // 0-100 from AbuseIPDB
    isTor:         { type: Boolean, default: false },
    isVpn:         { type: Boolean, default: false },
    isDatacenter:  { type: Boolean, default: false },
    isKnownBad:    { type: Boolean, default: false },
    shodanPorts:   [{ type: Number }],
    vtMalicious:   { type: Number, default: 0 },
    vpnConfidence: { type: Number, default: 0 },      // 0-100%
    badges:        [{ type: String }],                // ['TOR','SCANNER','MALWARE HOST']
    enriched:      { type: Boolean, default: false }
  },

  // AI-generated summary
  aiSummary:  { type: String, default: null },
  aiIntent:   { type: String, enum: ['automated_scanner','targeted_recon','opportunistic','insider_threat','unknown'], default: 'unknown' },
  aiConfidence:{ type: Number, default: 0 },

  // Risk scoring
  riskScore: { type: Number, default: 0 },       // 0-100
  riskLevel: {
    type: String,
    enum: ['low', 'medium', 'high', 'critical'],
    default: 'low'
  },

  // Chain info (was this triggered by a chained trap?)
  isChained:    { type: Boolean, default: false },
  chainPosition:{ type: Number, default: 0 },
  parentEvent:  { type: mongoose.Schema.Types.ObjectId, ref: 'Event', default: null },

  // Audit log hash (chain of custody)
  auditHash: { type: String, default: null }

}, { timestamps: true });

// Auto-calculate risk level from score
EventSchema.pre('save', function(next) {
  if      (this.riskScore >= 80) this.riskLevel = 'critical';
  else if (this.riskScore >= 60) this.riskLevel = 'high';
  else if (this.riskScore >= 35) this.riskLevel = 'medium';
  else                           this.riskLevel = 'low';
  next();
});

module.exports = mongoose.model('Event', EventSchema);

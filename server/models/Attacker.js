const mongoose = require('mongoose');

const AttackerSchema = new mongoose.Schema({
  workspace:   { type: mongoose.Schema.Types.ObjectId, ref: 'Workspace', required: true },

  // Primary identifier — could be IP or fingerprint hash
  primaryIp:        { type: String, required: true },
  fingerprintHash:  { type: String, default: null },
  allIps:           [{ type: String }],  // tracks IP changes (VPN hopping)

  // Profile
  geo: {
    country:    { type: String, default: 'Unknown' },
    countryCode:{ type: String, default: 'XX' },
    city:       { type: String, default: '' },
    lat:        { type: Number, default: 0 },
    lon:        { type: Number, default: 0 }
  },

  // Aggregate stats
  totalEvents:   { type: Number, default: 1 },
  trapsTriggered:[{ type: mongoose.Schema.Types.ObjectId, ref: 'Trap' }],
  firstSeen:     { type: Date, default: Date.now },
  lastSeen:      { type: Date, default: Date.now },

  // Highest risk ever seen for this attacker
  maxRiskLevel:  { type: String, enum: ['low','medium','high','critical'], default: 'low' },
  maxRiskScore:  { type: Number, default: 0 },

  // AI classification
  intent:        { type: String, default: 'unknown' },
  sophistication:{ type: String, enum: ['low','medium','high','nation_state'], default: 'low' },
  aiProfile:     { type: String, default: null }, // full AI narrative

  // Intel badges
  badges: [{ type: String }],

  // Kill chain stages this attacker has reached
  killChainStages: [{ type: String }],

  // Notes by analysts
  notes:  { type: String, default: '' },
  tags:   [{ type: String }],
  status: { type: String, enum: ['active','watching','resolved','false_positive'], default: 'active' }

}, { timestamps: true });

module.exports = mongoose.model('Attacker', AttackerSchema);

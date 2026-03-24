const mongoose = require('mongoose');
const { v4: uuidv4 } = require('uuid');

const TrapSchema = new mongoose.Schema({
  // Identity
  token:       { type: String, default: () => uuidv4(), unique: true, index: true },
  name:        { type: String, required: true },
  description: { type: String, default: '' },
  workspace:   { type: mongoose.Schema.Types.ObjectId, ref: 'Workspace', required: true },
  createdBy:   { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },

  // Trap configuration
  type: {
    type: String,
    enum: ['url', 'document', 'api_key', 'email_beacon', 'honeypot_endpoint', 'decoy_login', 'tcp_port', 'fake_npm'],
    required: true
  },

  // Chaining — this trap can plant a follow-up trap when triggered
  chainedTrap: { type: mongoose.Schema.Types.ObjectId, ref: 'Trap', default: null },
  chainDepth:  { type: Number, default: 0 },

  // Decoy config (for fake login pages, fake APIs)
  decoyConfig: {
    template:   { type: String, default: 'generic' }, // 'github','aws','google','generic'
    returnData: { type: mongoose.Schema.Types.Mixed, default: null }, // fake data to return
    mutate:     { type: Boolean, default: true }  // enable moving-target mutation
  },

  // Kill chain position label
  killChainStage: {
    type: String,
    enum: ['reconnaissance','weaponization','delivery','exploitation','installation','c2','exfiltration','unknown'],
    default: 'unknown'
  },

  // Stats
  triggerCount: { type: Number, default: 0 },
  lastTriggered:{ type: Date, default: null },
  isActive:     { type: Boolean, default: true },

  // Redirect URL after trigger (optional)
  redirectUrl:  { type: String, default: null },

  // Tags for organisation
  tags: [{ type: String }]

}, { timestamps: true });

// Generate the full trap URL
TrapSchema.virtual('trapUrl').get(function() {
  return `${process.env.SERVER_URL || 'http://localhost:5000'}/t/${this.token}`;
});

module.exports = mongoose.model('Trap', TrapSchema);

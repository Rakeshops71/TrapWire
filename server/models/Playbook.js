const mongoose = require('mongoose');

// SOAR-style automation: IF conditions THEN actions
const PlaybookSchema = new mongoose.Schema({
  workspace: { type: mongoose.Schema.Types.ObjectId, ref: 'Workspace', required: true },
  name:      { type: String, required: true },
  isActive:  { type: Boolean, default: true },

  // Trigger conditions (ALL must match)
  conditions: [{
    field:    { type: String }, // 'riskLevel','trapType','country','intel.isTor', etc.
    operator: { type: String, enum: ['equals','not_equals','greater_than','contains','is_true'] },
    value:    { type: mongoose.Schema.Types.Mixed }
  }],

  // Time window: "3 triggers within 10 minutes"
  timeWindow: {
    enabled:  { type: Boolean, default: false },
    count:    { type: Number, default: 3 },
    minutes:  { type: Number, default: 10 }
  },

  // Actions to execute
  actions: [{
    type: {
      type: String,
      enum: ['send_email','send_slack','send_push','block_ip','create_incident','escalate','webhook']
    },
    config: { type: mongoose.Schema.Types.Mixed }
  }],

  // Execution history
  executionCount: { type: Number, default: 0 },
  lastExecuted:   { type: Date, default: null }
}, { timestamps: true });

module.exports = mongoose.model('Playbook', PlaybookSchema);

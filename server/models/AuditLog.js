const mongoose = require('mongoose');
const crypto = require('crypto');

// Each log entry hashes the previous one — tamper-evident chain
const AuditLogSchema = new mongoose.Schema({
  workspace:  { type: mongoose.Schema.Types.ObjectId, ref: 'Workspace' },
  actor:      { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  action:     { type: String, required: true }, // 'TRAP_CREATED', 'EVENT_VIEWED', 'REPORT_EXPORTED'
  resource:   { type: String },                 // 'Trap:abc123'
  detail:     { type: mongoose.Schema.Types.Mixed },
  ip:         { type: String },
  prevHash:   { type: String, required: true },
  hash:       { type: String, required: true, unique: true }
}, {
  timestamps: true
});

// Static method to append a new log entry
AuditLogSchema.statics.append = async function(data) {
  const last = await this.findOne({}, {}, { sort: { createdAt: -1 } });
  const prevHash = last ? last.hash : '0000000000000000';
  const payload  = JSON.stringify({ ...data, prevHash, ts: Date.now() });
  const hash     = crypto.createHash('sha256').update(payload).digest('hex');
  return await this.create({ ...data, prevHash, hash });
};

module.exports = mongoose.model('AuditLog', AuditLogSchema);

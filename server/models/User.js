const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

const UserSchema = new mongoose.Schema({
  name:      { type: String, required: true, trim: true },
  email:     { type: String, required: true, unique: true, lowercase: true },
  password:  { type: String, required: true, minlength: 8 },
  role:      { type: String, enum: ['admin', 'analyst', 'viewer'], default: 'analyst' },
  workspace: { type: mongoose.Schema.Types.ObjectId, ref: 'Workspace' },
  avatar:    { type: String, default: '' },
  lastLogin: { type: Date },
  isActive:  { type: Boolean, default: true },
  // Notification preferences
  notifications: {
    email:    { type: Boolean, default: true },
    slack:    { type: Boolean, default: false },
    push:     { type: Boolean, default: true },
    minLevel: { type: String, enum: ['low','medium','high','critical'], default: 'high' }
  }
}, { timestamps: true });

UserSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  this.password = await bcrypt.hash(this.password, 12);
  next();
});

UserSchema.methods.matchPassword = async function(entered) {
  return await bcrypt.compare(entered, this.password);
};

module.exports = mongoose.model('User', UserSchema);

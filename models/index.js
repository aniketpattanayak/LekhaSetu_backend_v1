// models/User.js
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

const UserSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    lowercase: true
  },
  password: {
    type: String,
    required: true,
    minlength: 6
  },
  displayName: {
    type: String,
    required: true,
    trim: true
  },
  role: {
    type: String,
    enum: ['admin', 'user', 'viewer'],
    default: 'user'
  },
  isActive: {
    type: Boolean,
    default: true
  },
  // Which sheet connections this user can access
  allowedConnections: [{
    type: mongoose.Schema.Types.ObjectId,
    ref: 'Connection'
  }],
  lastLogin: Date,
  createdAt: {
    type: Date,
    default: Date.now
  }
});

// Hash password before saving
UserSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  this.password = await bcrypt.hash(this.password, 12);
  next();
});

// Compare password method
UserSchema.methods.comparePassword = async function(candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

module.exports = mongoose.model('User', UserSchema);

// ─────────────────────────────────────────────────────────

// models/Connection.js
const ConnectionSchema = new mongoose.Schema({
  name: {
    type: String,
    required: true,
    trim: true
  },
  execUrl: {
    type: String,
    required: true,
    trim: true
  },
  apiKey: {
    type: String,
    trim: true
  },
  // Which user created this connection
  createdBy: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  isActive: {
    type: Boolean,
    default: true
  },
  lastSynced: Date,
  createdAt: {
    type: Date,
    default: Date.now
  }
});

const Connection = mongoose.model('Connection', ConnectionSchema);

// ─────────────────────────────────────────────────────────

// models/Session.js
const SessionSchema = new mongoose.Schema({
  user: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  token: {
    type: String,
    required: true
  },
  deviceInfo: {
    platform: String,  // ios / android
    deviceId: String,
    appVersion: String
  },
  createdAt: {
    type: Date,
    default: Date.now,
    expires: '7d'  // Auto-delete after 7 days
  }
});

const Session = mongoose.model('Session', SessionSchema);

module.exports = { User: mongoose.model('User', UserSchema), Connection, Session };

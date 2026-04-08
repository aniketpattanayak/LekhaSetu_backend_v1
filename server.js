require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const axios = require('axios');
const rateLimit = require('express-rate-limit');

const app = express();
app.use(cors());
app.use(express.json());
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, max: 100 }));

// ── MODELS (defined ONCE here — no separate models file needed) ──
const UserSchema = new mongoose.Schema({
  username:    { type: String, required: true, unique: true, trim: true, lowercase: true },
  password:    { type: String, required: true },
  displayName: { type: String, required: true },
  role:        { type: String, enum: ['admin','user','viewer'], default: 'user' },
  isActive:    { type: Boolean, default: true },
  lastLogin:   Date,
  createdAt:   { type: Date, default: Date.now }
});

const ConnectionSchema = new mongoose.Schema({
  name:       { type: String, required: true },
  execUrl:    { type: String, required: true },
  apiKey:     { type: String },
  createdBy:  { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  isActive:   { type: Boolean, default: true },
  lastSynced: Date,
  createdAt:  { type: Date, default: Date.now }
});

const SettingsSchema = new mongoose.Schema({
  userId:          { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, unique: true },
  currencyFormat:  { type: String, default: 'indian' },
  defaultFilter:   { type: String, default: '' },
  theme:           { type: String, default: 'dark' },
  updatedAt:       { type: Date, default: Date.now }
});

const User       = mongoose.model('User', UserSchema);
const Connection = mongoose.model('Connection', ConnectionSchema);
const Settings   = mongoose.model('Settings', SettingsSchema);

// ── CONNECT MONGODB ──
mongoose.connect(process.env.MONGODB_URI)
  .then(async () => {
    console.log('✅ MongoDB connected');
    const count = await User.countDocuments();
    if (count === 0) {
      const hashed = await bcrypt.hash('admin123', 12);
      await User.create({
        username: 'admin',
        password: hashed,
        displayName: 'Admin',
        role: 'admin'
      });
      console.log('✅ Default admin created → username: admin  password: admin123');
    } else {
      console.log(`✅ ${count} user(s) found in database`);
    }
  })
  .catch(err => console.error('❌ MongoDB connection error:', err.message));

// ── AUTH MIDDLEWARE ──
const auth = async (req, res, next) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ ok: false, error: 'No token provided' });
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = decoded.userId;
    req.userRole = decoded.role;
    next();
  } catch {
    return res.status(401).json({ ok: false, error: 'Invalid or expired token' });
  }
};

// ══════════════════════════════════════════════
// AUTH ROUTES
// ══════════════════════════════════════════════

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password)
      return res.status(400).json({ ok: false, error: 'Username and password required' });

    const user = await User.findOne({ username: username.toLowerCase().trim() });
    if (!user || !user.isActive)
      return res.status(401).json({ ok: false, error: 'Invalid credentials' });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch)
      return res.status(401).json({ ok: false, error: 'Invalid credentials' });

    user.lastLogin = new Date();
    await user.save();

    const token = jwt.sign(
      { userId: user._id, username: user.username, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
    );

    const connections = await Connection.find({ createdBy: user._id, isActive: true });
    const settings    = await Settings.findOne({ userId: user._id });

    res.json({
      ok: true,
      token,
      user: {
        id: user._id,
        username: user.username,
        displayName: user.displayName,
        role: user.role
      },
      connections: connections.map(c => ({
        id: c._id,
        name: c.name,
        execUrl: c.execUrl,
        lastSynced: c.lastSynced
      })),
      settings: settings || {}
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ ok: false, error: 'Server error' });
  }
});

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, password, displayName, role } = req.body;
    if (!username || !password || !displayName)
      return res.status(400).json({ ok: false, error: 'All fields required' });

    const existing = await User.findOne({ username: username.toLowerCase() });
    if (existing)
      return res.status(400).json({ ok: false, error: 'Username already exists' });

    const hashed = await bcrypt.hash(password, 12);
    const user = await User.create({
      username: username.toLowerCase(),
      password: hashed,
      displayName,
      role: role || 'user'
    });

    res.json({
      ok: true,
      user: { id: user._id, username: user.username, displayName: user.displayName }
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// GET /api/auth/me
app.get('/api/auth/me', auth, async (req, res) => {
  const user = await User.findById(req.userId).select('-password');
  res.json({ ok: true, user });
});

// POST /api/auth/change-password
app.post('/api/auth/change-password', auth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    const user = await User.findById(req.userId);
    const isMatch = await bcrypt.compare(currentPassword, user.password);
    if (!isMatch)
      return res.status(400).json({ ok: false, error: 'Current password is incorrect' });
    user.password = await bcrypt.hash(newPassword, 12);
    await user.save();
    res.json({ ok: true, message: 'Password changed successfully' });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ══════════════════════════════════════════════
// CONNECTION ROUTES
// ══════════════════════════════════════════════

// GET /api/connections
app.get('/api/connections', auth, async (req, res) => {
  const connections = await Connection.find({ createdBy: req.userId, isActive: true });
  res.json({ ok: true, connections });
});

// POST /api/connections
app.post('/api/connections', auth, async (req, res) => {
  try {
    const { name, execUrl, apiKey } = req.body;
    if (!name || !execUrl)
      return res.status(400).json({ ok: false, error: 'Name and URL required' });
    const conn = await Connection.create({ name, execUrl, apiKey, createdBy: req.userId });
    res.json({ ok: true, connection: { id: conn._id, name: conn.name, execUrl: conn.execUrl } });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// PUT /api/connections/:id
app.put('/api/connections/:id', auth, async (req, res) => {
  try {
    const conn = await Connection.findOneAndUpdate(
      { _id: req.params.id, createdBy: req.userId },
      { ...req.body },
      { new: true }
    );
    if (!conn) return res.status(404).json({ ok: false, error: 'Connection not found' });
    res.json({ ok: true, connection: conn });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// DELETE /api/connections/:id
app.delete('/api/connections/:id', auth, async (req, res) => {
  await Connection.findOneAndUpdate(
    { _id: req.params.id, createdBy: req.userId },
    { isActive: false }
  );
  res.json({ ok: true });
});

// POST /api/connections/test
app.post('/api/connections/test', auth, async (req, res) => {
  try {
    const { execUrl } = req.body;
    await axios.get(`${execUrl}?action=getData`, { timeout: 10000 });
    res.json({ ok: true, message: 'Connection successful' });
  } catch (err) {
    res.status(400).json({ ok: false, error: 'Cannot reach URL: ' + err.message });
  }
});

// ══════════════════════════════════════════════
// SETTINGS ROUTES
// ══════════════════════════════════════════════

// GET /api/settings
app.get('/api/settings', auth, async (req, res) => {
  const settings = await Settings.findOne({ userId: req.userId });
  res.json({ ok: true, settings: settings || {} });
});

// PUT /api/settings
app.put('/api/settings', auth, async (req, res) => {
  try {
    const settings = await Settings.findOneAndUpdate(
      { userId: req.userId },
      { ...req.body, userId: req.userId, updatedAt: new Date() },
      { upsert: true, new: true }
    );
    res.json({ ok: true, settings });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ══════════════════════════════════════════════
// DATA PROXY ROUTES (fetch from Google Sheet)
// ══════════════════════════════════════════════

// GET /api/data/outstanding/:connectionId
app.get('/api/data/outstanding/:connectionId', auth, async (req, res) => {
  try {
    const conn = await Connection.findOne({
      _id: req.params.connectionId,
      createdBy: req.userId
    });
    if (!conn) return res.status(404).json({ ok: false, error: 'Connection not found' });

    const response = await axios.get(
      `${conn.execUrl}?action=getSheet&sheet=Outstanding`,
      { timeout: 30000 }
    );
    conn.lastSynced = new Date();
    await conn.save();
    res.json({ ok: true, data: response.data, lastSynced: conn.lastSynced });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// GET /api/data/sheet/:connectionId/:sheetName
app.get('/api/data/sheet/:connectionId/:sheetName', auth, async (req, res) => {
  try {
    const conn = await Connection.findOne({
      _id: req.params.connectionId,
      createdBy: req.userId
    });
    if (!conn) return res.status(404).json({ ok: false, error: 'Connection not found' });

    const response = await axios.get(
      `${conn.execUrl}?action=getSheet&sheet=${encodeURIComponent(req.params.sheetName)}`,
      { timeout: 30000 }
    );
    res.json({ ok: true, data: response.data });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ══════════════════════════════════════════════
// HEALTH CHECK
// ══════════════════════════════════════════════
app.get('/health', (req, res) => {
  res.json({ ok: true, service: 'LekhaSetu API', version: '1.0.0', time: new Date().toISOString() });
});

// ══════════════════════════════════════════════
// START SERVER
// ══════════════════════════════════════════════
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 LekhaSetu Backend running on port ${PORT}`);
});
require('dotenv').config();
const path = require('path');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const rateLimit = require('express-rate-limit');
const { Client } = require('discord.js-selfbot-v13');
const { joinVoiceChannel } = require('@discordjs/voice');
const { db, encrypt, decrypt } = require('./database');

const app = express();
app.set('trust proxy', 1);              // Render sits behind a proxy
app.use(express.json());

// Serve static files from the 'public' folder
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  secret: process.env.SESSION_SECRET || 'dev',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production'   // HTTPS on Render
  }
}));

// ---- Root Route Fix ----
// This tells Express what to show when someone visits the main URL (/)
app.get('/', (req, res) => {
  // If already logged in, send to dashboard, otherwise send to login
  if (req.session.userId) {
    res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
  } else {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
  }
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  message: { error: 'Too many login attempts' }
});

// ---- Seed admin on first run ----
const adminExists = db.prepare("SELECT id FROM users WHERE role='admin'").get();
if (!adminExists) {
  const hash = bcrypt.hashSync('admin123', 12);
  db.prepare("INSERT INTO users (username, password_hash, role) VALUES (?,?,?)")
    .run('admin', hash, 'admin');
  console.log('Seeded admin / admin123 — change immediately');
}

// ---- Auth middleware ----
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  next();
}
function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.session.role)) return res.status(403).json({ error: 'Forbidden' });
    next();
  };
}

// ---- Login / logout ----
app.post('/api/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!user || !user.enabled) return res.status(401).json({ error: 'Invalid credentials' });
  if (user.expiry_at && new Date(user.expiry_at) < new Date())
    return res.status(403).json({ error: 'Account expired' });
  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
  req.session.userId = user.id;
  req.session.role = user.role;
  res.json({ success: true, role: user.role });
});

app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));

// ---- Bot manager (in-memory) ----
const clients = new Map();   // botId (number) → Client

async function connectBot(botId) {
  const row = db.prepare('SELECT * FROM bots WHERE id=?').get(botId);
  if (!row) throw new Error('Bot not found');
  const token = decrypt(row.token_encrypted);
  const client = new Client({ checkUpdate: false });
  await client.login(token).catch(e => { throw new Error('Login failed: ' + e.message); });
  clients.set(botId, client);
  db.prepare("UPDATE bots SET bot_name=?, bot_id=?, status='online' WHERE id=?")
    .run(client.user.username, client.user.id, botId);
  
  client.on('disconnect', () => {
    clients.delete(botId);
    db.prepare("UPDATE bots SET status='offline' WHERE id=?").run(botId);
  });
  return client;
}

// Add token (admin only)
app.post('/api/bots', requireAuth, requireRole('admin'), async (req, res) => {
  const { token } = req.body;
  if (!token) return res.status(400).json({ error: 'Token required' });
  const info = db.prepare("INSERT INTO bots (owner_id, token_encrypted) VALUES (?,?)")
    .run(req.session.userId, encrypt(token));
  const botId = info.lastInsertRowid;
  try {
    await connectBot(botId);
    res.json({ ok: true, id: botId });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// List bots
app.get('/api/bots', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT id, bot_name, bot_id, status, owner_id FROM bots').all();
  res.json(rows);
});

// Join voice
app.post('/api/bots/:id/join', requireAuth, async (req, res) => {
  const { channelId, guildId } = req.body;
  const client = clients.get(Number(req.params.id));
  if (!client) return res.status(400).json({ error: 'Bot not connected' });
  try {
    const channel = await client.channels.fetch(channelId);
    joinVoiceChannel({
      channelId: channel.id,
      guildId: guildId || channel.guild.id,
      adapterCreator: channel.guild.voiceAdapterCreator
    });
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// ---- Start ----
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on 0.0.0.0:${PORT}`);
});

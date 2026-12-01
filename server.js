'use strict';

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const express = require('express');
const session = require('express-session');
const multer = require('multer');

const db = require('./db');

const PORT = Number(process.env.PORT) || 3000;
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const PUBLIC_DIR = path.join(__dirname, 'public');
const SESSION_TTL = 7 * 24 * 60 * 60 * 1000;
const COOKIE_SECURE = process.env.COOKIE_SECURE === '1';
const MAX_AVATAR_BYTES = 2 * 1024 * 1024;

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const USERNAME_RE = /^[a-zA-Z0-9_]{3,20}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const app = express();
app.disable('x-powered-by');

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; " +
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
  );
  next();
});

app.use((req, res, next) => {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const origin = req.headers.origin;
  if (!origin) return next();
  let host;
  try { host = new URL(origin).host; } catch { return res.status(403).json({ error: 'Bad origin.' }); }
  if (host !== req.headers.host) return res.status(403).json({ error: 'Cross-origin request blocked.' });
  next();
});

app.use(express.json({ limit: '64kb' }));

class SQLiteStore extends session.Store {
  constructor(ttl) {
    super();
    this.ttl = ttl;
    this.stGet   = db.prepare('SELECT data FROM sessions WHERE sid = ? AND expires_at > ?');
    this.stSet   = db.prepare(`
      INSERT INTO sessions (sid, data, expires_at) VALUES (?, ?, ?)
      ON CONFLICT(sid) DO UPDATE SET data = excluded.data, expires_at = excluded.expires_at
    `);
    this.stDel   = db.prepare('DELETE FROM sessions WHERE sid = ?');
    this.stTouch = db.prepare('UPDATE sessions SET expires_at = ? WHERE sid = ?');
    this.stSweep = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');
    setInterval(() => {
      try { this.stSweep.run(Date.now()); } catch { }
    }, 60 * 60 * 1000).unref();
  }
  get(sid, cb) {
    try {
      const row = this.stGet.get(sid, Date.now());
      cb(null, row ? JSON.parse(row.data) : null);
    } catch (err) { cb(err); }
  }
  set(sid, data, cb) {
    try { this.stSet.run(sid, JSON.stringify(data), Date.now() + this.ttl); cb && cb(null); }
    catch (err) { cb && cb(err); }
  }
  destroy(sid, cb) {
    try { this.stDel.run(sid); cb && cb(null); }
    catch (err) { cb && cb(err); }
  }
  touch(sid, data, cb) {
    try { this.stTouch.run(Date.now() + this.ttl, sid); cb && cb(null); }
    catch (err) { cb && cb(err); }
  }
}

app.use(session({
  name: 'nimbus.sid',
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  store: new SQLiteStore(SESSION_TTL),
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: COOKIE_SECURE,
    maxAge: SESSION_TTL
  }
}));

const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

function hashPassword(password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString('hex');
    crypto.scrypt(password, salt, SCRYPT.keylen, SCRYPT, (err, dk) => {
      if (err) return reject(err);
      resolve({ salt, hash: dk.toString('hex') });
    });
  });
}

function verifyPassword(password, salt, storedHex) {
  return new Promise((resolve, reject) => {
    const stored = Buffer.from(storedHex, 'hex');
    if (!stored.length) return resolve(false);
    crypto.scrypt(password, salt, stored.length, SCRYPT, (err, dk) => {
      if (err) return reject(err);
      resolve(dk.length === stored.length && crypto.timingSafeEqual(dk, stored));
    });
  });
}

const buckets = new Map();
function rateLimit(max, windowMs) {
  return (req, res, next) => {
    const key = req.ip || 'unknown';
    const now = Date.now();
    let rec = buckets.get(key);
    if (!rec || now >= rec.reset) {
      rec = { count: 0, reset: now + windowMs };
      buckets.set(key, rec);
    }
    rec.count += 1;
    if (rec.count > max) {
      res.setHeader('Retry-After', Math.ceil((rec.reset - now) / 1000));
      return res.status(429).json({ error: 'Too many attempts. Try again shortly.' });
    }
    next();
  };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of buckets) if (now >= v.reset) buckets.delete(k);
}, 5 * 60 * 1000).unref();

const asyncHandler = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const getUserById = db.prepare('SELECT * FROM users WHERE id = ?');

function publicUser(row) {
  return {
    username: row.username,
    displayName: row.display_name || row.username,
    email: row.email,
    bio: row.bio,
    avatar: row.avatar,
    createdAt: row.created_at
  };
}

function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) return res.status(401).json({ error: 'Not authenticated.' });
  const row = getUserById.get(req.session.userId);
  if (!row) return req.session.destroy(() => res.status(401).json({ error: 'Not authenticated.' }));
  req.user = row;
  next();
}

function startSession(req, userId) {
  return new Promise((resolve, reject) => {
    req.session.regenerate(err => {
      if (err) return reject(err);
      req.session.userId = userId;
      req.session.save(err2 => (err2 ? reject(err2) : resolve()));
    });
  });
}

function deleteAvatarFile(avatarUrl) {
  if (!avatarUrl || !avatarUrl.startsWith('/uploads/')) return;
  const name = path.basename(avatarUrl);
  if (!name || name.startsWith('.')) return;
  fs.unlink(path.join(UPLOAD_DIR, name), () => { });
}

const isStr = v => typeof v === 'string';
const MIME_EXT = { 'image/png': '.png', 'image/jpeg': '.jpg', 'image/webp': '.webp', 'image/gif': '.gif' };

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
    filename: (_req, file, cb) => {
      const ext = MIME_EXT[file.mimetype] || '.bin';
      cb(null, crypto.randomBytes(16).toString('hex') + ext);
    }
  }),
  limits: { fileSize: MAX_AVATAR_BYTES, files: 1 },
  fileFilter: (_req, file, cb) => {
    if (MIME_EXT[file.mimetype]) return cb(null, true);
    cb(new Error('Unsupported image type.'));
  }
});

const authLimiter = rateLimit(10, 15 * 60 * 1000);

app.post('/api/register', authLimiter, asyncHandler(async (req, res) => {
  const { username, email, password } = req.body || {};
  if (!isStr(username) || !USERNAME_RE.test(username.trim())) return res.status(400).json({ error: 'Invalid username.' });
  if (!isStr(email) || email.length > 254 || !EMAIL_RE.test(email.trim())) return res.status(400).json({ error: 'Invalid email.' });
  if (!isStr(password) || password.length < 8 || password.length > 200) return res.status(400).json({ error: 'Invalid password.' });

  const name = username.trim();
  const mail = email.trim();
  const nameKey = name.toLowerCase();
  const mailKey = mail.toLowerCase();

  const clash = db.prepare('SELECT username_key, email_key FROM users WHERE username_key = ? OR email_key = ?').get(nameKey, mailKey);
  if (clash) return res.status(409).json({ error: clash.username_key === nameKey ? 'Username taken.' : 'Email registered.' });

  const { salt, hash } = await hashPassword(password);
  let info;
  try {
    info = db.prepare(`
      INSERT INTO users (username, username_key, email, email_key, salt, hash, display_name, bio, avatar, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, '', '', ?)
    `).run(name, nameKey, mail, mailKey, salt, hash, name, Date.now());
  } catch (err) {
    if (String(err.code).startsWith('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'Conflict.' });
    throw err;
  }
  await startSession(req, info.lastInsertRowid);
  res.status(201).json({ user: publicUser(getUserById.get(info.lastInsertRowid)) });
}));

app.post('/api/login', authLimiter, asyncHandler(async (req, res) => {
  const { login, password } = req.body || {};
  if (!isStr(login) || !isStr(password) || !login.trim() || !password) return res.status(400).json({ error: 'Missing fields.' });

  const key = login.trim().toLowerCase();
  const row = db.prepare('SELECT * FROM users WHERE username_key = ? OR email_key = ?').get(key, key);
  const ok = row ? await verifyPassword(password, row.salt, row.hash) : (await hashPassword(password), false);

  if (!row || !ok) return res.status(401).json({ error: 'Invalid credentials.' });
  await startSession(req, row.id);
  res.json({ user: publicUser(row) });
}));

app.post('/api/logout', (req, res) => {
  if (!req.session) return res.status(204).end();
  req.session.destroy(() => {
    res.clearCookie('nimbus.sid');
    res.status(204).end();
  });
});

app.get('/api/me', (req, res) => {
  if (!req.session || !req.session.userId) return res.status(401).json({ error: 'Not authenticated.' });
  const row = getUserById.get(req.session.userId);
  if (!row) return res.status(401).json({ error: 'Not authenticated.' });
  res.json({ user: publicUser(row) });
});

app.patch('/api/profile', requireAuth, asyncHandler(async (req, res) => {
  const { displayName, email, bio } = req.body || {};
  const nextName = isStr(displayName) ? displayName.trim() : req.user.display_name;
  const nextMail = isStr(email) ? email.trim() : req.user.email;
  const nextBio = isStr(bio) ? bio.trim() : req.user.bio;

  if (nextName.length > 40) return res.status(400).json({ error: 'Name too long.' });
  if (nextMail.length > 254 || !EMAIL_RE.test(nextMail)) return res.status(400).json({ error: 'Invalid email.' });
  if (nextBio.length > 280) return res.status(400).json({ error: 'Bio too long.' });

  const mailKey = nextMail.toLowerCase();
  const taken = db.prepare('SELECT 1 FROM users WHERE email_key = ? AND id <> ?').get(mailKey, req.user.id);
  if (taken) return res.status(409).json({ error: 'Email used.' });

  db.prepare('UPDATE users SET display_name = ?, email = ?, email_key = ?, bio = ? WHERE id = ?')
    .run(nextName || req.user.username, nextMail, mailKey, nextBio, req.user.id);
  res.json({ user: publicUser(getUserById.get(req.user.id)) });
}));

app.post('/api/profile/avatar', requireAuth, upload.single('avatar'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No image.' });
  const url = '/uploads/' + req.file.filename;
  const previous = req.user.avatar;
  db.prepare('UPDATE users SET avatar = ? WHERE id = ?').run(url, req.user.id);
  if (previous && previous !== url) deleteAvatarFile(previous);
  res.json({ user: publicUser(getUserById.get(req.user.id)) });
});

app.post('/api/profile/password', requireAuth, authLimiter, asyncHandler(async (req, res) => {
  const { current, next } = req.body || {};
  if (!isStr(current) || !isStr(next)) return res.status(400).json({ error: 'Missing.' });
  if (next.length < 8 || next.length > 200) return res.status(400).json({ error: 'New password invalid.' });
  if (!(await verifyPassword(current, req.user.salt, req.user.hash))) return res.status(403).json({ error: 'Wrong password.' });

  const { salt, hash } = await hashPassword(next);
  db.prepare('UPDATE users SET salt = ?, hash = ? WHERE id = ?').run(salt, hash, req.user.id);
  const keep = req.sessionID;

  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Session fail.' });
    req.session.userId = req.user.id;
    req.session.save(() => {
      const rows = db.prepare('SELECT sid, data FROM sessions').all();
      for (const r of rows) {
        if (r.sid === keep) continue;
        try { if (JSON.parse(r.data).userId === req.user.id) db.prepare('DELETE FROM sessions WHERE sid = ?').run(r.sid); } catch {}
      }
      res.json({ ok: true });
    });
  });
}));

app.delete('/api/account', requireAuth, (req, res) => {
  const avatar = req.user.avatar;
  const id = req.user.id;
  db.prepare('DELETE FROM users WHERE id = ?').run(id);
  const rows = db.prepare('SELECT sid, data FROM sessions').all();
  for (const r of rows) {
    try { if (JSON.parse(r.data).userId === id) db.prepare('DELETE FROM sessions WHERE sid = ?').run(r.sid); } catch {}
  }
  deleteAvatarFile(avatar);
  req.session.destroy(() => { res.clearCookie('nimbus.sid'); res.status(204).end(); });
});

app.use('/uploads', express.static(UPLOAD_DIR));
app.use(express.static(PUBLIC_DIR, { extensions: ['html'] }));
app.use('/api', (_req, res) => res.status(404).json({ error: 'Unknown endpoint.' }));

app.use((err, _req, res, next) => {
  if (res.headersSent) return next(err);
  if (err instanceof multer.MulterError) return res.status(400).json({ error: err.message });
  console.error('[server]', err);
  res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, () => console.log(`Nimbus on http://localhost:${PORT}`));
const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const os = require('os');

const PORT = process.env.PORT || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'data', 'erp.db');
fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
const db = new Database(DB_FILE);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS docs(col TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY(col,id));
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, username TEXT NOT NULL UNIQUE, hash TEXT NOT NULL, role TEXT NOT NULL, perms TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL);
INSERT OR IGNORE INTO meta VALUES('ver',1);
`);

const ALL = ['dash', 'cust', 'prod', 'permits', 'inv', 'invEdit', 'del'];
const WRITE = { customers: ['cust'], products: ['prod', 'permits', 'inv'], techs: ['permits'], invoices: ['inv'], permits: ['permits'] };
const MIN_PIN = 6;

const bump = () => db.prepare('UPDATE meta SET v=v+1 WHERE k=?').run('ver');
const ver = () => db.prepare('SELECT v FROM meta WHERE k=?').get('ver').v;
const permsOf = u => (u.role === 'admin' ? ALL : JSON.parse(u.perms || '[]'));
const has = (u, k) => permsOf(u).includes(k);
const pub = u => ({ id: u.id, name: u.name, user: u.username, role: u.role, perms: permsOf(u) });
const cookieOf = (req, n) => {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === n) return v.join('=');
  }
};

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => { req.body = req.body || {}; next(); });
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' });
  next();
});

function startSession(req, res, uid) {
  const t = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(t, uid, Date.now());
  res.append('Set-Cookie', `sid=${t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${30 * 86400}${req.secure ? '; Secure' : ''}`);
}
function auth(req, res, next) {
  const t = cookieOf(req, 'sid');
  const u = t && db.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.created>?').get(t, Date.now() - 30 * 86400000);
  if (!u) return res.status(401).json({ error: 'غير مسجّل الدخول' });
  req.user = u;
  next();
}
const adminOnly = (req, res, next) => (req.user.role === 'admin' ? next() : res.status(403).json({ error: 'للأدمن فقط' }));

const tries = new Map();
function throttled(req, res) {
  const now = Date.now(), a = (tries.get(req.ip) || []).filter(t => now - t < 15 * 60000);
  if (a.length >= 10) { res.status(429).json({ error: 'محاولات كثيرة، حاول بعد قليل' }); return true; }
  a.push(now); tries.set(req.ip, a);
  return false;
}
const str = (v, n = 100) => (typeof v === 'string' ? v.trim().slice(0, n) : '');

app.get('/api/me', (req, res) => {
  const t = cookieOf(req, 'sid');
  const u = t && db.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.created>?').get(t, Date.now() - 30 * 86400000);
  const n = db.prepare('SELECT COUNT(*) c FROM users').get().c;
  res.json({ user: u ? pub(u) : null, needSetup: n === 0 });
});

app.post('/api/setup', (req, res) => {
  if (db.prepare('SELECT COUNT(*) c FROM users').get().c > 0) return res.status(403).json({ error: 'تم إنشاء الأدمن من قبل' });
  const name = str(req.body.name), user = str(req.body.user, 50), pin = String(req.body.pin || '');
  if (!name || !user || pin.length < MIN_PIN) return res.status(400).json({ error: `اكتب الاسم واسم المستخدم ورقمًا سريًا من ${MIN_PIN} خانات على الأقل` });
  const r = db.prepare('INSERT INTO users(name,username,hash,role,perms) VALUES(?,?,?,?,?)').run(name, user, bcrypt.hashSync(pin, 10), 'admin', null);
  startSession(req, res, r.lastInsertRowid);
  res.json({ user: pub(db.prepare('SELECT * FROM users WHERE id=?').get(r.lastInsertRowid)) });
});

app.post('/api/login', (req, res) => {
  if (throttled(req, res)) return;
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(str(req.body.user, 50));
  if (!u || !bcrypt.compareSync(String(req.body.pin || ''), u.hash)) return res.status(401).json({ error: 'اسم المستخدم أو الرقم السري غير صحيح' });
  tries.delete(req.ip);
  startSession(req, res, u.id);
  res.json({ user: pub(u) });
});

app.post('/api/logout', (req, res) => {
  const t = cookieOf(req, 'sid');
  if (t) db.prepare('DELETE FROM sessions WHERE token=?').run(t);
  res.append('Set-Cookie', 'sid=; HttpOnly; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/version', auth, (req, res) => res.json({ ver: ver() }));

app.get('/api/data', auth, (req, res) => {
  const out = { ver: ver() };
  for (const c of Object.keys(WRITE)) {
    out[c] = db.prepare('SELECT data FROM docs WHERE col=? ORDER BY CAST(id AS INTEGER)').all(c).map(r => JSON.parse(r.data));
  }
  res.json(out);
});

app.put('/api/docs/:col/:id', auth, (req, res) => {
  const { col, id } = req.params, u = req.user, body = req.body;
  if (!WRITE[col]) return res.status(404).json({ error: 'غير موجود' });
  if (!body || typeof body !== 'object' || Array.isArray(body) || String(body.id) !== id) return res.status(400).json({ error: 'بيانات غير صالحة' });
  if (JSON.stringify(body).length > 200000) return res.status(400).json({ error: 'الحجم كبير' });
  if (!WRITE[col].some(k => has(u, k))) return res.status(403).json({ error: 'ليس لديك صلاحية' });
  const ex = db.prepare('SELECT data FROM docs WHERE col=? AND id=?').get(col, id);
  if (ex && col === 'invoices' && !has(u, 'invEdit')) return res.status(403).json({ error: 'ليس لديك صلاحية تعديل الفواتير' });
  const doc = db.transaction(() => {
    const d = { ...body };
    const old = ex ? JSON.parse(ex.data) : null;
    if (col === 'invoices' || col === 'permits') {
      if (old) { d.no = old.no; d.by = old.by; if (col === 'invoices') d.edited = u.name; }
      else {
        const q = col === 'invoices'
          ? db.prepare("SELECT COALESCE(MAX(json_extract(data,'$.no')),0) m FROM docs WHERE col='invoices'").get()
          : db.prepare("SELECT COALESCE(MAX(json_extract(data,'$.no')),0) m FROM docs WHERE col='permits' AND json_extract(data,'$.type')=?").get(d.type === 'in' ? 'in' : 'out');
        d.no = q.m + 1;
        d.by = u.name;
      }
    }
    db.prepare('INSERT INTO docs(col,id,data) VALUES(?,?,?) ON CONFLICT(col,id) DO UPDATE SET data=excluded.data').run(col, id, JSON.stringify(d));
    bump();
    return d;
  })();
  res.json(doc);
});

app.delete('/api/docs/:col/:id', auth, (req, res) => {
  const { col, id } = req.params;
  if (!WRITE[col]) return res.status(404).json({ error: 'غير موجود' });
  if (!has(req.user, 'del')) return res.status(403).json({ error: 'ليس لديك صلاحية الحذف' });
  db.prepare('DELETE FROM docs WHERE col=? AND id=?').run(col, id);
  bump();
  res.json({ ok: true });
});

app.get('/api/users', auth, adminOnly, (req, res) => res.json(db.prepare('SELECT * FROM users ORDER BY id').all().map(pub)));

app.post('/api/users', auth, adminOnly, (req, res) => {
  const name = str(req.body.name), user = str(req.body.user, 50), pin = String(req.body.pin || '');
  const perms = (Array.isArray(req.body.perms) ? req.body.perms : []).filter(k => ALL.includes(k));
  if (!name || !user || pin.length < MIN_PIN) return res.status(400).json({ error: `اكتب الاسم واسم المستخدم ورقمًا سريًا من ${MIN_PIN} خانات على الأقل` });
  if (db.prepare('SELECT 1 FROM users WHERE username=?').get(user)) return res.status(400).json({ error: 'اسم المستخدم مستخدم بالفعل' });
  db.prepare('INSERT INTO users(name,username,hash,role,perms) VALUES(?,?,?,?,?)').run(name, user, bcrypt.hashSync(pin, 10), 'emp', JSON.stringify(perms));
  res.json({ ok: true });
});

app.patch('/api/users/:id', auth, adminOnly, (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(req.params.id);
  if (!u) return res.status(404).json({ error: 'غير موجود' });
  if (Array.isArray(req.body.perms) && u.role !== 'admin') {
    db.prepare('UPDATE users SET perms=? WHERE id=?').run(JSON.stringify(req.body.perms.filter(k => ALL.includes(k))), u.id);
  }
  if (req.body.pin !== undefined) {
    const pin = String(req.body.pin);
    if (pin.length < MIN_PIN) return res.status(400).json({ error: `الرقم السري ${MIN_PIN} خانات على الأقل` });
    db.prepare('UPDATE users SET hash=? WHERE id=?').run(bcrypt.hashSync(pin, 10), u.id);
    const keep = cookieOf(req, 'sid');
    db.prepare('DELETE FROM sessions WHERE user_id=? AND token<>?').run(u.id, u.id === req.user.id ? keep : '');
  }
  res.json({ ok: true });
});

app.delete('/api/users/:id', auth, adminOnly, (req, res) => {
  if (Number(req.params.id) === req.user.id) return res.status(400).json({ error: 'لا يمكنك حذف حسابك' });
  db.prepare('DELETE FROM sessions WHERE user_id=?').run(req.params.id);
  db.prepare('DELETE FROM users WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

app.get('/api/backup', auth, adminOnly, async (req, res) => {
  const tmp = path.join(os.tmpdir(), `erp-backup-${Date.now()}.db`);
  await db.backup(tmp);
  const stamp = new Date().toISOString().slice(0, 10);
  res.download(tmp, `erp-backup-${stamp}.db`, () => fs.unlink(tmp, () => {}));
});

app.use(express.static(path.join(__dirname, 'public')));
app.listen(PORT, () => console.log(`ERP server running on port ${PORT} (db: ${DB_FILE})`));

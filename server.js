import express from 'express';
import { WebSocketServer } from 'ws';
import QRCode from 'qrcode';
import nodemailer from 'nodemailer';
import { OAuth2Client } from 'google-auth-library';
import { createHmac, randomInt, randomBytes, timingSafeEqual } from 'crypto';
import { resolveMx } from 'dns/promises';

const { PORT = 3000, SECRET = randomBytes(32).toString('hex'), GOOGLE_CLIENT_ID = '', SMTP_URL, MAIL_FROM } = process.env;
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));

const sign = email => {
  const body = Buffer.from(JSON.stringify({ email, exp: Date.now() + 30 * 864e5 })).toString('base64url');
  return body + '.' + createHmac('sha256', SECRET).update(body).digest('base64url');
};
const verify = token => {
  const [body, mac = ''] = String(token || '').split('.');
  const good = createHmac('sha256', SECRET).update(body || '').digest('base64url');
  if (mac.length !== good.length || !timingSafeEqual(Buffer.from(mac), Buffer.from(good))) return null;
  const data = JSON.parse(Buffer.from(body, 'base64url'));
  return data.exp > Date.now() ? data.email : null;
};

const hits = new Map();
const limited = (key, max, ms = 600000) => {
  const now = Date.now(), list = (hits.get(key) || []).filter(t => now - t < ms);
  list.push(now); hits.set(key, list);
  return list.length > max;
};

const fake = new Set(['mailinator.com','yopmail.com','guerrillamail.com','10minutemail.com','temp-mail.org','tempmail.com','trashmail.com','sharklasers.com','getnada.com','maildrop.cc']);
const otps = new Map();
const mailer = SMTP_URL && nodemailer.createTransport(SMTP_URL);

app.get('/', (req, res) => res.sendFile('index.html', { root: process.cwd() }));
app.get('/s/:code', (req, res) => res.send('لە ئەپی Mirror ەوە ئەم QR ە سکان بکە.'));
app.get('/api/config', (req, res) => res.json({ google: GOOGLE_CLIENT_ID }));

app.post('/api/email', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const domain = email.split('@')[1];
  if (!/^[^\s@,;]+@[^\s@,;]+\.[a-z]{2,}$/.test(email) || fake.has(domain))
    return res.status(400).json({ error: 'ئیمەیڵێکی ڕاستەقینە بنووسە' });
  if (limited('ip' + req.ip, 5) || limited(email, 3)) return res.status(429).json({ error: 'کەمێک چاوەڕێ بکە' });
  const mx = await resolveMx(domain).catch(() => []);
  if (!mx.length) return res.status(400).json({ error: 'ئەم ئیمەیڵە بوونی نییە' });
  if (!mailer) return res.status(500).json({ error: 'SMTP ڕێک نەخراوە' });
  const code = String(randomInt(100000, 1000000));
  otps.set(email, { code, exp: Date.now() + 600000, tries: 0 });
  try {
    await mailer.sendMail({ from: MAIL_FROM, to: email, subject: 'کۆدی Mirror', text: `کۆدەکەت: ${code}` });
    res.json({ ok: true });
  } catch { res.status(500).json({ error: 'ناردنی ئیمەیڵ سەرنەکەوت' }); }
});

app.post('/api/verify', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), o = otps.get(email);
  if (!o || o.exp < Date.now() || ++o.tries > 5 || o.code !== String(req.body.code))
    return res.status(400).json({ error: 'کۆدەکە هەڵەیە یان بەسەرچووە' });
  otps.delete(email);
  res.json({ token: sign(email), email });
});

app.post('/api/google', async (req, res) => {
  try {
    const ticket = await new OAuth2Client().verifyIdToken({ idToken: req.body.credential, audience: GOOGLE_CLIENT_ID });
    const p = ticket.getPayload();
    if (!p.email_verified) throw 0;
    res.json({ token: sign(p.email.toLowerCase()), email: p.email });
  } catch { res.status(401).json({ error: 'چوونەژوورەوە سەرنەکەوت' }); }
});

const rooms = new Map(); // code -> { viewer, app, email, exp }

app.post('/api/auto', (req, res) => {
  const email = verify(req.headers.authorization?.slice(7));
  if (!email) return res.status(401).json({});
  const found = [...rooms].reverse().find(([, r]) => r.email === email && !r.app && r.exp > Date.now());
  res.json({ code: found?.[0] || null });
});

async function newRoom(viewer) {
  rooms.delete(viewer.code);
  let code;
  do code = String(randomInt(100000, 1000000)); while (rooms.has(code));
  viewer.code = code;
  rooms.set(code, { viewer, email: viewer.email, exp: Date.now() + 300000 });
  const qr = await QRCode.toDataURL(`${viewer.origin}/s/${code}`, { width: 440, margin: 1 });
  viewer.send(JSON.stringify({ code, qr }));
}

const server = app.listen(PORT);
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 3e6 });
wss.on('connection', (ws, req) => {
  const q = new URL(req.url, 'http://x').searchParams;
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',').pop().trim();
  ws.on('error', () => {});
  if (q.get('role') === 'app') {
    const room = rooms.get(q.get('code'));
    if (!room || room.app || room.exp < Date.now() || limited('ws' + ip, 20)) return ws.close(1008);
    room.app = ws; // one time only
    room.viewer.send(JSON.stringify({ live: true }));
    ws.on('message', (data, binary) => {
      if (binary && room.viewer.readyState === 1 && room.viewer.bufferedAmount < 2e6) room.viewer.send(data);
    });
    ws.on('close', () => { if (room.viewer.readyState === 1) newRoom(room.viewer); });
  } else {
    ws.email = verify(q.get('token'));
    ws.origin = `${req.headers['x-forwarded-proto'] || 'http'}://${req.headers.host}`;
    newRoom(ws);
    const timer = setInterval(() => {
      ws.ping();
      const r = rooms.get(ws.code);
      if (r && !r.app && r.exp < Date.now()) newRoom(ws);
    }, 25000);
    ws.on('close', () => { clearInterval(timer); rooms.get(ws.code)?.app?.close(); rooms.delete(ws.code); });
  }
});

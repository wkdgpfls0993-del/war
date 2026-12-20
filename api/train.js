// Shared train-conductor schedules for the alliance guide (Vercel serverless function).
// One schedule per alliance: ?team=nvll (default) or ?team=reva.
//   GET  /api/train?team=…                       -> { data, updatedAt } (data is null until the first save)
//   POST /api/train?team=… { password, check }   -> 200 if the password is right (used by the Unlock button)
//   POST /api/train?team=… { password, data }    -> saves that alliance's schedule for everyone
// Needs these environment variables in Vercel:
//   KV_REST_API_URL / KV_REST_API_TOKEN (added automatically when an Upstash Redis database is connected;
//   UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN also work)
//   TRAIN_EDIT_PASSWORD       (NVLL edit password; never sent to browsers)
//   TRAIN_EDIT_PASSWORD_REVA  (REVA edit password; until it is set, REVA can't be edited)
const crypto = require('crypto');

const TEAMS = {
  nvll: { key: 'nvll:train:v1', pwEnv: 'TRAIN_EDIT_PASSWORD' },  /* existing NVLL data stays where it was */
  reva: { key: 'reva:train:v1', pwEnv: 'TRAIN_EDIT_PASSWORD_REVA' }
};
const MAX_BYTES = 200000;      // whole saved record
const MAX_FAILS = 20;          // wrong passwords per IP ...
const FAIL_WINDOW = 15 * 60;   // ... within 15 minutes

const REDIS_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const REDIS_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

async function redis(cmd) {
  const r = await fetch(REDIS_URL, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + REDIS_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd)
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(j.error || 'redis ' + r.status);
  return j.result;
}

function teamOf(req) {
  const q = req.query && req.query.team;
  const t = String(Array.isArray(q) ? q[0] : q || 'nvll').toLowerCase();
  return TEAMS[t] ? TEAMS[t] : null;
}

function passwordOk(team, pw) {
  const want = process.env[team.pwEnv] || '';
  if (!want || typeof pw !== 'string') return false;
  const a = crypto.createHash('sha256').update(pw).digest();
  const b = crypto.createHash('sha256').update(want).digest();
  return crypto.timingSafeEqual(a, b);
}

const str = (s, n) => typeof s === 'string' && s.length <= n;
function validData(d) {
  if (!d || typeof d !== 'object') return false;
  if (!Array.isArray(d.list) || d.list.length > 60 || !d.list.every(s => str(s, 60))) return false;
  if (!Array.isArray(d.fix) || d.fix.length !== 7) return false;
  for (const f of d.fix) {
    if (!f || !Array.isArray(f.c) || !Array.isArray(f.v)) return false;
    if (![...f.c, ...f.v].every(s => str(s, 80))) return false;
  }
  if (d.wk && typeof d.wk !== 'object') return false;
  if (d.first && typeof d.first !== 'object') return false;
  return true;
}

function clientIp(req) {
  const xf = req.headers['x-forwarded-for'];
  return (Array.isArray(xf) ? xf[0] : String(xf || '')).split(',')[0].trim() || 'unknown';
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!REDIS_URL || !REDIS_TOKEN) return res.status(503).json({ error: 'storage not configured' });
  const team = teamOf(req);
  if (!team) return res.status(400).json({ error: 'unknown team' });
  try {
    if (req.method === 'GET') {
      const raw = await redis(['GET', team.key]);
      return res.status(200).json(raw ? JSON.parse(raw) : { data: null, updatedAt: null });
    }
    if (req.method === 'POST') {
      let body = req.body;
      if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = null; } }
      if (!body || typeof body !== 'object') return res.status(400).json({ error: 'bad request' });

      const failKey = 'nvll:fail:' + clientIp(req);
      const fails = Number(await redis(['GET', failKey])) || 0;
      if (fails >= MAX_FAILS) return res.status(429).json({ error: 'too many attempts' });
      /* this alliance has no password set yet: nobody can edit it (not counted as a wrong try) */
      if (!process.env[team.pwEnv]) return res.status(503).json({ error: 'password not configured' });
      if (!passwordOk(team, body.password)) {
        await redis(['INCR', failKey]);
        await redis(['EXPIRE', failKey, FAIL_WINDOW]);
        await new Promise(r => setTimeout(r, 400));
        return res.status(401).json({ error: 'wrong password' });
      }
      if (body.check) return res.status(200).json({ ok: true });

      if (!validData(body.data)) return res.status(400).json({ error: 'bad data' });
      const updatedAt = new Date().toISOString();
      const rec = JSON.stringify({ data: body.data, updatedAt });
      if (Buffer.byteLength(rec) > MAX_BYTES) return res.status(413).json({ error: 'too large' });
      await redis(['SET', team.key, rec]);
      return res.status(200).json({ ok: true, updatedAt });
    }
    res.setHeader('Allow', 'GET, POST');
    return res.status(405).json({ error: 'method not allowed' });
  } catch (e) {
    return res.status(500).json({ error: 'storage error' });
  }
};

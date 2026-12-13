// Vercel serverless function: stores the site content in Upstash Redis.
// GET  /api/content            -> { data: {...} | null }   (public)
// GET  /api/content?check=1    -> 200 if x-admin-password is right, 401 if not
// PUT  /api/content            -> saves the JSON body      (needs x-admin-password)
const crypto = require('crypto');

const KEY = 'fwcs-content';

function sha(s) {
  return crypto.createHash('sha256').update(String(s)).digest();
}
function passwordOk(req) {
  const real = process.env.ADMIN_PASSWORD;
  if (!real) return false;
  const given = req.headers['x-admin-password'] || '';
  return crypto.timingSafeEqual(sha(given), sha(real));
}

module.exports = async (req, res) => {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  res.setHeader('Cache-Control', 'no-store');

  if (!process.env.ADMIN_PASSWORD) {
    // Reading still works without a password; writing and checking do not.
    if (req.method !== 'GET' || (req.query && req.query.check)) {
      return res.status(500).json({ error: 'ADMIN_PASSWORD is not set' });
    }
  }

  if (req.method === 'GET') {
    if (req.query && req.query.check) {
      return passwordOk(req) ? res.status(200).json({ ok: true }) : res.status(401).json({ error: 'Wrong password' });
    }
    if (!url || !token) return res.status(200).json({ data: null });
    try {
      const r = await fetch(url + '/get/' + KEY, { headers: { Authorization: 'Bearer ' + token } });
      const j = await r.json();
      let data = null;
      if (j && j.result) {
        try { data = JSON.parse(j.result); } catch (e) { data = null; }
      }
      return res.status(200).json({ data });
    } catch (e) {
      return res.status(200).json({ data: null });
    }
  }

  if (req.method === 'PUT') {
    if (!passwordOk(req)) return res.status(401).json({ error: 'Wrong password' });
    if (!url || !token) return res.status(500).json({ error: 'Storage is not connected' });
    const body = req.body;
    if (!body || typeof body !== 'object' || !body.site || !body.events) {
      return res.status(400).json({ error: 'Invalid content' });
    }
    const text = JSON.stringify({ site: body.site, events: body.events });
    if (text.length > 500000) return res.status(413).json({ error: 'Content too large' });
    try {
      const r = await fetch(url + '/set/' + KEY, {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + token },
        body: text,
      });
      if (!r.ok) return res.status(502).json({ error: 'Storage write failed' });
      return res.status(200).json({ ok: true });
    } catch (e) {
      return res.status(502).json({ error: 'Storage write failed' });
    }
  }

  res.setHeader('Allow', 'GET, PUT');
  return res.status(405).json({ error: 'Method not allowed' });
};

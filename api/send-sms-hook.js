// Supabase Send SMS Auth Hook -> Brevo Transactional SMS
// Env (Vercel dashboard only, never in code/chat):
//   BREVO_API_KEY, SEND_SMS_HOOK_SECRET (v1,whsec_...), BREVO_SMS_SENDER (optional, max 11 chars)
const crypto = require('crypto');

function secretKeys(secretRaw) {
  const cleaned = String(secretRaw || '').trim().replace(/^["']|["']$/g, '').trim();
  const keys = [];
  for (const part of cleaned.split('|')) {
    const v = part.trim().replace(/^["']|["']$/g, '').trim();
    if (!v) continue;
    const b64 = v.replace(/^v1,/, '').replace(/^whsec_/, '').trim();
    try { const k = Buffer.from(b64.replace(/-/g, '+').replace(/_/g, '/'), 'base64'); if (k.length) keys.push(k); } catch {}
    keys.push(Buffer.from(b64, 'utf8'));
    keys.push(Buffer.from(v, 'utf8'));
  }
  return keys;
}
function verifySignature(rawBody, headers, secretRaw) {
  const id = headers['webhook-id'];
  const timestamp = headers['webhook-timestamp'];
  const signatures = headers['webhook-signature'];
  if (!id || !timestamp || !signatures || !secretRaw) { console.error('hook auth: missing', {id:!!id, ts:!!timestamp, sig:!!signatures, secret:!!secretRaw}); return false; }
  const ts = parseInt(timestamp, 10);
  if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > 300) { console.error('hook auth: timestamp skew'); return false; }
  const sigs = signatures.split(' ').map(part => part.replace(/^v1,/, '').trim()).filter(Boolean);
  for (const key of secretKeys(secretRaw)) {
    const expected = crypto.createHmac('sha256', key).update(`${id}.${timestamp}.${rawBody}`).digest('base64');
    for (const sig of sigs) {
      const a = Buffer.from(sig), b = Buffer.from(expected);
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) return true;
    }
  }
  console.error('hook auth: signature mismatch', {secretFormat: String(secretRaw).trim().startsWith('v1,whsec_') ? 'v1,whsec_' : 'other', secretLen: String(secretRaw).trim().length});
  return false;
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: { http_code: 405, message: 'Method not allowed' } });
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const rawBody = Buffer.concat(chunks).toString('utf8');
  if (!verifySignature(rawBody, req.headers, process.env.SEND_SMS_HOOK_SECRET)) {
    return res.status(401).json({ error: { http_code: 401, message: 'Invalid hook signature' } });
  }
  let payload;
  try { payload = JSON.parse(rawBody); } catch {
    return res.status(400).json({ error: { http_code: 400, message: 'Invalid payload' } });
  }
  let phone = String((payload.user && payload.user.phone) || (payload.sms && payload.sms.phone) || '').replace(/\D/g, '');
  if (phone.length === 10) phone = '91' + phone; // Brevo wants country code, no +
  const otp = String((payload.sms && payload.sms.otp) || '');
  if (!phone || !otp) return res.status(400).json({ error: { http_code: 400, message: 'Missing phone or otp' } });
  if (!process.env.BREVO_API_KEY) {
    return res.status(200).json({ error: { http_code: 500, message: 'SMS provider not configured' } });
  }
  const sender = (process.env.BREVO_SMS_SENDER || 'VijayElec').slice(0, 11);
  const content = `${otp} is your Vijay Electronics login OTP. Valid for 5 minutes. Do not share it.`;
  try {
    const r = await fetch('https://api.brevo.com/v3/transactionalSMS/send', {
      method: 'POST',
      headers: { 'api-key': process.env.BREVO_API_KEY, 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify({ sender, recipient: phone, content, type: 'transactional' })
    });
    if (!r.ok) {
      const t = await r.text();
      console.error('Brevo SMS failed', r.status, t.slice(0, 300));
      let detail = '';
      try { const j = JSON.parse(t); detail = String(j.message || j.code || '').slice(0, 160); } catch {}
      return res.status(200).json({ error: { http_code: 502, message: 'SMS could not be sent' + (detail ? ': ' + detail : '. Please try again.') } });
    }
    return res.status(200).json({});
  } catch (e) {
    console.error('Brevo SMS error', e.message);
    return res.status(200).json({ error: { http_code: 502, message: 'SMS could not be sent. Please try again.' } });
  }
};
module.exports.config = { api: { bodyParser: false } };

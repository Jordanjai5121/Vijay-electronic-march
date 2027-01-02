// Supabase Send SMS Auth Hook -> Brevo Transactional SMS
// Env (Vercel dashboard only, never in code/chat):
//   BREVO_API_KEY, SEND_SMS_HOOK_SECRET (v1,whsec_...), BREVO_SMS_SENDER (optional, max 11 chars)
const crypto = require('crypto');

function verifySignature(rawBody, headers, secretRaw) {
  const id = headers['webhook-id'];
  const timestamp = headers['webhook-timestamp'];
  const signatures = headers['webhook-signature'];
  if (!id || !timestamp || !signatures || !secretRaw) return false;
  const ts = parseInt(timestamp, 10);
  if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > 300) return false;
  const secret = secretRaw.replace(/^v1,whsec_/, '');
  let key;
  try { key = Buffer.from(secret, 'base64'); } catch { return false; }
  const expected = crypto.createHmac('sha256', key)
    .update(`${id}.${timestamp}.${rawBody}`).digest('base64');
  return signatures.split(' ').some(part => {
    const sig = part.replace(/^v1,/, '');
    const a = Buffer.from(sig), b = Buffer.from(expected);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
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
  const phone = String((payload.user && payload.user.phone) || (payload.sms && payload.sms.phone) || '').replace(/\D/g, '');
  const otp = String((payload.sms && payload.sms.otp) || '');
  if (!phone || !otp) return res.status(400).json({ error: { http_code: 400, message: 'Missing phone or otp' } });
  if (!process.env.BREVO_API_KEY) {
    return res.status(500).json({ error: { http_code: 500, message: 'SMS provider not configured' } });
  }
  const sender = (process.env.BREVO_SMS_SENDER || 'VijayElec').slice(0, 11);
  const content = `${otp} is your Vijay Electronics login OTP. Valid for 5 minutes. Do not share it.`;
  try {
    const r = await fetch('https://api.brevo.com/v3/transactionalSMS/sms', {
      method: 'POST',
      headers: { 'api-key': process.env.BREVO_API_KEY, 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify({ sender, recipient: phone, content, type: 'transactional' })
    });
    if (!r.ok) {
      const t = await r.text();
      console.error('Brevo SMS failed', r.status, t.slice(0, 300));
      return res.status(502).json({ error: { http_code: 502, message: 'SMS could not be sent. Please try again.' } });
    }
    return res.status(200).json({});
  } catch (e) {
    console.error('Brevo SMS error', e.message);
    return res.status(502).json({ error: { http_code: 502, message: 'SMS could not be sent. Please try again.' } });
  }
};
module.exports.config = { api: { bodyParser: false } };

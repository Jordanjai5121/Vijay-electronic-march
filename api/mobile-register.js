// Creates a confirmed Supabase Auth user for mobile+password login.
// The synthetic email is internal only and never shown to customers.
// Requires SUPABASE_SERVICE_ROLE_KEY in Vercel env (server-side only).
const SUPABASE_URL = process.env.SUPABASE_URL || 'https://qitfnjxzsacknyawovks.supabase.co';

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!serviceKey) return res.status(501).json({ error: 'setup_pending' });

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  const name = String((body && body.name) || '').trim().slice(0, 80);
  const digits = String((body && body.mobile) || '').replace(/\D/g, '');
  const mobile10 = digits.length === 12 && digits.startsWith('91') ? digits.slice(2) : digits;
  const password = String((body && body.password) || '');
  if (!name) return res.status(400).json({ error: 'Enter your name' });
  if (!/^[6-9]\d{9}$/.test(mobile10)) return res.status(400).json({ error: 'Enter valid 10-digit mobile number' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });

  const email = mobile10 + '@customers.vijayshopping.com';
  try {
    const r = await fetch(SUPABASE_URL + '/auth/v1/admin/users', {
      method: 'POST',
      headers: { apikey: serviceKey, Authorization: 'Bearer ' + serviceKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email, password, email_confirm: true,
        user_metadata: { full_name: name, mobile: '+91' + mobile10, login_type: 'mobile_password' }
      })
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      const msg = String(data.msg || data.message || '');
      if (r.status === 422 || /already|exists|registered/i.test(msg)) {
        return res.status(409).json({ error: 'Mobile number already registered. Please login.' });
      }
      return res.status(502).json({ error: 'Account creation failed. Please try again.' });
    }
    return res.status(201).json({ ok: true });
  } catch (e) {
    return res.status(502).json({ error: 'Account creation failed. Please try again.' });
  }
};

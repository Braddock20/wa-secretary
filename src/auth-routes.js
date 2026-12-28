import crypto from "crypto";
import * as db from "./db.js";

const COOKIE = "wa_session";
const SESSION_TTL = 604800;

function normalizePhone(phone) {
  if (!phone) return null;
  let d = String(phone).replace(/\D/g, "");
  if (!d) return null;
  if (d.startsWith("0") && d.length === 10) d = "254" + d.slice(1);
  return `+${d}`;
}

function hashOtp(code, pepper) {
  return crypto.createHash("sha256").update(String(code) + (pepper || "")).digest("hex");
}

function b64url(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function signSession(obj, secret) {
  const payload = b64url(JSON.stringify(obj));
  const sig = crypto.createHmac("sha256", secret).update(payload).digest();
  return `${payload}.${b64url(sig)}`;
}

function verifySession(token, secret) {
  const [payload, sig] = String(token || "").split(".");
  if (!payload || !sig) return null;
  const expect = b64url(crypto.createHmac("sha256", secret).update(payload).digest());
  if (expect !== sig) return null;
  try {
    const data = JSON.parse(Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString());
    if (data.iat && Math.floor(Date.now() / 1000) - data.iat > SESSION_TTL) return null;
    return data;
  } catch {
    return null;
  }
}

function parseCookies(header = "") {
  const out = {};
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

export function mountAuthRoutes(app, { sendText, getStatus, getOtpTemplate }) {
  const pepper = () => process.env.OTP_PEPPER || "";
  const sessionSecret = () => process.env.SESSION_SECRET || process.env.INTERNAL_SECRET || "change-me";

  app.get("/login", (_req, res) => {
    res.type("html").send(`<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Continue with WhatsApp</title>
<style>
:root{font-family:system-ui,sans-serif;color-scheme:light dark}
body{max-width:24rem;margin:3rem auto;padding:0 1rem;line-height:1.5}
input,button{font:inherit;padding:.6rem .8rem;width:100%;box-sizing:border-box;margin:.35rem 0}
button{background:#25D366;color:#fff;border:0;border-radius:8px;font-weight:600;cursor:pointer}
.err{color:#c00}.ok{color:#070}.card{border:1px solid #8883;border-radius:12px;padding:1.2rem}
</style></head><body>
<h1>WhatsApp login</h1>
<div class="card">
<div id="s1">
<label>Phone (with country code)</label>
<input id="phone" placeholder="+2547..." inputmode="tel"/>
<button id="go">Send code on WhatsApp</button>
</div>
<div id="s2" hidden>
<label>Code from WhatsApp</label>
<input id="code" placeholder="6-digit code" inputmode="numeric"/>
<button id="verify">Verify</button>
</div>
<p id="msg"></p>
</div>
<script>
const msg=(t,ok)=>{const m=document.getElementById('msg');m.textContent=t;m.className=ok?'ok':'err'};
document.getElementById('go').onclick=async()=>{
  const phone=document.getElementById('phone').value.trim();
  msg('Sending…',true);
  const r=await fetch('/auth/wa/start',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({phone})});
  const j=await r.json();
  if(!r.ok)return msg(j.message||j.error||'failed');
  document.getElementById('s2').hidden=false;
  msg('Code sent — check WhatsApp.',true);
};
document.getElementById('verify').onclick=async()=>{
  const phone=document.getElementById('phone').value.trim();
  const code=document.getElementById('code').value.trim();
  msg('Verifying…',true);
  const r=await fetch('/auth/wa/verify',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({phone,code})});
  const j=await r.json();
  if(!r.ok)return msg(j.message||j.error||'failed');
  msg('Signed in as '+(j.user?.wa_e164||''),true);
  setTimeout(()=>location.href='/auth/me',500);
};
</script>
</body></html>`);
  });

  app.post("/auth/wa/start", async (req, res) => {
    try {
      const phone = normalizePhone(req.body?.phone);
      if (!phone || phone.length < 10) return res.status(400).json({ error: "invalid_phone" });

      const { rows: recent } = await db.query(
        `SELECT count(*)::int AS c FROM wa_otps WHERE wa_e164 = $1 AND created_at > now() - interval '15 minutes'`,
        [phone]
      );
      if ((recent[0]?.c || 0) >= 5)
        return res.status(429).json({ error: "rate_limited", message: "Too many codes. Try later." });

      const code = String(Math.floor(100000 + Math.random() * 900000));
      const hash = hashOtp(code, pepper());
      await db.query(
        `INSERT INTO wa_otps (wa_e164, code_hash, purpose, expires_at)
         VALUES ($1, $2, 'login', now() + interval '60 minutes')`,
        [phone, hash]
      );
      await db.query(`INSERT INTO wa_users (wa_e164) VALUES ($1) ON CONFLICT (wa_e164) DO NOTHING`, [phone]);

      const tmpl = (await getOtpTemplate?.()) || "🔐 Your Gemi login code is *{{code}}*\nValid for 60 minutes.\nDo not share it.";
      const text = String(tmpl).replaceAll("{{code}}", code);
      let delivery = "queued";
      try {
        if (getStatus() === "open") {
          await sendText(phone, text);
          delivery = "whatsapp";
        } else {
          await db.enqueueOutbox(phone, text);
          delivery = "outbox";
        }
      } catch {
        await db.enqueueOutbox(phone, text);
        delivery = "outbox";
      }
      res.json({ ok: true, phone, delivery });
    } catch (e) {
      res.status(500).json({ error: String(e.message || e) });
    }
  });

  app.post("/auth/wa/verify", async (req, res) => {
    try {
      const phone = normalizePhone(req.body?.phone);
      const code = String(req.body?.code || "").replace(/\D/g, "");
      if (!phone || code.length !== 6) return res.status(400).json({ error: "invalid_input" });

      const { rows } = await db.query(
        `SELECT id, code_hash, attempts FROM wa_otps
         WHERE wa_e164 = $1 AND used_at IS NULL AND expires_at > now()
         ORDER BY created_at DESC LIMIT 1`,
        [phone]
      );
      const otp = rows[0];
      if (!otp) return res.status(400).json({ error: "no_code", message: "No active code. Request a new one." });
      if (otp.attempts >= 5) return res.status(400).json({ error: "locked", message: "Too many attempts." });

      if (hashOtp(code, pepper()) !== otp.code_hash) {
        await db.query(`UPDATE wa_otps SET attempts = attempts + 1 WHERE id = $1`, [otp.id]);
        return res.status(400).json({ error: "bad_code", message: "Incorrect code." });
      }
      await db.query(`UPDATE wa_otps SET used_at = now() WHERE id = $1`, [otp.id]);

      let { rows: users } = await db.query(
        `SELECT id, wa_e164, email, name FROM wa_users WHERE wa_e164 = $1`,
        [phone]
      );
      if (!users[0]) {
        const ins = await db.query(
          `INSERT INTO wa_users (wa_e164) VALUES ($1) RETURNING id, wa_e164, email, name`,
          [phone]
        );
        users = ins.rows;
      }
      const user = users[0];
      const disabled = await db.query(`SELECT disabled_at FROM wa_users WHERE id = $1`, [user.id]);
      if (disabled.rows[0]?.disabled_at) {
        return res.status(403).json({ error: "disabled", message: "This account is disabled." });
      }
      const token = signSession(
        { uid: user.id, wa: user.wa_e164, email: user.email, name: user.name, iat: Math.floor(Date.now() / 1000) },
        sessionSecret()
      );
      res.setHeader(
        "Set-Cookie",
        `${COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL}`
      );
      res.json({ ok: true, user });
    } catch (e) {
      res.status(500).json({ error: String(e.message || e) });
    }
  });

  app.get("/auth/me", async (req, res) => {
    const cookies = parseCookies(req.headers.cookie);
    const session = verifySession(cookies[COOKIE], sessionSecret());
    if (!session) return res.status(401).json({ authenticated: false });
    const { rows } = await db.query(
      `SELECT id, wa_e164, email, name, created_at FROM wa_users WHERE id = $1`,
      [session.uid]
    );
    if (!rows[0]) return res.status(401).json({ authenticated: false });
    res.json({ authenticated: true, user: rows[0] });
  });

  app.post("/auth/logout", (_req, res) => {
    res.setHeader("Set-Cookie", `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
    res.json({ ok: true });
  });
}

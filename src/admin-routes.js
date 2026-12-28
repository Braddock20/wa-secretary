import crypto from "crypto";
import * as db from "./db.js";

const ADMIN_COOKIE = "wa_admin";
const TTL = 86400 * 7;

function b64url(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function sign(obj, secret) {
  const payload = b64url(JSON.stringify(obj));
  const sig = b64url(crypto.createHmac("sha256", secret).update(payload).digest());
  return `${payload}.${sig}`;
}
function verify(token, secret) {
  const [payload, sig] = String(token || "").split(".");
  if (!payload || !sig) return null;
  const expect = b64url(crypto.createHmac("sha256", secret).update(payload).digest());
  if (expect !== sig) return null;
  try {
    const data = JSON.parse(Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString());
    if (data.iat && Math.floor(Date.now() / 1000) - data.iat > TTL) return null;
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
function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const CSS = `
:root{
  --bg:#000;--bg2:#0a0a0a;--card:#111;--card2:#161616;--line:#222;--line2:#2a2a2a;
  --text:#f5f5f7;--muted:#86868b;--muted2:#6e6e73;--accent:#fff;--danger:#ff453a;--ok:#30d158;
  --radius:16px;--radius-sm:12px;
  font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  color-scheme:dark;
}
*{box-sizing:border-box;margin:0}
html,body{background:var(--bg);color:var(--text);line-height:1.47;-webkit-font-smoothing:antialiased}
a{color:var(--text);text-decoration:none;opacity:.85}a:hover{opacity:1}
.shell{display:grid;grid-template-columns:240px 1fr;min-height:100vh}
@media(max-width:860px){.shell{grid-template-columns:1fr}.sidebar{display:none}.topbar{display:flex!important}}
.sidebar{background:var(--bg2);border-right:1px solid var(--line);padding:28px 18px;position:sticky;top:0;height:100vh}
.brand{font-size:13px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:0 10px 28px}
.nav a{display:block;padding:10px 12px;border-radius:10px;font-size:14px;font-weight:500;color:var(--muted);margin-bottom:2px}
.nav a:hover,.nav a.active{background:var(--card);color:var(--text);opacity:1}
.main{padding:28px 32px 64px;max-width:1080px}
.topbar{display:none;padding:16px 20px;border-bottom:1px solid var(--line);align-items:center;justify-content:space-between;position:sticky;top:0;background:rgba(0,0,0,.8);backdrop-filter:blur(16px);z-index:5}
h1{font-size:28px;font-weight:700;letter-spacing:-.02em;margin-bottom:6px}
.sub{color:var(--muted);font-size:14px;margin-bottom:28px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:24px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:18px}
.stat .label{font-size:12px;color:var(--muted);font-weight:500;margin-bottom:8px}
.stat .value{font-size:22px;font-weight:600;letter-spacing:-.02em;word-break:break-all}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:22px;margin-bottom:16px}
.card h2{font-size:17px;font-weight:600;margin-bottom:4px;letter-spacing:-.01em}
.card .hint{color:var(--muted);font-size:13px;margin-bottom:16px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--muted);font-weight:500;font-size:11px;text-transform:uppercase;letter-spacing:.04em;padding:10px 8px;border-bottom:1px solid var(--line)}
td{padding:12px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
tr:last-child td{border-bottom:0}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:500;background:var(--card2);border:1px solid var(--line2);color:var(--text)}
.badge.ok{color:var(--ok);border-color:#1a3a24}.badge.off{color:var(--danger);border-color:#3a1a1a}.badge.muted{color:var(--muted)}
.dot{width:6px;height:6px;border-radius:50%;background:currentColor}
input,textarea,select{width:100%;background:var(--bg);border:1px solid var(--line2);border-radius:var(--radius-sm);color:var(--text);padding:12px 14px;font:inherit;font-size:14px;outline:none}
input:focus,textarea:focus{border-color:#555}
textarea{min-height:120px;resize:vertical;line-height:1.5}
label{display:block;font-size:12px;font-weight:500;color:var(--muted);margin:0 0 8px}
.field{margin-bottom:14px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.btn{appearance:none;border:0;border-radius:980px;padding:10px 18px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;background:var(--accent);color:#000;transition:opacity .15s}
.btn:hover{opacity:.88}.btn:disabled{opacity:.4;cursor:not-allowed}
.btn.ghost{background:transparent;color:var(--text);border:1px solid var(--line2)}
.btn.danger{background:var(--danger);color:#fff}
.btn.sm{padding:7px 12px;font-size:12px}
.code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:28px;letter-spacing:.2em;font-weight:600;padding:16px;background:var(--bg);border-radius:var(--radius-sm);border:1px solid var(--line);text-align:center}
.login-wrap{min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(ellipse at top,#1a1a1a 0%,#000 60%)}
.login{width:100%;max-width:360px;background:var(--card);border:1px solid var(--line);border-radius:20px;padding:28px}
.login h1{font-size:22px;margin-bottom:8px}
.err{color:var(--danger);font-size:13px;margin-top:10px}
.flash{padding:12px 14px;border-radius:var(--radius-sm);background:#142016;border:1px solid #1e3a24;color:var(--ok);font-size:13px;margin-bottom:16px}
.flash.err{background:#2a1212;border-color:#3a1a1a;color:var(--danger)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.split{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:720px){.split{grid-template-columns:1fr}}
`;

function shell(title, active, body, flash = "") {
  const nav = [
    ["Dashboard", "/admin"],
    ["Pairing", "/admin/pairing"],
    ["Messages", "/admin/templates"],
    ["Users", "/admin/users"],
    ["Activity", "/admin/activity"],
    ["OTPs", "/admin/otps"],
  ]
    .map(
      ([label, href]) =>
        `<a href="${href}" class="${active === href ? "active" : ""}">${label}</a>`
    )
    .join("");
  return `<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>${esc(title)} · Gemi</title><style>${CSS}</style></head><body>
<div class="topbar"><strong>Gemi</strong><a href="/admin/logout" class="muted">Logout</a></div>
<div class="shell">
  <aside class="sidebar">
    <div class="brand">Gemi</div>
    <nav class="nav">${nav}
      <a href="/admin/logout" style="margin-top:24px">Logout</a>
    </nav>
  </aside>
  <div class="main">
    ${flash ? `<div class="flash ${flash.type || ""}">${esc(flash.text)}</div>` : ""}
    ${body}
  </div>
</div>
</body></html>`;
}

export function mountAdminRoutes(app, ctl) {
  const secret = () =>
    process.env.ADMIN_SECRET || process.env.INTERNAL_SECRET || process.env.SESSION_SECRET || "change-me";

  function requireAdmin(req, res) {
    const cookies = parseCookies(req.headers.cookie);
    const sess = verify(cookies[ADMIN_COOKIE], secret());
    if (!sess?.admin) {
      res.redirect("/admin/login");
      return null;
    }
    return sess;
  }

  app.get("/admin/login", (req, res) => {
    if (verify(parseCookies(req.headers.cookie)[ADMIN_COOKIE], secret())?.admin)
      return res.redirect("/admin");
    res.type("html").send(`<!DOCTYPE html><html><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Admin · Gemi</title><style>${CSS}</style></head><body>
<div class="login-wrap"><div class="login">
  <h1>Admin</h1>
  <p class="sub" style="margin-bottom:20px">Sign in with your admin secret.</p>
  <form method="POST" action="/admin/login">
    <div class="field"><label>Secret</label>
      <input type="password" name="secret" required autocomplete="current-password" placeholder="INTERNAL_SECRET"/>
    </div>
    <button class="btn" type="submit" style="width:100%">Continue</button>
  </form>
  ${req.query?.err ? `<p class="err">Incorrect secret</p>` : ""}
</div></div></body></html>`);
  });

  app.post("/admin/login", (req, res) => {
    const provided = String(req.body?.secret || "").trim();
    if (!provided || provided !== secret()) return res.redirect("/admin/login?err=1");
    const token = sign({ admin: true, iat: Math.floor(Date.now() / 1000) }, secret());
    res.setHeader(
      "Set-Cookie",
      `${ADMIN_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${TTL}`
    );
    res.redirect("/admin");
  });

  app.get("/admin/logout", (_req, res) => {
    res.setHeader("Set-Cookie", `${ADMIN_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
    res.redirect("/admin/login");
  });

  app.get("/admin", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const status = ctl.getStatus?.() || "unknown";
    const waUser = ctl.getUser?.() || null;
    const pairingCode = ctl.getPairingCode?.() || null;
    const [{ rows: uc }, { rows: oc }, { rows: mc }] = await Promise.all([
      db.query(`SELECT count(*)::int AS c FROM wa_users`),
      db.query(`SELECT count(*)::int AS c FROM wa_otps WHERE created_at > now() - interval '24 hours'`),
      db.query(`SELECT count(*)::int AS c FROM wa_messages WHERE created_at > now() - interval '24 hours'`),
    ]);
    const stBadge =
      status === "open"
        ? '<span class="badge ok"><span class="dot"></span>Connected</span>'
        : status === "pairing"
          ? '<span class="badge muted"><span class="dot"></span>Pairing</span>'
          : `<span class="badge off"><span class="dot"></span>${esc(status)}</span>`;
    res.type("html").send(
      shell(
        "Dashboard",
        "/admin",
        `
      <h1>Dashboard</h1>
      <p class="sub">WhatsApp secretary overview</p>
      <div class="grid">
        <div class="stat"><div class="label">Status</div><div class="value" style="font-size:16px">${stBadge}</div></div>
        <div class="stat"><div class="label">Linked</div><div class="value" style="font-size:15px">${esc(waUser || "—")}</div></div>
        <div class="stat"><div class="label">Users</div><div class="value">${uc[0].c}</div></div>
        <div class="stat"><div class="label">OTPs · 24h</div><div class="value">${oc[0].c}</div></div>
        <div class="stat"><div class="label">Messages · 24h</div><div class="value">${mc[0].c}</div></div>
      </div>
      ${
        pairingCode
          ? `<div class="card"><h2>Pairing code waiting</h2>
        <p class="hint">Enter this on your phone: WhatsApp → Linked devices → Link with phone number</p>
        <div class="code">${esc(pairingCode)}</div>
        <p class="hint" style="margin-top:12px"><a href="/admin/pairing">Open pairing controls →</a></p></div>`
          : `<div class="card"><h2>Quick links</h2>
        <div class="row" style="margin-top:12px">
          <a class="btn ghost sm" href="/admin/pairing">Pairing</a>
          <a class="btn ghost sm" href="/admin/templates">Edit messages</a>
          <a class="btn ghost sm" href="/admin/users">Users</a>
        </div></div>`
      }`
      )
    );
  });

  // —— Pairing ——
  app.get("/admin/pairing", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const phone = (await db.getSetting("pairing_phone", process.env.PAIRING_PHONE || "")) || "";
    const status = ctl.getStatus?.() || "unknown";
    const code = ctl.getPairingCode?.() || null;
    const waUser = ctl.getUser?.() || null;
    const registered = ctl.isRegistered?.() || false;
    const flash = req.query?.ok
      ? { text: String(req.query.ok) }
      : req.query?.err
        ? { text: String(req.query.err), type: "err" }
        : "";
    res.type("html").send(
      shell(
        "Pairing",
        "/admin/pairing",
        `
      <h1>Pairing</h1>
      <p class="sub">Link WhatsApp without touching Render env or restarting manually.</p>
      <div class="split">
        <div class="card">
          <h2>Status</h2>
          <p class="hint">Live connection state</p>
          <div class="field"><label>Connection</label><div>${esc(status)}</div></div>
          <div class="field"><label>Registered session</label><div>${registered ? "Yes" : "No"}</div></div>
          <div class="field"><label>Linked as</label><div class="mono">${esc(waUser || "—")}</div></div>
          ${
            code
              ? `<div class="field"><label>Active pairing code</label><div class="code">${esc(code)}</div>
                 <p class="hint">WhatsApp → Linked devices → Link with phone number</p></div>`
              : `<p class="hint">${registered ? "Already linked. Request a code only if you need to re-link." : "No code yet — set phone and request one."}</p>`
          }
        </div>
        <div class="card">
          <h2>Controls</h2>
          <p class="hint">Phone is stored in Neon (not only env).</p>
          <form method="POST" action="/admin/pairing/phone">
            <div class="field"><label>Pairing phone (digits, country code)</label>
              <input name="phone" value="${esc(String(phone).replace(/\D/g, ""))}" placeholder="254736147257" inputmode="tel"/>
            </div>
            <button class="btn" type="submit">Save phone</button>
          </form>
          <div class="row" style="margin-top:16px">
            <form method="POST" action="/admin/pairing/request"><button class="btn ghost" type="submit">Request pairing code</button></form>
            <form method="POST" action="/admin/pairing/reconnect"><button class="btn ghost" type="submit">Reconnect socket</button></form>
          </div>
          <form method="POST" action="/admin/pairing/logout" style="margin-top:16px" onsubmit="return confirm('Unlink session from Neon? You will need to pair again.')">
            <button class="btn danger sm" type="submit">Clear session (force re-pair)</button>
          </form>
        </div>
      </div>`,
        flash
      )
    );
  });

  app.post("/admin/pairing/phone", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const phone = String(req.body?.phone || "").replace(/\D/g, "");
    if (phone.length < 10) return res.redirect("/admin/pairing?err=" + encodeURIComponent("Invalid phone"));
    await db.setSetting("pairing_phone", phone);
    ctl.setPairingPhone?.(phone);
    res.redirect("/admin/pairing?ok=" + encodeURIComponent("Phone saved"));
  });

  app.post("/admin/pairing/request", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      const code = await ctl.requestPairing?.();
      if (code) return res.redirect("/admin/pairing?ok=" + encodeURIComponent("Code: " + code));
      res.redirect("/admin/pairing?err=" + encodeURIComponent("Could not get code yet — try Reconnect, wait a few seconds, then Request again"));
    } catch (e) {
      res.redirect("/admin/pairing?err=" + encodeURIComponent(String(e.message || e)));
    }
  });

  app.post("/admin/pairing/reconnect", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      await ctl.reconnect?.();
      res.redirect("/admin/pairing?ok=" + encodeURIComponent("Reconnect started"));
    } catch (e) {
      res.redirect("/admin/pairing?err=" + encodeURIComponent(String(e.message || e)));
    }
  });

  app.post("/admin/pairing/logout", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      await ctl.logoutSession?.();
      res.redirect("/admin/pairing?ok=" + encodeURIComponent("Session cleared"));
    } catch (e) {
      res.redirect("/admin/pairing?err=" + encodeURIComponent(String(e.message || e)));
    }
  });

  // —— Templates ——
  app.get("/admin/templates", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const otp =
      (await db.getSetting(
        "otp_message",
        "🔐 Your Gemi login code is *{{code}}*\nValid for 60 minutes.\nDo not share it."
      )) || "";
    const welcome =
      (await db.getSetting(
        "welcome_message",
        "👋 *Gemi Secretary*\n\n• *login* — web login code\n• *whoami* — your profile\n• *help*"
      )) || "";
    const flash = req.query?.ok ? { text: "Saved" } : "";
    res.type("html").send(
      shell(
        "Messages",
        "/admin/templates",
        `
      <h1>Messages</h1>
      <p class="sub">Edit the text users receive. Use <code class="mono">{{code}}</code> where the OTP should appear.</p>
      <form method="POST" action="/admin/templates">
        <div class="card">
          <h2>Login / OTP message</h2>
          <p class="hint">Sent on WhatsApp when someone requests a login code.</p>
          <div class="field"><textarea name="otp_message" required>${esc(otp)}</textarea></div>
        </div>
        <div class="card">
          <h2>Welcome / help message</h2>
          <p class="hint">Sent when someone messages hi, hello, start, or help.</p>
          <div class="field"><textarea name="welcome_message" required>${esc(welcome)}</textarea></div>
        </div>
        <button class="btn" type="submit">Save messages</button>
      </form>`,
        flash
      )
    );
  });

  app.post("/admin/templates", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const otp = String(req.body?.otp_message || "").trim();
    const welcome = String(req.body?.welcome_message || "").trim();
    if (!otp.includes("{{code}}")) {
      return res.redirect("/admin/templates?err=1");
    }
    await db.setSetting("otp_message", otp);
    await db.setSetting("welcome_message", welcome);
    res.redirect("/admin/templates?ok=1");
  });

  // —— Users ——
  app.get("/admin/users", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT id, wa_e164, email, name, is_admin, disabled_at, created_at FROM wa_users ORDER BY created_at DESC LIMIT 200`
    );
    const body = rows
      .map(
        (u) => `<tr>
      <td class="mono">${esc(u.wa_e164)}</td>
      <td>${esc(u.name || "—")}</td>
      <td>${u.is_admin ? '<span class="badge">Admin</span>' : "—"}</td>
      <td>${u.disabled_at ? '<span class="badge off">Disabled</span>' : '<span class="badge ok">Active</span>'}</td>
      <td style="color:var(--muted);font-size:12px">${new Date(u.created_at).toISOString().slice(0, 16)}</td>
      <td class="row">
        <form method="POST" action="/admin/users/${u.id}/toggle"><button class="btn ghost sm" type="submit">${u.disabled_at ? "Enable" : "Disable"}</button></form>
        <form method="POST" action="/admin/users/${u.id}/admin"><button class="btn ghost sm" type="submit">${u.is_admin ? "Revoke" : "Admin"}</button></form>
      </td>
    </tr>`
      )
      .join("");
    res.type("html").send(
      shell(
        "Users",
        "/admin/users",
        `<h1>Users</h1><p class="sub">One account per phone number.</p>
      <div class="card" style="padding:0;overflow:auto">
      <table>
        <thead><tr><th>Phone</th><th>Name</th><th>Role</th><th>Status</th><th>Joined</th><th></th></tr></thead>
        <tbody>${body || "<tr><td colspan=6 style=padding:20px;color:var(--muted)>No users</td></tr>"}</tbody>
      </table></div>`
      )
    );
  });

  app.post("/admin/users/:id/toggle", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(
      `UPDATE wa_users SET disabled_at = CASE WHEN disabled_at IS NULL THEN now() ELSE NULL END, updated_at = now() WHERE id = $1`,
      [req.params.id]
    );
    res.redirect("/admin/users");
  });

  app.post("/admin/users/:id/admin", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`UPDATE wa_users SET is_admin = NOT is_admin, updated_at = now() WHERE id = $1`, [req.params.id]);
    res.redirect("/admin/users");
  });

  app.get("/admin/activity", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT id, wa_e164, direction, left(body, 180) AS body, created_at FROM wa_messages ORDER BY id DESC LIMIT 100`
    );
    const body = rows
      .map(
        (m) => `<tr>
      <td style="color:var(--muted);font-size:12px;white-space:nowrap">${new Date(m.created_at).toISOString().slice(0, 19)}</td>
      <td class="mono">${esc(m.wa_e164)}</td>
      <td>${esc(m.direction)}</td>
      <td>${esc(m.body)}</td>
    </tr>`
      )
      .join("");
    res.type("html").send(
      shell(
        "Activity",
        "/admin/activity",
        `<h1>Activity</h1><p class="sub">Recent WhatsApp traffic</p>
      <div class="card" style="padding:0;overflow:auto"><table>
        <thead><tr><th>Time</th><th>Phone</th><th>Dir</th><th>Body</th></tr></thead>
        <tbody>${body || "<tr><td colspan=4 style=padding:20px;color:var(--muted)>None</td></tr>"}</tbody>
      </table></div>`
      )
    );
  });

  app.get("/admin/otps", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT wa_e164, purpose, attempts, expires_at, used_at, created_at FROM wa_otps ORDER BY created_at DESC LIMIT 100`
    );
    const body = rows
      .map((o) => {
        const active = !o.used_at && new Date(o.expires_at) > new Date();
        const st = o.used_at
          ? '<span class="badge ok">Used</span>'
          : active
            ? '<span class="badge">Active</span>'
            : '<span class="badge off">Expired</span>';
        return `<tr>
      <td style="color:var(--muted);font-size:12px">${new Date(o.created_at).toISOString().slice(0, 19)}</td>
      <td class="mono">${esc(o.wa_e164)}</td>
      <td>${esc(o.purpose)}</td>
      <td>${o.attempts}</td>
      <td>${st}</td>
    </tr>`;
      })
      .join("");
    res.type("html").send(
      shell(
        "OTPs",
        "/admin/otps",
        `<h1>OTPs</h1><p class="sub">Codes are hashed — plaintext is never stored.</p>
      <div class="card" style="padding:0;overflow:auto"><table>
        <thead><tr><th>Created</th><th>Phone</th><th>Purpose</th><th>Tries</th><th>Status</th></tr></thead>
        <tbody>${body || "<tr><td colspan=5 style=padding:20px;color:var(--muted)>None</td></tr>"}</tbody>
      </table></div>`
      )
    );
  });
}

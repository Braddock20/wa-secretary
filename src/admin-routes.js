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
function flashFrom(req) {
  if (req.query?.ok) return { text: String(req.query.ok) };
  if (req.query?.err) return { text: String(req.query.err), type: "err" };
  return "";
}
function qok(msg) {
  return encodeURIComponent(msg);
}

const CSS = `
:root{
  --bg:#000;--bg2:#0a0a0a;--card:#111;--card2:#161616;--line:#222;--line2:#2a2a2a;
  --text:#f5f5f7;--muted:#86868b;--accent:#fff;--danger:#ff453a;--ok:#30d158;
  --radius:16px;--radius-sm:12px;
  font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  color-scheme:dark;
}
*{box-sizing:border-box;margin:0}
html,body{background:var(--bg);color:var(--text);line-height:1.47;-webkit-font-smoothing:antialiased}
a{color:var(--text);text-decoration:none;opacity:.85}a:hover{opacity:1}
.shell{display:grid;grid-template-columns:240px 1fr;min-height:100vh}
@media(max-width:900px){.shell{grid-template-columns:1fr}.sidebar{display:none}.topbar{display:flex!important}}
.sidebar{background:var(--bg2);border-right:1px solid var(--line);padding:28px 18px;position:sticky;top:0;height:100vh;overflow:auto}
.brand{font-size:13px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:0 10px 28px}
.nav a{display:block;padding:10px 12px;border-radius:10px;font-size:14px;font-weight:500;color:var(--muted);margin-bottom:2px}
.nav a:hover,.nav a.active{background:var(--card);color:var(--text);opacity:1}
.main{padding:28px 32px 64px;max-width:1100px}
.topbar{display:none;padding:16px 20px;border-bottom:1px solid var(--line);align-items:center;justify-content:space-between;position:sticky;top:0;background:rgba(0,0,0,.85);backdrop-filter:blur(16px);z-index:5}
h1{font-size:28px;font-weight:700;letter-spacing:-.02em;margin-bottom:6px}
.sub{color:var(--muted);font-size:14px;margin-bottom:24px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:24px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:18px}
.stat .label{font-size:12px;color:var(--muted);font-weight:500;margin-bottom:8px}
.stat .value{font-size:22px;font-weight:600;letter-spacing:-.02em;word-break:break-all}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:22px;margin-bottom:16px}
.card h2{font-size:17px;font-weight:600;margin-bottom:4px;letter-spacing:-.01em}
.card .hint{color:var(--muted);font-size:13px;margin-bottom:14px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--muted);font-weight:500;font-size:11px;text-transform:uppercase;letter-spacing:.04em;padding:10px 8px;border-bottom:1px solid var(--line)}
td{padding:12px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
tr:last-child td{border-bottom:0}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:500;background:var(--card2);border:1px solid var(--line2)}
.badge.ok{color:var(--ok);border-color:#1a3a24}.badge.off{color:var(--danger);border-color:#3a1a1a}.badge.muted{color:var(--muted)}
.dot{width:6px;height:6px;border-radius:50%;background:currentColor}
input,textarea,select{width:100%;background:var(--bg);border:1px solid var(--line2);border-radius:var(--radius-sm);color:var(--text);padding:12px 14px;font:inherit;font-size:14px;outline:none}
input:focus,textarea:focus{border-color:#555}
textarea{min-height:110px;resize:vertical;line-height:1.5}
label{display:block;font-size:12px;font-weight:500;color:var(--muted);margin:0 0 8px}
.field{margin-bottom:14px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.btn{appearance:none;border:0;border-radius:980px;padding:10px 18px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;background:var(--accent);color:#000}
.btn:hover{opacity:.88}.btn:disabled{opacity:.4}
.btn.ghost{background:transparent;color:var(--text);border:1px solid var(--line2)}
.btn.danger{background:var(--danger);color:#fff}
.btn.sm{padding:7px 12px;font-size:12px}
.code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:26px;letter-spacing:.18em;font-weight:600;padding:16px;background:var(--bg);border-radius:var(--radius-sm);border:1px solid var(--line);text-align:center}
.login-wrap{min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(ellipse at top,#1a1a1a 0%,#000 60%)}
.login{width:100%;max-width:360px;background:var(--card);border:1px solid var(--line);border-radius:20px;padding:28px}
.login h1{font-size:22px;margin-bottom:8px}
.err{color:var(--danger);font-size:13px;margin-top:10px}
.flash{padding:12px 14px;border-radius:var(--radius-sm);background:#142016;border:1px solid #1e3a24;color:var(--ok);font-size:13px;margin-bottom:16px}
.flash.err{background:#2a1212;border-color:#3a1a1a;color:var(--danger)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.split{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:720px){.split{grid-template-columns:1fr}}
.search{display:flex;gap:8px;margin-bottom:16px}
.danger-zone{border-color:#3a1a1a}
`;

function shell(title, active, body, flash = "") {
  const items = [
    ["Dashboard", "/admin"],
    ["Pairing", "/admin/pairing"],
    ["Users", "/admin/users"],
    ["Send message", "/admin/send"],
    ["Messages", "/admin/templates"],
    ["Activity", "/admin/activity"],
    ["OTPs", "/admin/otps"],
    ["Outbox", "/admin/outbox"],
    ["System", "/admin/system"],
  ];
  const nav = items
    .map(([label, href]) => `<a href="${href}" class="${active === href ? "active" : ""}">${label}</a>`)
    .join("");
  return `<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>${esc(title)} · Gemi</title><style>${CSS}</style></head><body>
<div class="topbar"><strong>Gemi</strong><a href="/admin/logout">Logout</a></div>
<div class="shell">
  <aside class="sidebar">
    <div class="brand">Gemi Admin</div>
    <nav class="nav">${nav}<a href="/admin/logout" style="margin-top:24px">Logout</a></nav>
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
    if (verify(parseCookies(req.headers.cookie)[ADMIN_COOKIE], secret())?.admin) return res.redirect("/admin");
    res.type("html").send(`<!DOCTYPE html><html><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Admin · Gemi</title><style>${CSS}</style></head><body>
<div class="login-wrap"><div class="login">
  <h1>Admin</h1>
  <p class="sub">Full control panel</p>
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

  // —— Dashboard ——
  app.get("/admin", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const status = ctl.getStatus?.() || "unknown";
    const waUser = ctl.getUser?.() || null;
    const pairingCode = ctl.getPairingCode?.() || null;
    const [{ rows: uc }, { rows: oc }, { rows: mc }, { rows: dc }] = await Promise.all([
      db.query(`SELECT count(*)::int AS c FROM wa_users`),
      db.query(`SELECT count(*)::int AS c FROM wa_otps WHERE created_at > now() - interval '24 hours'`),
      db.query(`SELECT count(*)::int AS c FROM wa_messages WHERE created_at > now() - interval '24 hours'`),
      db.query(`SELECT count(*)::int AS c FROM wa_users WHERE disabled_at IS NOT NULL`),
    ]);
    const st =
      status === "open"
        ? '<span class="badge ok"><span class="dot"></span>Connected</span>'
        : status === "pairing"
          ? '<span class="badge muted"><span class="dot"></span>Pairing</span>'
          : `<span class="badge off"><span class="dot"></span>${esc(status)}</span>`;
    res.type("html").send(
      shell(
        "Dashboard",
        "/admin",
        `<h1>Dashboard</h1><p class="sub">Complete control over WhatsApp auth</p>
      <div class="grid">
        <div class="stat"><div class="label">Status</div><div class="value" style="font-size:15px">${st}</div></div>
        <div class="stat"><div class="label">Linked</div><div class="value" style="font-size:14px">${esc(waUser || "—")}</div></div>
        <div class="stat"><div class="label">Users</div><div class="value">${uc[0].c}</div></div>
        <div class="stat"><div class="label">Disabled</div><div class="value">${dc[0].c}</div></div>
        <div class="stat"><div class="label">OTPs · 24h</div><div class="value">${oc[0].c}</div></div>
        <div class="stat"><div class="label">Msgs · 24h</div><div class="value">${mc[0].c}</div></div>
      </div>
      ${
        pairingCode
          ? `<div class="card"><h2>Pairing code</h2><p class="hint">WhatsApp → Linked devices → Link with phone number</p>
             <div class="code">${esc(pairingCode)}</div>
             <p class="hint" style="margin-top:12px"><a href="/admin/pairing">Pairing controls →</a></p></div>`
          : `<div class="card"><h2>Quick actions</h2>
             <div class="row" style="margin-top:8px">
               <a class="btn ghost sm" href="/admin/users">Users</a>
               <a class="btn ghost sm" href="/admin/send">Send message</a>
               <a class="btn ghost sm" href="/admin/pairing">Pairing</a>
               <a class="btn ghost sm" href="/admin/templates">Edit messages</a>
               <a class="btn ghost sm" href="/admin/system">System</a>
             </div></div>`
      }`,
        flashFrom(req)
      )
    );
  });

  // —— Pairing (unchanged logic) ——
  app.get("/admin/pairing", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const phone = (await db.getSetting("pairing_phone", process.env.PAIRING_PHONE || "")) || "";
    const status = ctl.getStatus?.() || "unknown";
    const code = ctl.getPairingCode?.() || null;
    const waUser = ctl.getUser?.() || null;
    const registered = ctl.isRegistered?.() || false;
    res.type("html").send(
      shell(
        "Pairing",
        "/admin/pairing",
        `<h1>Pairing</h1><p class="sub">Link WhatsApp without touching Render.</p>
      <div class="split">
        <div class="card">
          <h2>Status</h2>
          <div class="field"><label>Connection</label><div>${esc(status)}</div></div>
          <div class="field"><label>Registered</label><div>${registered ? "Yes" : "No"}</div></div>
          <div class="field"><label>Linked as</label><div class="mono">${esc(waUser || "—")}</div></div>
          ${code ? `<div class="field"><label>Code</label><div class="code">${esc(code)}</div></div>` : `<p class="hint">No active code</p>`}
        </div>
        <div class="card">
          <h2>Controls</h2>
          <form method="POST" action="/admin/pairing/phone">
            <div class="field"><label>Phone (digits + country code)</label>
              <input name="phone" value="${esc(String(phone).replace(/\D/g, ""))}" placeholder="254736147257"/>
            </div>
            <button class="btn" type="submit">Save phone</button>
          </form>
          <div class="row" style="margin-top:14px">
            <form method="POST" action="/admin/pairing/request"><button class="btn ghost" type="submit">Request code</button></form>
            <form method="POST" action="/admin/pairing/reconnect"><button class="btn ghost" type="submit">Reconnect</button></form>
          </div>
          <form method="POST" action="/admin/pairing/logout" style="margin-top:14px" onsubmit="return confirm('Clear WhatsApp session from Neon?')">
            <button class="btn danger sm" type="submit">Clear session</button>
          </form>
        </div>
      </div>`,
        flashFrom(req)
      )
    );
  });

  app.post("/admin/pairing/phone", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const phone = String(req.body?.phone || "").replace(/\D/g, "");
    if (phone.length < 10) return res.redirect("/admin/pairing?err=" + qok("Invalid phone"));
    await db.setSetting("pairing_phone", phone);
    ctl.setPairingPhone?.(phone);
    res.redirect("/admin/pairing?ok=" + qok("Phone saved"));
  });
  app.post("/admin/pairing/request", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      const code = await ctl.requestPairing?.();
      if (code) return res.redirect("/admin/pairing?ok=" + qok("Code: " + code));
      res.redirect("/admin/pairing?err=" + qok("No code yet — Reconnect, wait, then Request"));
    } catch (e) {
      res.redirect("/admin/pairing?err=" + qok(String(e.message || e)));
    }
  });
  app.post("/admin/pairing/reconnect", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      await ctl.reconnect?.();
      res.redirect("/admin/pairing?ok=" + qok("Reconnect started"));
    } catch (e) {
      res.redirect("/admin/pairing?err=" + qok(String(e.message || e)));
    }
  });
  app.post("/admin/pairing/logout", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      await ctl.logoutSession?.();
      res.redirect("/admin/pairing?ok=" + qok("Session cleared"));
    } catch (e) {
      res.redirect("/admin/pairing?err=" + qok(String(e.message || e)));
    }
  });

  // —— Users list ——
  app.get("/admin/users", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const q = String(req.query?.q || "").trim();
    let rows;
    if (q) {
      const { rows: r } = await db.query(
        `SELECT id, wa_e164, email, name, is_admin, disabled_at, created_at FROM wa_users
         WHERE wa_e164 ILIKE $1 OR coalesce(name,'') ILIKE $1 OR coalesce(email,'') ILIKE $1
         ORDER BY created_at DESC LIMIT 200`,
        [`%${q}%`]
      );
      rows = r;
    } else {
      const { rows: r } = await db.query(
        `SELECT id, wa_e164, email, name, is_admin, disabled_at, created_at FROM wa_users ORDER BY created_at DESC LIMIT 200`
      );
      rows = r;
    }
    const body = rows
      .map(
        (u) => `<tr>
      <td><a href="/admin/users/${u.id}" class="mono">${esc(u.wa_e164)}</a></td>
      <td>${esc(u.name || "—")}</td>
      <td>${u.is_admin ? '<span class="badge">Admin</span>' : "—"}</td>
      <td>${u.disabled_at ? '<span class="badge off">Disabled</span>' : '<span class="badge ok">Active</span>'}</td>
      <td style="color:var(--muted);font-size:12px">${new Date(u.created_at).toISOString().slice(0, 16)}</td>
      <td class="row">
        <a class="btn ghost sm" href="/admin/users/${u.id}">Open</a>
        <form method="POST" action="/admin/users/${u.id}/toggle"><button class="btn ghost sm" type="submit">${u.disabled_at ? "Enable" : "Disable"}</button></form>
        <form method="POST" action="/admin/users/${u.id}/delete" onsubmit="return confirm('Permanently delete ${esc(u.wa_e164)}?')">
          <button class="btn danger sm" type="submit">Delete</button>
        </form>
      </td>
    </tr>`
      )
      .join("");
    res.type("html").send(
      shell(
        "Users",
        "/admin/users",
        `<h1>Users</h1><p class="sub">Full control — edit, disable, delete. One account per number.</p>
      <form class="search" method="GET" action="/admin/users">
        <input name="q" value="${esc(q)}" placeholder="Search phone, name, email"/>
        <button class="btn ghost" type="submit">Search</button>
      </form>
      <div class="card">
        <h2>Create user</h2>
        <form method="POST" action="/admin/users/create" class="row">
          <input name="phone" placeholder="+2547..." style="max-width:200px" required/>
          <input name="name" placeholder="Name" style="max-width:160px"/>
          <input name="email" placeholder="Email" style="max-width:200px"/>
          <button class="btn sm" type="submit">Create</button>
        </form>
      </div>
      <div class="card" style="padding:0;overflow:auto">
      <table>
        <thead><tr><th>Phone</th><th>Name</th><th>Role</th><th>Status</th><th>Joined</th><th></th></tr></thead>
        <tbody>${body || "<tr><td colspan=6 style=padding:20px;color:var(--muted)>No users</td></tr>"}</tbody>
      </table></div>`,
        flashFrom(req)
      )
    );
  });

  app.post("/admin/users/create", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    let phone = String(req.body?.phone || "").replace(/\D/g, "");
    if (phone.startsWith("0") && phone.length === 10) phone = "254" + phone.slice(1);
    if (phone.length < 10) return res.redirect("/admin/users?err=" + qok("Invalid phone"));
    const e164 = `+${phone}`;
    const name = String(req.body?.name || "").trim() || null;
    const email = String(req.body?.email || "").trim() || null;
    try {
      await db.query(
        `INSERT INTO wa_users (wa_e164, name, email) VALUES ($1,$2,$3)
         ON CONFLICT (wa_e164) DO UPDATE SET name = COALESCE(EXCLUDED.name, wa_users.name),
           email = COALESCE(EXCLUDED.email, wa_users.email), updated_at = now()`,
        [e164, name, email]
      );
      res.redirect("/admin/users?ok=" + qok("User saved: " + e164));
    } catch (e) {
      res.redirect("/admin/users?err=" + qok(String(e.message || e)));
    }
  });

  app.post("/admin/users/:id/toggle", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(
      `UPDATE wa_users SET disabled_at = CASE WHEN disabled_at IS NULL THEN now() ELSE NULL END, updated_at = now() WHERE id = $1`,
      [req.params.id]
    );
    res.redirect(req.get("Referer")?.includes("/admin/users/") ? `/admin/users/${req.params.id}` : "/admin/users");
  });

  app.post("/admin/users/:id/admin", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`UPDATE wa_users SET is_admin = NOT is_admin, updated_at = now() WHERE id = $1`, [req.params.id]);
    res.redirect(`/admin/users/${req.params.id}?ok=` + qok("Role updated"));
  });

  app.post("/admin/users/:id/delete", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const id = req.params.id;
    await db.query(`DELETE FROM wa_sessions WHERE user_id = $1`, [id]).catch(() => {});
    await db.query(
      `DELETE FROM wa_otps WHERE wa_e164 = (SELECT wa_e164 FROM wa_users WHERE id = $1)`,
      [id]
    ).catch(() => {});
    await db.query(`DELETE FROM wa_users WHERE id = $1`, [id]);
    res.redirect("/admin/users?ok=" + qok("User deleted"));
  });

  // —— User detail ——
  app.get("/admin/users/:id", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT id, wa_e164, email, name, is_admin, disabled_at, notes, created_at, updated_at FROM wa_users WHERE id = $1`,
      [req.params.id]
    );
    const u = rows[0];
    if (!u) return res.redirect("/admin/users?err=" + qok("Not found"));
    const { rows: msgs } = await db.query(
      `SELECT direction, left(body,120) AS body, created_at FROM wa_messages WHERE wa_e164 = $1 ORDER BY id DESC LIMIT 20`,
      [u.wa_e164]
    );
    const { rows: otps } = await db.query(
      `SELECT purpose, attempts, used_at, expires_at, created_at FROM wa_otps WHERE wa_e164 = $1 ORDER BY created_at DESC LIMIT 10`,
      [u.wa_e164]
    );
    const msgRows = msgs
      .map(
        (m) =>
          `<tr><td style="color:var(--muted);font-size:12px">${new Date(m.created_at).toISOString().slice(0, 19)}</td><td>${esc(m.direction)}</td><td>${esc(m.body)}</td></tr>`
      )
      .join("");
    const otpRows = otps
      .map((o) => {
        const st = o.used_at ? "used" : new Date(o.expires_at) > new Date() ? "active" : "expired";
        return `<tr><td style="color:var(--muted);font-size:12px">${new Date(o.created_at).toISOString().slice(0, 16)}</td><td>${esc(o.purpose)}</td><td>${o.attempts}</td><td>${st}</td></tr>`;
      })
      .join("");
    res.type("html").send(
      shell(
        u.wa_e164,
        "/admin/users",
        `<p class="hint"><a href="/admin/users">← Users</a></p>
      <h1 class="mono">${esc(u.wa_e164)}</h1>
      <p class="sub">${u.disabled_at ? "Disabled" : "Active"}${u.is_admin ? " · Admin" : ""} · joined ${new Date(u.created_at).toISOString().slice(0, 10)}</p>
      <div class="split">
        <div class="card">
          <h2>Edit profile</h2>
          <form method="POST" action="/admin/users/${u.id}/update">
            <div class="field"><label>Name</label><input name="name" value="${esc(u.name || "")}"/></div>
            <div class="field"><label>Email</label><input name="email" value="${esc(u.email || "")}"/></div>
            <div class="field"><label>Notes (admin only)</label><textarea name="notes">${esc(u.notes || "")}</textarea></div>
            <button class="btn" type="submit">Save</button>
          </form>
        </div>
        <div class="card">
          <h2>Actions</h2>
          <div class="row" style="margin-bottom:12px">
            <form method="POST" action="/admin/users/${u.id}/toggle"><button class="btn ghost sm" type="submit">${u.disabled_at ? "Enable" : "Disable"}</button></form>
            <form method="POST" action="/admin/users/${u.id}/admin"><button class="btn ghost sm" type="submit">${u.is_admin ? "Revoke admin" : "Make admin"}</button></form>
          </div>
          <form method="POST" action="/admin/send" class="field">
            <input type="hidden" name="to" value="${esc(u.wa_e164)}"/>
            <label>Send WhatsApp</label>
            <textarea name="text" placeholder="Message…" required></textarea>
            <button class="btn sm" type="submit" style="margin-top:8px">Send</button>
          </form>
          <div class="row" style="margin-top:12px">
            <form method="POST" action="/admin/users/${u.id}/clear-otps"><button class="btn ghost sm" type="submit">Clear OTPs</button></form>
            <form method="POST" action="/admin/users/${u.id}/clear-msgs" onsubmit="return confirm('Delete message history?')"><button class="btn ghost sm" type="submit">Clear messages</button></form>
            <form method="POST" action="/admin/users/${u.id}/delete" onsubmit="return confirm('DELETE this user permanently?')"><button class="btn danger sm" type="submit">Delete user</button></form>
          </div>
        </div>
      </div>
      <div class="card" style="padding:0;overflow:auto"><h2 style="padding:16px 16px 0">Recent messages</h2>
        <table><thead><tr><th>Time</th><th>Dir</th><th>Body</th></tr></thead>
        <tbody>${msgRows || "<tr><td colspan=3 style=padding:16px;color:var(--muted)>None</td></tr>"}</tbody></table>
      </div>
      <div class="card" style="padding:0;overflow:auto"><h2 style="padding:16px 16px 0">OTPs</h2>
        <table><thead><tr><th>Created</th><th>Purpose</th><th>Tries</th><th>Status</th></tr></thead>
        <tbody>${otpRows || "<tr><td colspan=4 style=padding:16px;color:var(--muted)>None</td></tr>"}</tbody></table>
      </div>`,
        flashFrom(req)
      )
    );
  });

  app.post("/admin/users/:id/update", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const name = String(req.body?.name || "").trim() || null;
    const email = String(req.body?.email || "").trim() || null;
    const notes = String(req.body?.notes || "").trim() || null;
    await db.query(
      `UPDATE wa_users SET name=$2, email=$3, notes=$4, updated_at=now() WHERE id=$1`,
      [req.params.id, name, email, notes]
    );
    res.redirect(`/admin/users/${req.params.id}?ok=` + qok("Saved"));
  });

  app.post("/admin/users/:id/clear-otps", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`DELETE FROM wa_otps WHERE wa_e164 = (SELECT wa_e164 FROM wa_users WHERE id = $1)`, [
      req.params.id,
    ]);
    res.redirect(`/admin/users/${req.params.id}?ok=` + qok("OTPs cleared"));
  });

  app.post("/admin/users/:id/clear-msgs", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`DELETE FROM wa_messages WHERE wa_e164 = (SELECT wa_e164 FROM wa_users WHERE id = $1)`, [
      req.params.id,
    ]);
    res.redirect(`/admin/users/${req.params.id}?ok=` + qok("Messages cleared"));
  });

  // —— Send message ——
  app.get("/admin/send", (req, res) => {
    if (!requireAdmin(req, res)) return;
    const to = String(req.query?.to || "");
    res.type("html").send(
      shell(
        "Send",
        "/admin/send",
        `<h1>Send message</h1><p class="sub">Send WhatsApp text via the linked bot.</p>
      <div class="card">
        <form method="POST" action="/admin/send">
          <div class="field"><label>To (E.164 phone)</label>
            <input name="to" value="${esc(to)}" placeholder="+2547..." required/>
          </div>
          <div class="field"><label>Message</label>
            <textarea name="text" required placeholder="Your message…"></textarea>
          </div>
          <button class="btn" type="submit">Send</button>
        </form>
      </div>`,
        flashFrom(req)
      )
    );
  });

  app.post("/admin/send", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const to = String(req.body?.to || "").trim();
    const text = String(req.body?.text || "").trim();
    if (!to || !text) return res.redirect("/admin/send?err=" + qok("to and text required"));
    try {
      await ctl.sendText?.(to, text);
      res.redirect("/admin/send?ok=" + qok("Sent to " + to));
    } catch (e) {
      // queue if offline
      try {
        const phone = to.startsWith("+") ? to : `+${to.replace(/\D/g, "")}`;
        await db.enqueueOutbox(phone, text);
        res.redirect("/admin/send?ok=" + qok("Queued (bot offline)"));
      } catch (e2) {
        res.redirect("/admin/send?err=" + qok(String(e.message || e)));
      }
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
    res.type("html").send(
      shell(
        "Messages",
        "/admin/templates",
        `<h1>Message templates</h1><p class="sub">Use <span class="mono">{{code}}</span> for the OTP.</p>
      <form method="POST" action="/admin/templates">
        <div class="card"><h2>OTP / login</h2>
          <textarea name="otp_message" required>${esc(otp)}</textarea>
        </div>
        <div class="card"><h2>Welcome / help</h2>
          <textarea name="welcome_message" required>${esc(welcome)}</textarea>
        </div>
        <button class="btn" type="submit">Save</button>
      </form>`,
        flashFrom(req)
      )
    );
  });

  app.post("/admin/templates", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const otp = String(req.body?.otp_message || "").trim();
    const welcome = String(req.body?.welcome_message || "").trim();
    if (!otp.includes("{{code}}")) return res.redirect("/admin/templates?err=" + qok("OTP must include {{code}}"));
    await db.setSetting("otp_message", otp);
    await db.setSetting("welcome_message", welcome);
    res.redirect("/admin/templates?ok=" + qok("Saved"));
  });

  // —— Activity ——
  app.get("/admin/activity", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT wa_e164, direction, left(body,180) AS body, created_at FROM wa_messages ORDER BY id DESC LIMIT 150`
    );
    const body = rows
      .map(
        (m) => `<tr>
      <td style="color:var(--muted);font-size:12px;white-space:nowrap">${new Date(m.created_at).toISOString().slice(0, 19)}</td>
      <td class="mono"><a href="/admin/users?q=${encodeURIComponent(m.wa_e164)}">${esc(m.wa_e164)}</a></td>
      <td>${esc(m.direction)}</td><td>${esc(m.body)}</td></tr>`
      )
      .join("");
    res.type("html").send(
      shell(
        "Activity",
        "/admin/activity",
        `<h1>Activity</h1><p class="sub">Recent WhatsApp traffic</p>
      <form method="POST" action="/admin/activity/clear" onsubmit="return confirm('Delete ALL message logs?')" style="margin-bottom:12px">
        <button class="btn danger sm" type="submit">Clear all messages</button>
      </form>
      <div class="card" style="padding:0;overflow:auto"><table>
        <thead><tr><th>Time</th><th>Phone</th><th>Dir</th><th>Body</th></tr></thead>
        <tbody>${body || "<tr><td colspan=4 style=padding:20px;color:var(--muted)>None</td></tr>"}</tbody>
      </table></div>`,
        flashFrom(req)
      )
    );
  });

  app.post("/admin/activity/clear", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`DELETE FROM wa_messages`);
    res.redirect("/admin/activity?ok=" + qok("All messages deleted"));
  });

  // —— OTPs ——
  app.get("/admin/otps", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT id, wa_e164, purpose, attempts, expires_at, used_at, created_at FROM wa_otps ORDER BY created_at DESC LIMIT 150`
    );
    const body = rows
      .map((o) => {
        const st = o.used_at
          ? '<span class="badge ok">Used</span>'
          : new Date(o.expires_at) > new Date()
            ? '<span class="badge">Active</span>'
            : '<span class="badge off">Expired</span>';
        return `<tr>
      <td style="color:var(--muted);font-size:12px">${new Date(o.created_at).toISOString().slice(0, 19)}</td>
      <td class="mono">${esc(o.wa_e164)}</td>
      <td>${esc(o.purpose)}</td><td>${o.attempts}</td><td>${st}</td>
      <td><form method="POST" action="/admin/otps/${o.id}/delete"><button class="btn ghost sm" type="submit">Delete</button></form></td>
    </tr>`;
      })
      .join("");
    res.type("html").send(
      shell(
        "OTPs",
        "/admin/otps",
        `<h1>OTPs</h1><p class="sub">Hashes only — codes never stored in plaintext.</p>
      <div class="row" style="margin-bottom:12px">
        <form method="POST" action="/admin/otps/clear-expired"><button class="btn ghost sm" type="submit">Clear expired</button></form>
        <form method="POST" action="/admin/otps/clear-all" onsubmit="return confirm('Delete ALL OTPs?')"><button class="btn danger sm" type="submit">Clear all</button></form>
      </div>
      <div class="card" style="padding:0;overflow:auto"><table>
        <thead><tr><th>Created</th><th>Phone</th><th>Purpose</th><th>Tries</th><th>Status</th><th></th></tr></thead>
        <tbody>${body || "<tr><td colspan=6 style=padding:20px;color:var(--muted)>None</td></tr>"}</tbody>
      </table></div>`,
        flashFrom(req)
      )
    );
  });

  app.post("/admin/otps/:id/delete", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`DELETE FROM wa_otps WHERE id = $1`, [req.params.id]);
    res.redirect("/admin/otps?ok=" + qok("Deleted"));
  });
  app.post("/admin/otps/clear-expired", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`DELETE FROM wa_otps WHERE expires_at < now() OR used_at IS NOT NULL`);
    res.redirect("/admin/otps?ok=" + qok("Expired/used cleared"));
  });
  app.post("/admin/otps/clear-all", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`DELETE FROM wa_otps`);
    res.redirect("/admin/otps?ok=" + qok("All OTPs deleted"));
  });

  // —— Outbox ——
  app.get("/admin/outbox", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT id, wa_e164, left(body,120) AS body, status, created_at, sent_at FROM wa_outbox ORDER BY id DESC LIMIT 100`
    );
    const body = rows
      .map(
        (r) => `<tr>
      <td class="mono">${r.id}</td>
      <td class="mono">${esc(r.wa_e164)}</td>
      <td>${esc(r.body)}</td>
      <td>${esc(r.status)}</td>
      <td style="color:var(--muted);font-size:12px">${new Date(r.created_at).toISOString().slice(0, 16)}</td>
      <td><form method="POST" action="/admin/outbox/${r.id}/delete"><button class="btn ghost sm" type="submit">Delete</button></form></td>
    </tr>`
      )
      .join("");
    res.type("html").send(
      shell(
        "Outbox",
        "/admin/outbox",
        `<h1>Outbox</h1><p class="sub">Queued messages when bot was offline</p>
      <form method="POST" action="/admin/outbox/clear" style="margin-bottom:12px" onsubmit="return confirm('Clear entire outbox?')">
        <button class="btn danger sm" type="submit">Clear outbox</button>
      </form>
      <div class="card" style="padding:0;overflow:auto"><table>
        <thead><tr><th>ID</th><th>To</th><th>Body</th><th>Status</th><th>Created</th><th></th></tr></thead>
        <tbody>${body || "<tr><td colspan=6 style=padding:20px;color:var(--muted)>Empty</td></tr>"}</tbody>
      </table></div>`,
        flashFrom(req)
      )
    );
  });

  app.post("/admin/outbox/:id/delete", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`DELETE FROM wa_outbox WHERE id = $1`, [req.params.id]);
    res.redirect("/admin/outbox?ok=" + qok("Deleted"));
  });
  app.post("/admin/outbox/clear", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`DELETE FROM wa_outbox`);
    res.redirect("/admin/outbox?ok=" + qok("Outbox cleared"));
  });

  // —— System ——
  app.get("/admin/system", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows: authCount } = await db.query(`SELECT count(*)::int AS c FROM wa_baileys_auth`);
    const { rows: settings } = await db.query(`SELECT key, value, updated_at FROM wa_settings ORDER BY key`);
    const setRows = settings
      .map(
        (s) =>
          `<tr><td class="mono">${esc(s.key)}</td><td class="mono" style="max-width:320px;overflow:hidden;text-overflow:ellipsis">${esc(JSON.stringify(s.value)).slice(0, 120)}</td><td style="color:var(--muted);font-size:12px">${new Date(s.updated_at).toISOString().slice(0, 16)}</td></tr>`
      )
      .join("");
    res.type("html").send(
      shell(
        "System",
        "/admin/system",
        `<h1>System</h1><p class="sub">Danger zone and settings inventory</p>
      <div class="grid">
        <div class="stat"><div class="label">Auth keys in Neon</div><div class="value">${authCount[0].c}</div></div>
        <div class="stat"><div class="label">WA status</div><div class="value" style="font-size:16px">${esc(ctl.getStatus?.() || "—")}</div></div>
      </div>
      <div class="card"><h2>Settings</h2>
        <table><thead><tr><th>Key</th><th>Value</th><th>Updated</th></tr></thead>
        <tbody>${setRows || "<tr><td colspan=3 style=color:var(--muted)>None</td></tr>"}</tbody></table>
      </div>
      <div class="card danger-zone">
        <h2>Danger zone</h2>
        <p class="hint">These actions are irreversible.</p>
        <div class="row">
          <form method="POST" action="/admin/pairing/logout" onsubmit="return confirm('Clear WhatsApp session?')">
            <button class="btn danger sm" type="submit">Clear WA session</button>
          </form>
          <form method="POST" action="/admin/system/wipe-users" onsubmit="return confirm('DELETE ALL USERS and related data?')">
            <button class="btn danger sm" type="submit">Wipe all users</button>
          </form>
          <form method="POST" action="/admin/pairing/reconnect">
            <button class="btn ghost sm" type="submit">Force reconnect</button>
          </form>
        </div>
      </div>`,
        flashFrom(req)
      )
    );
  });

  app.post("/admin/system/wipe-users", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    await db.query(`DELETE FROM wa_sessions`).catch(() => {});
    await db.query(`DELETE FROM wa_otps`);
    await db.query(`DELETE FROM wa_messages`);
    await db.query(`DELETE FROM wa_outbox`);
    await db.query(`DELETE FROM wa_users`);
    res.redirect("/admin/system?ok=" + qok("All users wiped"));
  });
}

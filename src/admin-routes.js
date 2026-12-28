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
:root{font-family:system-ui,sans-serif;color-scheme:dark;--bg:#0f1419;--card:#1a2332;--line:#2a3548;--text:#e7ecf3;--muted:#8b9bb4;--accent:#25D366;--danger:#e74c3c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);line-height:1.45}
a{color:var(--accent);text-decoration:none}
header{display:flex;align-items:center;justify-content:space-between;gap:1rem;padding:1rem 1.25rem;border-bottom:1px solid var(--line);background:var(--card);flex-wrap:wrap}
header h1{margin:0;font-size:1.1rem}nav{display:flex;gap:1rem;flex-wrap:wrap;font-size:.9rem}
main{max-width:1100px;margin:0 auto;padding:1.25rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.75rem;margin-bottom:1.25rem}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1rem}
.stat b{display:block;font-size:1.35rem;word-break:break-all}.stat span{color:var(--muted);font-size:.85rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1rem;margin-bottom:1rem;overflow:auto}
table{width:100%;border-collapse:collapse;font-size:.88rem}
th,td{text-align:left;padding:.55rem .4rem;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:.75rem;text-transform:uppercase}
input,button{font:inherit;padding:.55rem .7rem;border-radius:8px;border:1px solid var(--line);background:#0c1118;color:var(--text)}
button{background:var(--accent);color:#041;border:0;font-weight:600;cursor:pointer}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--text)}
.badge{display:inline-block;padding:.12rem .45rem;border-radius:999px;font-size:.72rem;background:#243044}
.badge.ok{background:#0d3b24;color:#7dffa6}.badge.off{background:#3b1d1d;color:#ff9b9b}.badge.admin{background:#1e3a5f;color:#9bd0ff}
.login{max-width:22rem;margin:4rem auto;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1.5rem}
.err{color:#ff8e8e}.muted{color:var(--muted);font-size:.85rem}
.row{display:flex;gap:.4rem;flex-wrap:wrap;align-items:center}
`;

function layout(title, body) {
  return `<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>${title} · Gemi Admin</title><style>${CSS}</style></head><body>
<header>
  <h1>Gemi Admin</h1>
  <nav>
    <a href="/admin">Dashboard</a>
    <a href="/admin/users">Users</a>
    <a href="/admin/messages">Messages</a>
    <a href="/admin/otps">OTPs</a>
    <a href="/admin/logout">Logout</a>
  </nav>
</header>
<main>${body}</main>
</body></html>`;
}

export function mountAdminRoutes(app, { getStatus, getUser }) {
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
    const cookies = parseCookies(req.headers.cookie);
    if (verify(cookies[ADMIN_COOKIE], secret())?.admin) return res.redirect("/admin");
    res.type("html").send(`<!DOCTYPE html><html><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Admin login</title><style>${CSS}</style></head><body>
<div class="login">
  <h2>Admin access</h2>
  <p class="muted">Use the same value as <code>INTERNAL_SECRET</code> (or <code>ADMIN_SECRET</code>) from Render env.</p>
  <form method="POST" action="/admin/login">
    <input type="password" name="secret" placeholder="Admin secret" style="width:100%;margin:.5rem 0" required autocomplete="current-password"/>
    <button type="submit" style="width:100%">Sign in</button>
  </form>
  ${req.query?.err ? `<p class="err">Wrong secret</p>` : ""}
</div></body></html>`);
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
    const status = getStatus?.() || "unknown";
    const waUser = getUser?.() || null;
    const [{ rows: uc }, { rows: oc }, { rows: mc }, { rows: recent }] = await Promise.all([
      db.query(`SELECT count(*)::int AS c FROM wa_users`),
      db.query(`SELECT count(*)::int AS c FROM wa_otps WHERE created_at > now() - interval '24 hours'`),
      db.query(`SELECT count(*)::int AS c FROM wa_messages WHERE created_at > now() - interval '24 hours'`),
      db.query(
        `SELECT id, wa_e164, email, name, is_admin, disabled_at, created_at FROM wa_users ORDER BY created_at DESC LIMIT 10`
      ),
    ]);
    const rows = recent
      .map(
        (u) => `<tr>
      <td><code>${esc(u.wa_e164)}</code></td>
      <td>${esc(u.name || "—")}</td>
      <td>${u.is_admin ? '<span class="badge admin">admin</span>' : ""} ${
          u.disabled_at ? '<span class="badge off">disabled</span>' : '<span class="badge ok">active</span>'
        }</td>
      <td class="muted">${new Date(u.created_at).toISOString().slice(0, 16)}</td>
    </tr>`
      )
      .join("");
    res.type("html").send(
      layout(
        "Dashboard",
        `<div class="grid">
        <div class="stat"><b>${esc(status)}</b><span>WhatsApp status</span></div>
        <div class="stat"><b>${esc(waUser || "—")}</b><span>Linked device</span></div>
        <div class="stat"><b>${uc[0].c}</b><span>Users</span></div>
        <div class="stat"><b>${oc[0].c}</b><span>OTPs (24h)</span></div>
        <div class="stat"><b>${mc[0].c}</b><span>Messages (24h)</span></div>
      </div>
      <div class="card">
        <h3>Recent users</h3>
        <p class="muted">One account per phone number is enforced (unique <code>wa_e164</code>).</p>
        <table>
          <thead><tr><th>Phone</th><th>Name</th><th>Status</th><th>Joined</th></tr></thead>
          <tbody>${rows || "<tr><td colspan=4 class=muted>No users yet</td></tr>"}</tbody>
        </table>
      </div>`
      )
    );
  });

  app.get("/admin/users", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT id, wa_e164, email, name, is_admin, disabled_at, created_at FROM wa_users ORDER BY created_at DESC LIMIT 200`
    );
    const body = rows
      .map(
        (u) => `<tr>
      <td><code>${esc(u.wa_e164)}</code></td>
      <td>${esc(u.name || "—")}</td>
      <td>${esc(u.email || "—")}</td>
      <td>${u.is_admin ? '<span class="badge admin">admin</span>' : "—"}</td>
      <td>${u.disabled_at ? '<span class="badge off">disabled</span>' : '<span class="badge ok">active</span>'}</td>
      <td class="muted">${new Date(u.created_at).toISOString().slice(0, 16)}</td>
      <td class="row">
        <form method="POST" action="/admin/users/${u.id}/toggle" style="display:inline"><button class="ghost" type="submit">${u.disabled_at ? "Enable" : "Disable"}</button></form>
        <form method="POST" action="/admin/users/${u.id}/admin" style="display:inline"><button class="ghost" type="submit">${u.is_admin ? "Revoke admin" : "Make admin"}</button></form>
      </td>
    </tr>`
      )
      .join("");
    res.type("html").send(
      layout(
        "Users",
        `<div class="card"><h3>Users (${rows.length})</h3>
      <table>
        <thead><tr><th>Phone</th><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Joined</th><th>Actions</th></tr></thead>
        <tbody>${body || "<tr><td colspan=7 class=muted>None</td></tr>"}</tbody>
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

  app.get("/admin/messages", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT id, wa_e164, direction, left(body, 200) AS body, created_at FROM wa_messages ORDER BY id DESC LIMIT 100`
    );
    const body = rows
      .map(
        (m) => `<tr>
      <td class="muted">${new Date(m.created_at).toISOString().slice(0, 19)}</td>
      <td><code>${esc(m.wa_e164)}</code></td>
      <td>${esc(m.direction)}</td>
      <td>${esc(m.body)}</td>
    </tr>`
      )
      .join("");
    res.type("html").send(
      layout(
        "Messages",
        `<div class="card"><h3>Recent messages</h3>
      <table><thead><tr><th>Time</th><th>Phone</th><th>Dir</th><th>Body</th></tr></thead>
      <tbody>${body || "<tr><td colspan=4 class=muted>None</td></tr>"}</tbody></table></div>`
      )
    );
  });

  app.get("/admin/otps", async (req, res) => {
    if (!requireAdmin(req, res)) return;
    const { rows } = await db.query(
      `SELECT id, wa_e164, purpose, attempts, expires_at, used_at, created_at FROM wa_otps ORDER BY created_at DESC LIMIT 100`
    );
    const body = rows
      .map((o) => {
        const active = !o.used_at && new Date(o.expires_at) > new Date();
        const st = o.used_at
          ? '<span class="badge ok">used</span>'
          : active
            ? '<span class="badge">active</span>'
            : '<span class="badge off">expired</span>';
        return `<tr>
      <td class="muted">${new Date(o.created_at).toISOString().slice(0, 19)}</td>
      <td><code>${esc(o.wa_e164)}</code></td>
      <td>${esc(o.purpose)}</td>
      <td>${o.attempts}</td>
      <td>${st}</td>
      <td class="muted">${new Date(o.expires_at).toISOString().slice(0, 16)}</td>
    </tr>`;
      })
      .join("");
    res.type("html").send(
      layout(
        "OTPs",
        `<div class="card"><h3>OTP log (hashes only — codes never stored)</h3>
      <table><thead><tr><th>Created</th><th>Phone</th><th>Purpose</th><th>Attempts</th><th>Status</th><th>Expires</th></tr></thead>
      <tbody>${body || "<tr><td colspan=6 class=muted>None</td></tr>"}</tbody></table></div>`
      )
    );
  });
}

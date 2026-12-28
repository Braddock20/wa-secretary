import pg from "pg";

const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false },
  max: 5,
});

export async function query(text, params) {
  return pool.query(text, params);
}

export async function loadAuth() {
  const { rows } = await query("SELECT id, data FROM wa_baileys_auth");
  const map = {};
  for (const r of rows) map[r.id] = r.data;
  return map;
}

export async function saveAuthKey(id, data) {
  await query(
    `INSERT INTO wa_baileys_auth (id, data, updated_at) VALUES ($1, $2::jsonb, now())
     ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()`,
    [id, JSON.stringify(data)]
  );
}

export async function removeAuthKey(id) {
  await query("DELETE FROM wa_baileys_auth WHERE id = $1", [id]);
}

export async function clearAuth() {
  await query("DELETE FROM wa_baileys_auth");
}

export async function logMessage(waE164, direction, body) {
  await query(
    "INSERT INTO wa_messages (wa_e164, direction, body) VALUES ($1, $2, $3)",
    [waE164, direction, body?.slice?.(0, 4000) ?? String(body)]
  );
}

export async function claimOutbox(limit = 10) {
  const { rows } = await query(
    `UPDATE wa_outbox SET status = 'sending'
     WHERE id IN (
       SELECT id FROM wa_outbox WHERE status = 'pending' ORDER BY id ASC LIMIT $1
       FOR UPDATE SKIP LOCKED
     )
     RETURNING id, wa_e164, body`,
    [limit]
  );
  return rows;
}

export async function markOutboxSent(id) {
  await query("UPDATE wa_outbox SET status = 'sent', sent_at = now() WHERE id = $1", [id]);
}

export async function markOutboxFailed(id) {
  await query("UPDATE wa_outbox SET status = 'failed' WHERE id = $1", [id]);
}

export async function enqueueOutbox(waE164, body) {
  const { rows } = await query(
    "INSERT INTO wa_outbox (wa_e164, body) VALUES ($1, $2) RETURNING id",
    [waE164, body]
  );
  return rows[0].id;
}

export async function getSetting(key, fallback = null) {
  const { rows } = await query(`SELECT value FROM wa_settings WHERE key = $1`, [key]);
  if (!rows[0]) return fallback;
  return rows[0].value;
}

export async function setSetting(key, value) {
  await query(
    `INSERT INTO wa_settings (key, value, updated_at) VALUES ($1, $2::jsonb, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
    [key, JSON.stringify(value)]
  );
}

export async function getSettings(keys) {
  const { rows } = await query(`SELECT key, value FROM wa_settings WHERE key = ANY($1)`, [keys]);
  const out = {};
  for (const r of rows) out[r.key] = r.value;
  return out;
}

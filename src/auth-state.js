/**
 * Baileys auth state stored in Neon Postgres (wa_baileys_auth).
 * Survives Render redeploys, sleep, and moving to another host.
 */
import { initAuthCreds, BufferJSON, proto } from "@whiskeysockets/baileys";
import * as db from "./db.js";

function serialize(data) {
  return JSON.parse(JSON.stringify(data, BufferJSON.replacer));
}

function deserialize(data) {
  if (data == null) return null;
  return JSON.parse(JSON.stringify(data), BufferJSON.reviver);
}

/**
 * @returns {Promise<{ state: import('@whiskeysockets/baileys').AuthenticationState, saveCreds: () => Promise<void> }>}
 */
export async function usePostgresAuthState() {
  const map = await db.loadAuth(); // { id: json }

  const creds = map.creds ? deserialize(map.creds) : initAuthCreds();

  // Half-linked state: WhatsApp shows device, but Baileys left registered=false
  // after a 515 restart mid-pair. If me is set, treat as registered so we
  // reconnect instead of requesting another pairing code.
  if (creds?.me?.id && !creds.registered) {
    console.log("Healing creds: me is set but registered=false → forcing registered=true");
    creds.registered = true;
  }

  const keys = {
    get: async (type, ids) => {
      const out = {};
      for (const id of ids) {
        const key = `${type}-${id}`;
        const raw = map[key] ?? (await loadOne(key));
        if (raw != null) {
          let val = deserialize(raw);
          if (type === "app-state-sync-key" && val) {
            val = proto.Message.AppStateSyncKeyData.create(val);
          }
          out[id] = val;
          map[key] = raw; // cache
        }
      }
      return out;
    },
    set: async (data) => {
      const tasks = [];
      for (const category of Object.keys(data)) {
        for (const id of Object.keys(data[category])) {
          const key = `${category}-${id}`;
          const value = data[category][id];
          if (value) {
            const ser = serialize(value);
            map[key] = ser;
            tasks.push(db.saveAuthKey(key, ser));
          } else {
            delete map[key];
            tasks.push(db.removeAuthKey(key));
          }
        }
      }
      await Promise.all(tasks);
    },
  };

  async function loadOne(id) {
    const { rows } = await db.query(`SELECT data FROM wa_baileys_auth WHERE id = $1`, [id]);
    if (!rows[0]) return null;
    map[id] = rows[0].data;
    return rows[0].data;
  }

  async function saveCreds() {
    const ser = serialize(creds);
    map.creds = ser;
    await db.saveAuthKey("creds", ser);
  }

  // Persist initial creds if first run
  if (!map.creds) {
    await saveCreds();
  }

  return {
    state: { creds, keys },
    saveCreds,
  };
}

/**
 * Import a multi-file auth folder into Postgres (one-time migration).
 * Safe to call if folder is empty/missing.
 */
export async function migrateMultiFileToPostgres(authDir) {
  const fs = await import("fs");
  const path = await import("path");
  if (!fs.existsSync(authDir)) return { imported: 0 };
  const files = fs.readdirSync(authDir).filter((f) => f.endsWith(".json"));
  let imported = 0;
  for (const file of files) {
    const id = file.replace(/\.json$/, "");
    try {
      const raw = JSON.parse(fs.readFileSync(path.join(authDir, file), "utf8"));
      // files already use BufferJSON shape
      await db.saveAuthKey(id, raw);
      imported++;
    } catch (e) {
      console.error("migrate skip", file, e.message);
    }
  }
  return { imported };
}

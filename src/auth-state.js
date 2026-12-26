/**
 * Postgres-backed Baileys auth state (survives Render restarts).
 */
import { initAuthCreds, BufferJSON, proto } from "@whiskeysockets/baileys";
import * as db from "./db.js";

function revive(obj) {
  return JSON.parse(JSON.stringify(obj), BufferJSON.reviver);
}
function freeze(obj) {
  return JSON.parse(JSON.stringify(obj, BufferJSON.replacer));
}

export async function usePostgresAuthState() {
  const stored = await db.loadAuth();
  const creds = stored.creds ? revive(stored.creds) : initAuthCreds();
  const keys = {};

  // preload keys from db
  for (const [k, v] of Object.entries(stored)) {
    if (k === "creds") continue;
    keys[k] = revive(v);
  }

  const state = {
    creds,
    keys: {
      get: async (type, ids) => {
        const out = {};
        for (const id of ids) {
          const key = `${type}-${id}`;
          let val = keys[key];
          if (typeof val === "undefined") {
            // try db
            const { rows } = await db.query("SELECT data FROM wa_baileys_auth WHERE id = $1", [key]);
            if (rows[0]) {
              val = revive(rows[0].data);
              keys[key] = val;
            }
          }
          if (val) {
            if (type === "app-state-sync-key" && val) {
              val = proto.Message.AppStateSyncKeyData.fromObject(val);
            }
            out[id] = val;
          }
        }
        return out;
      },
      set: async (data) => {
        for (const category of Object.keys(data)) {
          for (const id of Object.keys(data[category])) {
            const key = `${category}-${id}`;
            const value = data[category][id];
            if (value) {
              keys[key] = value;
              await db.saveAuthKey(key, freeze(value));
            } else {
              delete keys[key];
              await db.removeAuthKey(key);
            }
          }
        }
      },
    },
  };

  const saveCreds = async () => {
    if (state.creds.me && !state.creds.registered) return;
    await db.saveAuthKey("creds", freeze(state.creds));
  };

  // persist initial creds if new
  if (!stored.creds) await saveCreds();

  return { state, saveCreds };
}

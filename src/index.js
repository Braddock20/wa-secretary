import express from "express";
import makeWASocket, {
  DisconnectReason,
  fetchLatestBaileysVersion,
  makeCacheableSignalKeyStore,
  Browsers,
} from "@whiskeysockets/baileys";
import { Boom } from "@hapi/boom";
import P from "pino";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import * as db from "./db.js";
import { usePostgresAuthState, migrateMultiFileToPostgres } from "./auth-state.js";
import { mountAuthRoutes } from "./auth-routes.js";
import { mountAdminRoutes } from "./admin-routes.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const AUTH_DIR = process.env.AUTH_DIR || path.join(__dirname, "..", "auth_session");
const PORT = Number(process.env.PORT || 3000);
const INTERNAL_SECRET = process.env.INTERNAL_SECRET || "";
const logger = P({ level: process.env.LOG_LEVEL || "info" });

let sock = null;
let connectionStatus = "starting";
let lastPairingCode = null;
let pairingRequested = false;
let pairingBackoffMs = 0;
let lastPairingAttempt = 0;
let pairingPhone = (process.env.PAIRING_PHONE || "").replace(/\D/g, "");
let restarting = false;

async function refreshPairingPhone() {
  try {
    const fromDb = await db.getSetting("pairing_phone", null);
    if (fromDb) pairingPhone = String(fromDb).replace(/\D/g, "");
  } catch {}
  return pairingPhone;
}

function normalizeE164(jidsOrPhone) {
  if (!jidsOrPhone) return null;
  let s = String(jidsOrPhone);
  if (s.includes("@")) s = s.split("@")[0];
  s = s.replace(/\D/g, "");
  return s ? `+${s}` : null;
}
function toJid(e164) {
  return `${String(e164).replace(/\D/g, "")}@s.whatsapp.net`;
}

async function requestCodeWithBackoff(sockInstance, phone) {
  const now = Date.now();
  if (pairingBackoffMs > 0 && now - lastPairingAttempt < pairingBackoffMs) {
    const wait = Math.ceil((pairingBackoffMs - (now - lastPairingAttempt)) / 1000);
    console.log(`Pairing rate-limited — waiting ${wait}s`);
    return null;
  }
  lastPairingAttempt = now;
  await new Promise((r) => setTimeout(r, 2500));
  const code = await sockInstance.requestPairingCode(phone);
  pairingBackoffMs = 0;
  return code;
}

async function startSock() {
  if (restarting) return;
  try {
    if (fs.existsSync(AUTH_DIR)) {
      const { imported } = await migrateMultiFileToPostgres(AUTH_DIR);
      if (imported) console.log("Migrated", imported, "auth keys from disk → Neon");
    }
  } catch (e) {
    console.error("auth migrate error", e?.message || e);
  }

  await refreshPairingPhone();
  const { state, saveCreds } = await usePostgresAuthState();
  console.log("Auth from Neon — registered?", !!state.creds?.registered, "me:", state.creds?.me?.id || null);

  const { version, isLatest } = await fetchLatestBaileysVersion();
  console.log("WA version", version.join("."), "latest?", isLatest);

  sock = makeWASocket({
    version,
    auth: {
      creds: state.creds,
      keys: makeCacheableSignalKeyStore(state.keys, logger),
    },
    logger,
    printQRInTerminal: false,
    browser: Browsers.ubuntu("Chrome"),
    syncFullHistory: false,
    markOnlineOnConnect: false,
    generateHighQualityLinkPreview: false,
  });

  sock.ev.on("creds.update", saveCreds);

  sock.ev.on("connection.update", async (update) => {
    const { connection, lastDisconnect, qr } = update;

    if (qr && pairingPhone && !state.creds.registered && !state.creds.me?.id && !pairingRequested) {
      pairingRequested = true;
      connectionStatus = "pairing";
      try {
        const code = await requestCodeWithBackoff(sock, pairingPhone);
        if (code) {
          lastPairingCode = code;
          console.log("\n========================================");
          console.log(" PAIRING CODE:", code);
          console.log(" Phone:", pairingPhone);
          console.log("========================================\n");
        } else {
          pairingRequested = false;
        }
      } catch (e) {
        const msg = String(e?.message || e);
        logger.error(e, "requestPairingCode failed");
        console.error("Pairing code error:", msg);
        pairingRequested = false;
        if (msg.includes("rate-overlimit") || msg.includes("429")) {
          pairingBackoffMs = 180000 + Math.floor(Math.random() * 120000);
          console.log(`Rate limited. Retry in ~${Math.round(pairingBackoffMs / 1000)}s`);
          setTimeout(() => {
            pairingRequested = false;
            try {
              sock?.end?.(undefined);
            } catch {}
          }, pairingBackoffMs);
        }
      }
    } else if (qr && !pairingPhone) {
      connectionStatus = "qr";
      console.log("QR available — set pairing phone in admin");
    }

    if (connection === "open") {
      connectionStatus = "open";
      lastPairingCode = null;
      pairingRequested = false;
      pairingBackoffMs = 0;
      if (state.creds && !state.creds.registered) {
        state.creds.registered = true;
      }
      console.log("CONNECTED as", sock.user?.id);
      try { await saveCreds(); } catch (e) { console.error("saveCreds on open", e?.message); }
    }

    if (connection === "close") {
      const statusCode = new Boom(lastDisconnect?.error)?.output?.statusCode;
      connectionStatus = "close";
      console.log("connection closed, code=", statusCode);

      if (statusCode === DisconnectReason.restartRequired || statusCode === 515) {
        pairingRequested = false;
        setTimeout(() => startSock(), 1500);
        return;
      }
      if (statusCode === DisconnectReason.loggedOut || statusCode === 401) {
        console.log("401 loggedOut — clearing session");
        try {
          fs.rmSync(AUTH_DIR, { recursive: true, force: true });
          await db.clearAuth();
        } catch {}
        pairingRequested = false;
        setTimeout(() => startSock(), 5000);
        return;
      }
      const delay = pairingBackoffMs > 0 ? Math.min(pairingBackoffMs, 60000) : 5000;
      pairingRequested = false;
      setTimeout(() => startSock(), delay);
    }
  });

  sock.ev.on("messages.upsert", async ({ messages, type }) => {
    if (type !== "notify") return;
    for (const msg of messages) {
      try {
        await handleIncoming(msg);
      } catch (e) {
        logger.error(e, "handleIncoming");
      }
    }
  });
}

async function handleIncoming(msg) {
  if (msg.key.fromMe) return;
  const jid = msg.key.remoteJid;
  if (!jid || jid.endsWith("@g.us")) return;
  const text =
    msg.message?.conversation ||
    msg.message?.extendedTextMessage?.text ||
    msg.message?.imageMessage?.caption ||
    "";
  const e164 = normalizeE164(jid);
  if (!e164) return;
  await db.logMessage(e164, "in", text);
  const lower = (text || "").trim().toLowerCase();

  if (!lower || lower === "hi" || lower === "hello" || lower === "start" || lower === "help") {
    const welcome =
      (await db.getSetting(
        "welcome_message",
        "👋 *Gemi Secretary*\n\n• *login* — web login code\n• *whoami* — your profile\n• *help*"
      )) || "Send *login* for a code.";
    await reply(jid, e164, welcome);
    return;
  }
  if (lower === "login" || lower === "code" || lower === "otp") {
    const code = String(Math.floor(100000 + Math.random() * 900000));
    const hash = crypto
      .createHash("sha256")
      .update(code + (process.env.OTP_PEPPER || "gemi"))
      .digest("hex");
    await db.query(
      `INSERT INTO wa_otps (wa_e164, code_hash, purpose, expires_at) VALUES ($1,$2,'login', now() + interval '60 minutes')`,
      [e164, hash]
    );
    await db.query(`INSERT INTO wa_users (wa_e164) VALUES ($1) ON CONFLICT (wa_e164) DO NOTHING`, [e164]);
    const tmpl =
      (await db.getSetting(
        "otp_message",
        "🔐 Your Gemi login code is *{{code}}*\nValid for 60 minutes.\nDo not share it."
      )) || "Code: {{code}}";
    await reply(jid, e164, String(tmpl).replaceAll("{{code}}", code));
    return;
  }
  if (lower === "whoami") {
    const { rows } = await db.query(`SELECT wa_e164, email, name FROM wa_users WHERE wa_e164=$1`, [e164]);
    if (!rows[0]) return reply(jid, e164, "No profile yet. Send *login*.");
    const u = rows[0];
    await reply(jid, e164, `WhatsApp: ${u.wa_e164}\nEmail: ${u.email || "—"}\nName: ${u.name || "—"}`);
    return;
  }
  await reply(jid, e164, `Try *login*, *whoami*, or *help*.`);
}

async function reply(jid, e164, text) {
  if (!sock) return;
  await sock.sendMessage(jid, { text });
  await db.logMessage(e164, "out", text);
}

async function sendText(e164, text) {
  if (!sock || connectionStatus !== "open") throw new Error("whatsapp_not_connected");
  await sock.sendMessage(toJid(e164), { text });
  await db.logMessage(normalizeE164(e164), "out", text);
}

async function pollOutbox() {
  if (!sock || connectionStatus !== "open") return;
  try {
    const rows = await db.claimOutbox(5);
    for (const row of rows) {
      try {
        await sendText(row.wa_e164, row.body);
        await db.markOutboxSent(row.id);
      } catch (e) {
        logger.error(e, "outbox");
        await db.markOutboxFailed(row.id);
      }
    }
  } catch (e) {
    logger.error(e, "pollOutbox");
  }
}

async function forceReconnect() {
  try {
    sock?.end?.(undefined);
  } catch {}
  pairingRequested = false;
  setTimeout(() => startSock(), 800);
}

async function requestPairingFromAdmin() {
  await refreshPairingPhone();
  if (!pairingPhone) throw new Error("Set pairing phone first");
  if (!sock) throw new Error("Socket not ready — try Reconnect first");
  pairingRequested = false;
  pairingBackoffMs = 0;
  const code = await requestCodeWithBackoff(sock, pairingPhone);
  if (code) {
    lastPairingCode = code;
    connectionStatus = "pairing";
  }
  return code;
}

async function logoutSession() {
  try {
    await sock?.logout?.();
  } catch {}
  try {
    fs.rmSync(AUTH_DIR, { recursive: true, force: true });
  } catch {}
  await db.clearAuth();
  lastPairingCode = null;
  pairingRequested = false;
  connectionStatus = "logged_out";
  setTimeout(() => startSock(), 1500);
}

const app = express();
app.use(express.json({ limit: "32kb" }));
app.use(express.urlencoded({ extended: false }));

function requireSecret(req, res, next) {
  if (!INTERNAL_SECRET) return res.status(500).json({ error: "INTERNAL_SECRET not set" });
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : req.headers["x-internal-secret"];
  if (token !== INTERNAL_SECRET) return res.status(401).json({ error: "unauthorized" });
  next();
}

app.get("/", (_req, res) => {
  res.json({
    service: "wa-secretary",
    status: connectionStatus,
    user: sock?.user?.id || null,
    pairingCode: lastPairingCode,
    baileys: "7.x",
    backoffSec: pairingBackoffMs ? Math.round(pairingBackoffMs / 1000) : 0,
  });
});
app.get("/health", (_req, res) => res.json({ ok: true, status: connectionStatus }));
app.get("/qr", requireSecret, (_req, res) => {
  res.json({ status: connectionStatus, pairingCode: lastPairingCode });
});
app.post("/send", requireSecret, async (req, res) => {
  try {
    const { to, text } = req.body || {};
    if (!to || !text) return res.status(400).json({ error: "to and text required" });
    await sendText(to, text);
    res.json({ ok: true });
  } catch (e) {
    res.status(503).json({ error: String(e.message || e) });
  }
});
app.post("/enqueue", requireSecret, async (req, res) => {
  try {
    const { to, text } = req.body || {};
    if (!to || !text) return res.status(400).json({ error: "to and text required" });
    const id = await db.enqueueOutbox(normalizeE164(to) || to, text);
    res.json({ ok: true, id });
  } catch (e) {
    res.status(500).json({ error: String(e.message || e) });
  }
});

mountAuthRoutes(app, {
  sendText,
  getStatus: () => connectionStatus,
  getOtpTemplate: async () =>
    (await db.getSetting(
      "otp_message",
      "🔐 Your Gemi login code is *{{code}}*\nValid for 60 minutes.\nDo not share it."
    )) || "Code: {{code}}",
});

mountAdminRoutes(app, {
  getStatus: () => connectionStatus,
  getUser: () => sock?.user?.id || null,
  getPairingCode: () => lastPairingCode,
  isRegistered: () => !!(sock?.authState?.creds?.registered || sock?.user),
  setPairingPhone: (p) => {
    pairingPhone = String(p || "").replace(/\D/g, "");
  },
  requestPairing: requestPairingFromAdmin,
  reconnect: forceReconnect,
  logoutSession,
  sendText,
});

app.listen(PORT, () => {
  console.log("HTTP on", PORT);
  startSock();
  setInterval(pollOutbox, 2000);
});

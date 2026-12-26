import express from "express";
import makeWASocket, {
  DisconnectReason,
  fetchLatestBaileysVersion,
  makeCacheableSignalKeyStore,
} from "@whiskeysockets/baileys";
import P from "pino";
import { usePostgresAuthState } from "./auth-state.js";
import * as db from "./db.js";
import { mountAuthRoutes } from "./auth-routes.js";

const PORT = Number(process.env.PORT || 3000);
const INTERNAL_SECRET = process.env.INTERNAL_SECRET || "";
const PAIRING_PHONE = (process.env.PAIRING_PHONE || "").replace(/\D/g, "");
const logger = P({ level: process.env.LOG_LEVEL || "info" });

let sock = null;
let connecting = false;
let lastPairingCode = null;
let connectionStatus = "starting";

function normalizeE164(jidsOrPhone) {
  if (!jidsOrPhone) return null;
  let s = String(jidsOrPhone);
  if (s.includes("@")) s = s.split("@")[0];
  s = s.replace(/\D/g, "");
  if (!s) return null;
  return `+${s}`;
}

function toJid(e164) {
  const digits = String(e164).replace(/\D/g, "");
  return `${digits}@s.whatsapp.net`;
}

async function startSock() {
  if (connecting) return;
  connecting = true;
  connectionStatus = "connecting";
  try {
    const { state, saveCreds } = await usePostgresAuthState();
    const { version } = await fetchLatestBaileysVersion();
    sock = makeWASocket({
      version,
      auth: {
        creds: state.creds,
        keys: makeCacheableSignalKeyStore(state.keys, logger),
      },
      logger,
      printQRInTerminal: false,
      browser: ["Gemi Secretary", "Chrome", "120.0.0"],
      syncFullHistory: false,
      markOnlineOnConnect: false,
    });

    sock.ev.on("creds.update", saveCreds);
    let pairingCodeRequested = false;

    sock.ev.on("connection.update", async (update) => {
      const { connection, lastDisconnect, qr } = update;
      if (qr && !state.creds.registered) {
        connectionStatus = "pairing";
        if (!PAIRING_PHONE) {
          logger.error("Set PAIRING_PHONE in Render to receive a WhatsApp pairing code.");
          return;
        }
        if (pairingCodeRequested) return;
        pairingCodeRequested = true;
        try {
          const code = await sock.requestPairingCode(PAIRING_PHONE);
          lastPairingCode = code;
          console.log("WhatsApp pairing code:", code);
        } catch (e) {
          pairingCodeRequested = false;
          logger.error(e, "pairing code failed");
        }
      }
      if (connection === "open") {
        connectionStatus = "open";
        lastPairingCode = null;
        console.log("WhatsApp connected as", sock.user?.id);
      }
      if (connection === "close") {
        connectionStatus = "close";
        const code = lastDisconnect?.error?.output?.statusCode;
        const loggedOut = code === DisconnectReason.loggedOut;
        logger.warn({ code }, "connection closed");
        connecting = false;
        if (loggedOut) {
          try {
            await db.clearAuth();
          } catch (e) {
            logger.error(e, "failed to clear logged-out WhatsApp auth");
            connectionStatus = "error";
            return;
          }
          lastPairingCode = null;
          console.log("WhatsApp session logged out; starting a fresh pairing-code login.");
          setTimeout(() => startSock(), 3000);
          return;
        }
        setTimeout(() => startSock(), 3000);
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
  } catch (e) {
    logger.error(e, "startSock failed");
    connectionStatus = "error";
  } finally {
    connecting = false;
  }
}

async function handleIncoming(msg) {
  if (msg.key.fromMe) return;
  const jid = msg.key.remoteJid;
  if (!jid || jid.endsWith("@g.us")) return; // ignore groups for now
  const text =
    msg.message?.conversation ||
    msg.message?.extendedTextMessage?.text ||
    msg.message?.imageMessage?.caption ||
    "";
  const e164 = normalizeE164(jid);
  if (!e164) return;
  await db.logMessage(e164, "in", text);

  const body = (text || "").trim();
  const lower = body.toLowerCase();

  if (!body || lower === "hi" || lower === "hello" || lower === "start" || lower === "help") {
    await reply(
      jid,
      e164,
      `👋 I'm *Gemi Secretary*.

Commands:
• *login* — get a one-time web login code
• *whoami* — show your linked profile
• *help* — this message

Or open the site and choose *Continue with WhatsApp*.`
    );
    return;
  }

  if (lower === "login" || lower === "code" || lower === "otp") {
    // Create OTP via DB and send
    const code = String(Math.floor(100000 + Math.random() * 900000));
    const crypto = await import("crypto");
    const hash = crypto.createHash("sha256").update(code + (process.env.OTP_PEPPER || "gemi")).digest("hex");
    await db.query(
      `INSERT INTO wa_otps (wa_e164, code_hash, purpose, expires_at)
       VALUES ($1, $2, 'login', now() + interval '60 minutes')`,
      [e164, hash]
    );
    // ensure user row
    await db.query(
      `INSERT INTO wa_users (wa_e164) VALUES ($1) ON CONFLICT (wa_e164) DO NOTHING`,
      [e164]
    );
    await reply(jid, e164, `🔐 Your login code is *${code}*\nValid for 60 minutes.\nDo not share it.`);
    return;
  }

  if (lower === "whoami") {
    const { rows } = await db.query("SELECT id, wa_e164, email, name FROM wa_users WHERE wa_e164 = $1", [e164]);
    if (!rows[0]) {
      await reply(jid, e164, "No profile yet. Send *login* or sign up on the website.");
      return;
    }
    const u = rows[0];
    await reply(
      jid,
      e164,
      `You are:\n• WhatsApp: ${u.wa_e164}\n• Email: ${u.email || "—"}\n• Name: ${u.name || "—"}`
    );
    return;
  }

  await reply(
    jid,
    e164,
    `Got it. Try *login*, *whoami*, or *help*.`
  );
}

async function reply(jid, e164, text) {
  if (!sock) return;
  await sock.sendMessage(jid, { text });
  await db.logMessage(e164, "out", text);
}

async function sendText(e164, text) {
  if (!sock || connectionStatus !== "open") {
    throw new Error("whatsapp_not_connected");
  }
  const jid = toJid(e164);
  await sock.sendMessage(jid, { text });
  await db.logMessage(normalizeE164(e164), "out", text);
}

// Outbox poller — Cloudflare auth worker drops OTPs here
async function pollOutbox() {
  if (!sock || connectionStatus !== "open") return;
  try {
    const rows = await db.claimOutbox(5);
    for (const row of rows) {
      try {
        await sendText(row.wa_e164, row.body);
        await db.markOutboxSent(row.id);
      } catch (e) {
        logger.error(e, "outbox send failed");
        await db.markOutboxFailed(row.id);
      }
    }
  } catch (e) {
    logger.error(e, "pollOutbox");
  }
}

// --- HTTP (health + internal send + QR) ---
const app = express();
app.use(express.json({ limit: "32kb" }));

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
    hasPairingCode: Boolean(lastPairingCode),
  });
});

app.get("/health", (_req, res) => {
  res.json({ ok: true, status: connectionStatus });
});

app.get("/qr", requireSecret, (_req, res) => {
  res.json({
    status: connectionStatus,
    qr: null,
    pairingCode: lastPairingCode,
  });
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

app.post("/logout", requireSecret, async (_req, res) => {
  try {
    if (sock) await sock.logout();
    await db.clearAuth();
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: String(e.message || e) });
  }
});

mountAuthRoutes(app, {
  sendText,
  getStatus: () => connectionStatus,
});

app.listen(PORT, () => {
  console.log("HTTP on", PORT);
  startSock();
  setInterval(pollOutbox, 2000);
});

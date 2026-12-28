# Gemi WhatsApp Secretary (Baileys 7)

Always-on Node process that links your WhatsApp number via **pairing code** (no QR) and delivers login OTPs.

## Stack
- `@whiskeysockets/baileys@7.3.1`
- Postgres (Neon) for users / OTPs / outbox
- Pairing code only (`PAIRING_PHONE`)

## Env

| Var | Required | Meaning |
|-----|----------|---------|
| DATABASE_URL | yes | Neon connection string |
| INTERNAL_SECRET | yes | Shared secret for /send, /enqueue, /qr |
| OTP_PEPPER | yes | Salt for OTP hashes |
| SESSION_SECRET | yes | Web session HMAC |
| PAIRING_PHONE | yes | Digits only, e.g. `254736147257` |
| PORT | no | Default 3000 |
| AUTH_DIR | no | Session folder (default `./auth_session`) |

## Pair once
1. Deploy and open logs — pairing code prints.
2. WhatsApp → Linked devices → Link with phone number → enter code.
3. After link, **515 reconnect is normal**; session is saved under `AUTH_DIR`.

## Endpoints
- `GET /` status (+ pairingCode while waiting)
- `GET /health`
- `POST /auth/wa/start` `{ phone }`
- `POST /auth/wa/verify` `{ phone, code }`
- `GET /auth/me`
- `POST /send` Bearer INTERNAL_SECRET
- `GET /login` HTML UI

OTP codes are valid **60 minutes**.

## Admin dashboard

- URL: `/admin` (e.g. https://wa-secretary-dh7a.onrender.com/admin)
- Login secret: `ADMIN_SECRET` env, or falls back to `INTERNAL_SECRET`
- Pages: dashboard, users (enable/disable, promote admin), messages, OTP log
- One account per phone number: unique `wa_e164` in `wa_users`

## Session persistence (Neon)

WhatsApp login state is stored in Postgres table `wa_baileys_auth`, not on Render disk.
Redeploys, sleeps, and moving the service keep the link as long as `DATABASE_URL` is the same.
Pairing is only needed again if you clear that table or unlink the device in WhatsApp.

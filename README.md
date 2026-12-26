# Gemi WhatsApp Secretary (Baileys)

Always-on Node process that links your WhatsApp number and delivers login OTPs.

## Env

| Var | Required | Meaning |
|-----|----------|---------|
| DATABASE_URL | yes | Neon connection string |
| INTERNAL_SECRET | yes | Shared secret for /send, /enqueue, /qr |
| OTP_PEPPER | yes | Salt for OTP hashes |
| PAIRING_PHONE | yes for first pairing | Full international number, digits only (no `+`) |
| PORT | no | Default 3000 |
| LOG_LEVEL | no | info |

## Pair once

1. Set `PAIRING_PHONE` in the Render environment using the full international number (digits only).
2. Deploy and enter the newest pairing code from the Render logs right away; codes expire and are replaced when the connection retries.
3. On WhatsApp, open Linked devices → Link a device → Link with phone number instead, then enter the code.
4. Auth is stored in Neon (`wa_baileys_auth`) so restarts keep the session.

## Endpoints

- `GET /` status
- `GET /health`
- `POST /send` `{to, text}` Bearer INTERNAL_SECRET
- `POST /enqueue` same (async via outbox)
- `GET /qr` current pairing code (`pairingCode`), protected by `INTERNAL_SECRET`

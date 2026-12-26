# Gemi WhatsApp Secretary (Baileys)

Always-on Node process that links your WhatsApp number and delivers login OTPs.

## Env

| Var | Required | Meaning |
|-----|----------|---------|
| DATABASE_URL | yes | Neon connection string |
| INTERNAL_SECRET | yes | Shared secret for /send, /enqueue, /qr |
| OTP_PEPPER | yes | Salt for OTP hashes |
| PAIRING_PHONE | no | Digits only, e.g. 2547… for pairing-code flow |
| PORT | no | Default 3000 |
| LOG_LEVEL | no | info |

## Pair once

1. Deploy and open logs — QR appears.
2. WhatsApp → Linked devices → Scan QR.
3. Auth is stored in Neon (`wa_baileys_auth`) so restarts keep the session.

## Endpoints

- `GET /` status
- `GET /health`
- `POST /send` `{to, text}` Bearer INTERNAL_SECRET
- `POST /enqueue` same (async via outbox)
- `GET /qr` current QR / pairing code

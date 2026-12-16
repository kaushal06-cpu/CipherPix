# CipherPix — End-to-End Encrypted Image Messaging

**Deployment Homepage:** https://ais-pre-7uc4njpoamx4ejo4ekovhl-708567200159.asia-southeast1.run.app  
**Preview Environment:** https://ais-dev-7uc4njpoamx4ejo4ekovhl-708567200159.asia-southeast1.run.app

CipherPix lets a user write a message (and optional file attachment), encrypt it entirely inside the browser via the Web Crypto API, pack the ciphertext into a lossless **PNG image** (raw RGB noise or 1–2 bit adaptive/sequential LSB cover-photo steganography), **WAV audio** (16-bit PCM stream or 1–2 bit LSB cover-audio disguise), or **MP4/WebM video** (animated cipher video or `uuid` / `Void` container box on a user cover clip), and deliver it safely via download, an in-app encrypted inbox, or a one-time URL whose decryption key stays exclusively in the URL `#fragment`.

---

## Screenshots

| Feature | Screenshot | Feature | Screenshot |
|---|---|---|---|
| **Compose · Step 1 (Message & Attachment)** | ![Compose Step 1](docs/screenshots/01-compose-step1-message.png) | **Compose · Step 2 (Image LSB Stego)** | ![Compose Image Stego](docs/screenshots/02-compose-step2-image-stego.png) |
| **Compose · Audio (WAV) Carrier** | ![Audio WAV](docs/screenshots/03-compose-step2-audio-wav.png) | **Compose · Video (MP4/WebM) Carrier** | ![Video WebM](docs/screenshots/04-compose-step2-video-webm.png) |
| **Compose · Step 3 (Link & QR Output)** | ![Compose Step 3](docs/screenshots/05-compose-step3-output-qr.png) | **Decrypt · Unlock (`#k`, Paste & Remove)** | ![Decrypt Unlock](docs/screenshots/06-decrypt-studio-unlock.png) |
| **Decrypt · Browser Plaintext Reveal** | ![Decrypt Revealed](docs/screenshots/07-decrypt-studio-revealed.png) | **Vault · ECDH Keypair & Contacts** | ![Vault Keys](docs/screenshots/08-vault-keys-contacts.png) |
| **Encrypted Inbox** | ![Encrypted Inbox](docs/screenshots/09-inbox-encrypted.png) | **How It Works & Threat Model (Dark)** | ![Threat Model Dark](docs/screenshots/10-threat-model-dark.png) |

---

## Key Capabilities & Cryptography

- **Zero-Knowledge Browser Cryptography**: All encryption, key derivation, and decryption run client-side using the browser's `window.crypto.subtle` Web Crypto API. The server never sees plaintext messages, passphrases, link `#k` keys, or unencrypted private keys.
- **Authenticated Encryption + Header Binding**: `AES-256-GCM` with a fresh 12-byte random IV per message, a 128-bit authentication tag, and the full packet header (`magic | version | mode | flags | saltLen | salt | iv`) bound as **Additional Authenticated Data (AAD)**.
- **Three Encryption Modes**:
  1. **Receiver-Key Mode (ECDH P-256 + HKDF-SHA256)**: Each account generates an ECDH P-256 keypair in the browser; the private key stays local (wrapped with the user's vault password via PBKDF2-SHA256 and exportable as a JSON backup) while only the DER SPKI public key and SHA-256 fingerprint are published.
  2. **Passphrase Mode**: `PBKDF2-HMAC-SHA256` at **600,000 iterations** with a 128-bit random salt per message; no recipient account required.
  3. **One-Time Secure Link (`#fragment`)**: High-entropy symmetric key placed strictly in `#k=...` so HTTP requests and server logs never observe it.
- **Lossless Multi-Media Containers (Image, Audio, Video)**:
  - **Image PNG (`Canvas` / `OffscreenCanvas`)**: Whitens the framed packet using a per-image 16-byte random carrier nonce + ChaCha20 keystream (no visible leading `"CPIX"` magic bytes), then packs 3 bytes per pixel (`RGB Noise`) or uses **Adaptive Edge-Aware / Sequential 1–2 bit LSB** on a cover photo with a live capacity meter and **Statistical Resistance Analyzer** (Pairs-of-Values imbalance, smooth modified %, edge placement %, and PSNR).
  - **Audio WAV (16-bit PCM & LSB Disguise)**: Packs ChaCha20-whitened packets into uncompressed 16-bit RIFF/WAVE PCM streams or hides them in 1–2 bit sample LSBs of a user-uploaded cover audio file with capacity and SNR reporting.
  - **Video MP4 / WebM (`uuid` / `Void` Boxes)**: Embeds ChaCha20-whitened payloads inside a spec-compliant ISO BMFF `uuid` box (MP4 cover clip) or EBML `Void` element (user WebM clip or browser-generated animated WebM cipher video) without disturbing playback streams.
- **Lifecycle Controls**: Optional **Burn After Reading** verified by a zero-knowledge `receiptToken` commitment (`receiptSha256`) stored inside the AES-GCM envelope (preventing anonymous link-burn DoS), configurable expiry (`1 hr`, `24 hr`, `7 days`), and `maxAttempts` enforcement.
- **Identity, Contacts & Enforced 2FA**: Firebase Auth sign-in with email verification badge, contacts book with QR code SHA-256 fingerprint verification, optional TOTP 2FA (AES-256-GCM encrypted using `TOTP_ENCRYPTION_KEY`, enforced via in-memory `X-2FA-Token` challenges across protected account routes, and requiring a live 6-digit TOTP code to disable), and metadata-only audit/notification logs.
- **Production Hardening & Monitoring**: Structural verification for PNG chunks (`IHDR`/`IDAT`/`IEND`/CRC-32/bounded-zlib), RIFF/WAVE 16-bit PCM (`fmt `+`data`), ISO BMFF MP4 box bounds, and EBML WebM `Segment` bounds; DNS-validated and IP-pinned outbound webhook dispatch blocking IPv4/IPv6 private ranges, redirects, and DNS rebinding; AES-256-GCM sealed dev secrets; `/api/health` DB readiness probes; and structured metadata-only request logging.

### Important Cryptographic & Steganography Distinctions

1. **Checksum vs. Cryptographic Authentication**: The trailing 4-byte `CRC32` checksum in the `CPIX` packet is strictly a fast error-detection check for accidental bit corruption or lossy recompression — **it is not a cryptographic integrity guarantee**. Cryptographic authenticity, tamper detection (covering both payload and AAD-bound packet headers), and wrong-key rejection are enforced by the **16-byte AES-256-GCM authentication tag**.
2. **Carrier Whitening vs. Encryption**: Container whitening (`src/crypto/stego.ts`, using HChaCha20 + RFC 8439 ChaCha20 with a public formatting seed and per-container 16-byte nonce) is **strictly non-security-critical formatting** to mask `"CPIX"` magic bytes and balance bit distribution — it is not a secret cipher. All confidentiality and integrity come exclusively from `AES-256-GCM`.
3. **LSB Steganography vs. Statistical Steganalysis**: Adaptive edge embedding and our Pairs-of-Values statistical resistance analyzer reduce smooth-region distortion, **but LSB embedding is not automatically immune to dedicated forensic steganalysis** (chi-square, RS, or ML steganalysis). Treat the image, audio, or video strictly as a transport container whose security relies on `AES-256-GCM`.
4. **Messaging App Recompression**: Platforms such as WhatsApp, Instagram, and standard voice/video messengers recompress media and strip pixel/sample LSBs or custom MP4/WebM boxes. Always send CipherPix files as a **File / Document** or via a **CipherPix `#fragment` link**.

---

## Architecture

```mermaid
flowchart LR
  subgraph Browser["Browser (Zero-Knowledge Trust Boundary)"]
    UI["React + Tailwind Wizard / Decrypt Studio"]
    Crypto["Web Crypto API\nECDH P-256 · HKDF · PBKDF2 (600k) · AES-256-GCM (+ Header AAD)"]
    Canvas["OffscreenCanvas\nChaCha20-Whitened RGB Noise / 1-2 Bit LSB PNG"]
    Vault["Local Device Vault\nPassword-Wrapped Private Key"]
    UI --> Crypto --> Canvas
    Vault --> Crypto
  end

  subgraph Backend["Node.js + Express API (server.ts / src/serverApp.ts)"]
    Sec["Security Middleware\nCSP · CSRF (HMAC) · req.ip Rate Limiter · 2FA Token Gate"]
    Auth["Firebase Admin ID Token Auth"]
    KeyVer["SPKI P-256 & PNG Header Verifier"]
    TOTP["AES-GCM TOTP 2FA Engine"]
    Sec --> Auth --> KeyVer
    Auth --> TOTP
  end

  subgraph Infra["Persistent Infrastructure"]
    PG[("Cloud SQL PostgreSQL\nusers · contacts · drops · audit_logs · server_secrets")]
    Redis[("Redis\nAtomic Lua Rate-Limit Windows")]
    FB["Firebase Auth"]
    Hook["Zero-Content Webhook / S3"]
  end

  Canvas -- "Lossless PNG + receiptSha256\n(NO plaintext, NO #k fragment)" --> Sec
  Sec --> PG
  Sec --> Redis
  Auth --> FB
  Backend -- "dropId + timestamp only" --> Hook
```

### Binary Packet Layout (`CPIX v1`)

| Field | Size | Purpose |
|---|---|---|
| Magic | `4 B` | `"CPIX"` format signature (covered by AAD; whitened inside noise PNG pixels) |
| Version | `1 B` | Protocol version (`0x01`, covered by AES-GCM AAD) |
| Mode & Flags | `2 B` | Mode (`receiver_key` / `passphrase` / `link_fragment`) + flags (covered by AES-GCM AAD) |
| Salt / Ephemeral Key | `0–65 B` | 16 B PBKDF2 salt or 65 B uncompressed sender ECDH P-256 point (covered by AES-GCM AAD) |
| Random IV | `12 B` | Unique AES-256-GCM nonce (covered by AES-GCM AAD) |
| Ciphertext | Variable | Encrypted JSON envelope (`message`, `createdAt`, `receiptToken`, optional attachment bytes) |
| Auth Tag | `16 B` | AES-GCM cryptographic authentication tag |
| Checksum | `4 B` | CRC32 over header + ciphertext + tag (accidental corruption detection) |

---

## Local Installation & Setup

### Prerequisites
- Node.js `>= 22` and `npm` (standardized with `package-lock.json`)
- PostgreSQL `>= 15` (Cloud SQL or local Postgres — required when `NODE_ENV=production`)
- Redis `>= 6` (recommended for multi-instance shared rate limiting; single-region Postgres fallback is supported for single-node previews)
- A Firebase project configured in `firebase-applet-config.json` (used for Firebase Authentication)

### 1. Install Dependencies
This repository includes `.npmrc` (`legacy-peer-deps=true`) and `package-lock.json` so `vite@8`'s optional `esbuild` peer range resolves cleanly alongside `drizzle-kit`:

```bash
npm ci
# or for local development:
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` and populate all values:

```bash
cp .env.example .env
```

Generate strong persistent secrets (`>= 32` characters each) before deploying to production:

```bash
openssl rand -hex 32   # Use for CSRF_SECRET
openssl rand -hex 32   # Use for TOTP_ENCRYPTION_KEY
```

Required variables in production (`NODE_ENV=production`):
- `DATABASE_URL` or `SQL_HOST`, `SQL_USER`, `SQL_PASSWORD`, `SQL_DB_NAME` — PostgreSQL connection settings (startup fails fast in production if missing or unreachable)
- `CSRF_SECRET` — Persistent HMAC key for CSRF, 2FA session, and drop-attempt tokens across restarts and instances
- `TOTP_ENCRYPTION_KEY` — Persistent AES-256-GCM key for stored 2FA TOTP secrets
- `REDIS_URL` — Redis connection string (`redis://...` or `rediss://...`) for shared atomic rate limiting (or explicitly set `ALLOW_POSTGRES_RATE_LIMIT=true` if intentionally using PostgreSQL `rate_limits` in a single-region setup)

Optional variables:
- `PORT` — HTTP listen port (defaults to `3000`)
- `NOTIFICATION_WEBHOOK_URL` — HTTPS webhook receiving `{ event, dropId, recipientUserId, timestamp }` only (loopback/private/metadata IPs are blocked)
- `S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` — S3-compatible object storage for encrypted media containers (falls back to `MEDIA_STORAGE_DIR` / `.cipherpix-media/` in local development)

### 3. Push Database Schema
Ensure tables (`users`, `contacts`, `drops`, `notifications`, `audit_logs`, `server_secrets`, `rate_limits`) are created in PostgreSQL via Drizzle (`src/db/schema.ts` and `src/db/drizzle.config.ts`).

### 4. Run Development Server
```bash
npm run dev
```
The server starts Express + Vite middleware on `http://localhost:3000`.

---

## Testing, CI, Operations & Security Audit

Run the full unit, cryptography, security, and HTTP API integration test suites (covering Web Crypto AAD binding, key-backup integrity, pixel whitening, adaptive edge steganography, wrong-key rejection, DNS-rebinding SSRF blocking, structural PNG chunk/zlib validation, spoof-resistant `req.ip` rate limiting, zero-knowledge `receiptToken` drop consumption, `/api/health` readiness, and enforced 2FA + inbox lifecycle flows):

```bash
npm test
```

Run the Playwright browser UI smoke test against a running server (`http://127.0.0.1:3000`):

```bash
npm run test:ui
```

Run static TypeScript checks and production bundle verification (also automated on every push/PR in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```bash
npm run lint
npm run build
```

See [`docs/OPERATIONS.md`](docs/OPERATIONS.md) for production monitoring, readiness checks, Cloud SQL PITR backup/recovery, secret rotation, and independent cryptographic review scope, and [`walkthrough.md`](walkthrough.md) for the complete security audit summary and PoC verification traces.

Licensed under the [Apache License 2.0](LICENSE).

---

## Production Deployment

### Option A: Container / Cloud Run + Cloud SQL + Memorystore (Redis)
This repository ships with a unified Express server (`server.ts`) that serves the built Vite SPA from `dist/` and all `/api/*` endpoints on port `3000`:

1. Build the client bundle:
   ```bash
   npm run build
   ```
2. Provision Managed PostgreSQL (Cloud SQL), Managed Redis (`REDIS_URL`), and inject secrets (`CSRF_SECRET`, `TOTP_ENCRYPTION_KEY`, `SQL_*`) via your secret manager.
3. Start the production server with `NODE_ENV=production`:
   ```bash
   NODE_ENV=production npm start
   ```
   Startup fails fast (`src/lib/secrets.ts`) if `CSRF_SECRET`, `TOTP_ENCRYPTION_KEY`, or `REDIS_URL` (without `ALLOW_POSTGRES_RATE_LIMIT=true`) are missing.

### Option B: Serverless (Vercel) + Managed Postgres + Upstash Redis
If deploying API routes onto Vercel Serverless Functions with Next.js or standalone Edge/Node functions:
1. Deploy the static SPA (`npm run build`) or wrap `server.ts` routes into `/api/*` handlers.
2. Connect Drizzle (`src/db/schema.ts`) to Managed PostgreSQL (Neon / Supabase / Cloud SQL).
3. Point `REDIS_URL` at an Upstash / managed Redis endpoint so `createRateLimiter` (`src/middleware/security.ts`) shares atomic counters across all serverless invocations.
4. Configure `CSRF_SECRET`, `TOTP_ENCRYPTION_KEY`, and `REDIS_URL` in Vercel Encrypted Environment Variables.

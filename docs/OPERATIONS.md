# CipherPix Operations, Monitoring & Recovery Runbook

## 1. Readiness & Structured Monitoring

### Health & Readiness Probe (`/api/health`)
`GET /api/health` verifies live PostgreSQL connectivity (`SELECT 1`), reports the active rate-limiter backend (`redis` vs `postgresql`), server uptime, and in-memory operational counters (`requestsTotal`, `errors5xx`, `rateLimitedTotal`, `dropsCreated`, `dropsBurned`).

- Returns **HTTP 200** only when PostgreSQL is configured and reachable (`SELECT 1`).
- Returns **HTTP 503** (`{ ok: false, db: 'unavailable' }`) when PostgreSQL is unconfigured or unreachable so Cloud Run / load balancers drain unhealthy instances automatically.

### Metadata-Only Structured JSON Logs
`src/lib/monitoring.ts` attaches an `X-Request-Id` header to every response and emits structured JSON logs (`timestamp`, `level`, `event`, `requestId`, `method`, `path`, `status`, `durationMs`). Sensitive field patterns (`secret`, `password`, `passphrase`, `token`, `authorization`, `cookie`, `privateKey`, `totp`, `encryptedImage`, `receipt`) are automatically redacted.

### Recommended Cloud Monitoring Alerts
1. **Availability**: Alert when `/api/health` returns non-200 for 2 consecutive 60s probes.
2. **Server Errors**: Alert on `jsonPayload.level="error"` or `errors5xx` rate > 1% over 5 minutes.
3. **Abuse Spikes**: Alert when `rateLimitedTotal` or `authFailures` spikes sharply across `/api/2fa/*` or `/api/drops`.

## 2. Database Backups & Recovery (Cloud SQL PostgreSQL)

> Note: CipherPix stores **no plaintext messages, no private keys, and no large media blobs** in PostgreSQL—only public keys, object storage keys (`image_storage_key`), SHA-256 digests, expiry timestamps, read counters, and metadata audit logs. Encrypted media containers are stored in S3-compatible object storage (`src/lib/objectStorage.ts`).

1. **Automated Backups & PITR**:
   ```bash
   gcloud sql instances patch cipherpix-pg \
     --backup-start-time=02:00 \
     --enable-point-in-time-recovery \
     --retained-backups-count=14
   ```
2. **On-Demand Snapshot Before Schema Migrations**:
   ```bash
   gcloud sql backups create --instance=cipherpix-pg --description="pre-migration-$(date +%Y%m%d)"
   ```
3. **Point-in-Time Recovery Verification**:
   Clone to a staging instance at a target timestamp (`gcloud sql instances clone cipherpix-pg cipherpix-pg-restore --point-in-time='YYYY-MM-DDTHH:MM:SSZ'`), verify `/api/health` and row counts on `users` / `contacts`, then switch connection strings or discard the clone.

## 3. Secret Management & Rotation

- **Production Requirement**: Always set `CSRF_SECRET` (32+ chars), `TOTP_ENCRYPTION_KEY` (32+ chars), and `REDIS_URL` via Google Secret Manager / environment variables. The server fails closed on boot if any are missing or weak.
- **Dev/Preview Envelope Sealing**: Non-production instances seal auto-generated keys in `server_secrets` using AES-256-GCM (`SECRETS_MASTER_KEY` or an HKDF-derived instance key) rather than storing raw plaintext hex.
- **Rotation Procedure**:
  - `CSRF_SECRET`: Rotate during a low-traffic window; active browser tabs transparently fetch a fresh token via `GET /api/csrf-token`.
  - `TOTP_ENCRYPTION_KEY`: Re-encrypt stored `users.totp_secret_enc` values under the new key in a one-off maintenance script before swapping the env var so enrolled users stay unlocked.

## 4. Independent Cryptographic & Security Audit Scope

Before high-assurance or regulated enterprise deployment, schedule an external cryptographic and penetration review covering:
- **Key Backup & Recovery**: `wrapPrivateKeyWithPassword` / `unwrapPrivateKeyWithPassword` in `src/crypto/cipher.ts` (PBKDF2 600k floor, AES-GCM AAD metadata binding, public/private JWK coordinate parity).
- **ECDH Key Exchange**: `encryptForReceiver` / `decryptWithReceiverKey` (ephemeral P-256 point checks, HKDF-SHA256 domain separation, header AAD binding).
- **Steganography & Container Whitening**: `src/crypto/stego.ts` (non-security-critical HChaCha20/ChaCha20 formatting whitening, 6-MSB invariant adaptive edge pixel ordering, and Pairs-of-Values estimator boundaries).
- **Auth, 2FA & SSRF**: `src/serverApp.ts`, `src/middleware/security.ts`, and `src/lib/webhook.ts` (DNS-pinned socket connections, IPv4/IPv6 blocklists, TOTP enforcement, and drop burn proof validation).

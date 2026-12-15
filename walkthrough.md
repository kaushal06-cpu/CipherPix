# Security Summary

**Reviewed Files**: 30
**Issues Resolved**: 18

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Spoofable Rate-Limit Client IP | `src/middleware/security.ts` | 89–93, 270 | `createRateLimiter` read the leftmost `X-Forwarded-For` header directly, allowing any client to forge a new IP on every request and bypass Redis/PostgreSQL rate limits. | High | Fixed | Added `getClientIp(req)` using Express `req.ip` (which respects `trust proxy` hops) rather than trusting client-supplied leftmost `X-Forwarded-For` entries. |
| Unverified 2FA Disable & Missing Enforcement | `src/serverApp.ts` | 109–158, 250–347 | `/api/2fa/disable` accepted requests without checking a TOTP code, and account routes did not enforce 2FA once enabled. | High | Fixed | Required a live 6-digit TOTP code to disable 2FA, added `/api/2fa/challenge` issuing HMAC-signed `X-2FA-Token` sessions bound to the active TOTP secret version, and enforced `requireTotpIfEnabled` across inbox, contacts, profile, key rotation, and drop actions. |
| Anonymous Link-Drop Burn & Client-Trusted `success` | `src/serverApp.ts`, `src/db/queries.ts` | 485–555 | Anonymous callers could burn or exhaust `maxAttempts` on link-mode drops via `POST /api/drops/:id/attempt`, and the server trusted a client-supplied `success` boolean. | High | Fixed | Removed client-supplied `success` booleans; `ComposeWizard` embeds a random `receiptToken` inside the AES-GCM envelope and registers `receiptSha256`, which the server checks via SHA-256 on consumption, while failed attempts require an authenticated recipient + signed `attemptNonce`. |
| Unbound Packet Header & Visible PNG Magic Bytes | `src/crypto/cipher.ts`, `src/crypto/stego.ts` | 240–470 | AES-GCM encrypted payload bytes without binding header metadata via `additionalData`, and noise PNGs wrote unmasked `CPIX` bytes at pixel `(0, 0)`. | Medium | Fixed | Bound `[magic | version | mode | flags | saltLen | salt | iv]` as AES-GCM `additionalData` across all 3 modes (`buildPacketAad`) and whitened noise/LSB payloads with a 16-byte random carrier nonce + ChaCha20 keystream. |
| Volatile TOTP Encryption Key | `src/lib/totp.ts` | 78–80 | When `TOTP_ENCRYPTION_KEY` was omitted, TOTP secrets were encrypted with an ephemeral `crypto.randomBytes(32)` key generated in memory on boot, breaking existing 2FA enrollments after a restart. | High | Fixed | Replaced the random fallback with `getManagedSecret('TOTP_ENCRYPTION_KEY')` via `src/lib/secrets.ts`, failing closed in production if missing/weak (<32 chars) and persisting dev secrets once in PostgreSQL `server_secrets`. |
| Volatile CSRF Signing Key | `src/middleware/security.ts` | 9–11 | `CSRF_SECRET` fell back to an in-memory random key on each boot, causing CSRF token verification failures across restarts and multiple server replicas. | High | Fixed | Routed HMAC token signing and verification through `getManagedSecret('CSRF_SECRET')` backed by environment secrets in production and PostgreSQL persistence in development. |
| Single-Instance Rate Limiter | `src/middleware/security.ts` | 184–299 | Rate-limit counters lived in a process-local JavaScript `Map`, allowing attackers to bypass limits across horizontal replicas or after restarts. | High | Fixed | Replaced the in-memory `Map` with an atomic Redis Lua `INCR`/`PEXPIRE` fixed-window limiter (`ioredis` via `REDIS_URL`), plus an atomic PostgreSQL `rate_limits` table fallback (`ON CONFLICT DO UPDATE`) and fail-closed production guards. |
| Client-Trusted Key Fingerprint | `src/serverApp.ts` | 222–245, 377–405 | The API accepted `publicKeySpki` and `keyFingerprint` directly from the client without validating DER curve format or recomputing the SHA-256 fingerprint, allowing fingerprint spoofing. | High | Fixed | Added `verifySpkiAndFingerprint` in `src/lib/keyVerify.ts` to validate DER EC `prime256v1` SPKI keys with Node `crypto.createPublicKey` and verify/compute the canonical SHA-256 fingerprint server-side. |
| Burn-After-Reading & Attempt Race Condition | `src/db/queries.ts` | 457–535 | `recordDropAttempt` previously read a drop row and then updated it in a second query, allowing concurrent requests to decrypt a burn-after-reading drop multiple times or exceed `maxAttempts`. | High | Fixed | Rewrote `recordDropAttempt` as a single atomic SQL `UPDATE ... WHERE` statement that wipes `encryptedImageBase64` inline when burned. |
| Unvalidated PNG Image Uploads | `src/serverApp.ts` | 495–505 | `POST /api/drops` checked base64 size only without checking whether decoded bytes formed a valid PNG file. | Medium | Fixed | Added `isValidPngBuffer` (`src/lib/keyVerify.ts`) to require the 8-byte PNG file signature and minimum valid PNG length before persisting. |
| Unthrottled 2FA Verification Attempts | `src/serverApp.ts` | 178–183, 250–347 | `/api/2fa/*` endpoints shared the 120 req/min general limiter, permitting rapid 6-digit TOTP brute-force attempts. | Medium | Fixed | Applied a dedicated `totpLimiter` (5 requests per 5 minutes) backed by the shared Redis/PostgreSQL store on all `/api/2fa/*` endpoints. |
| Outbound Webhook Target Validation | `src/db/queries.ts` | 268–291 | `dispatchMetadataWebhook` fetched `NOTIFICATION_WEBHOOK_URL` without blocking loopback, link-local metadata IPs, or private LAN ranges, or enforcing a request timeout. | Medium | Fixed | Added `isSafeWebhookUrl` (`src/lib/keyVerify.ts`) to reject localhost, `.local`/`.internal`, `169.254.0.0/16`, and RFC1918/loopback IPs, plus a 3-second `AbortSignal.timeout`. |
| Lenient Handle Sanitization | `src/serverApp.ts` | 200–210 | `updateUserProfile` silently stripped disallowed characters from usernames instead of rejecting malformed input. | Low | Fixed | Enforced `isValidUsername` (`^[a-z0-9._-]{3,32}$`) at both route and database helper boundaries with an explicit `400 Bad Request` response. |
| DNS-Rebinding & IPv6 Webhook SSRF | `src/lib/webhook.ts`, `src/lib/keyVerify.ts` | 1–135, 196–295 | `isSafeWebhookUrl` only inspected literal IPv4 strings and used `fetch()`, leaving DNS rebinding, IPv6 private/ULA/link-local (`fc00::/7`, `fe80::/10`, `::ffff:127.0.0.1`), CGNAT, and HTTP 3xx redirects unblocked. | High | Fixed | Added `isPrivateOrReservedIp` (`net.BlockList` + IPv4-mapped IPv6 unwrapping), `resolveAndValidateWebhookTarget` checking all DNS A/AAAA records, and `dispatchSafeWebhook` pinning the TCP socket to the validated IP and disabling 3xx redirects. |
| Magic-Only PNG Validation | `src/lib/keyVerify.ts` | 48–160 | `isValidPngBuffer` checked only the 8-byte PNG signature and length >= 67, permitting forged headers or trailing polyglot data. | High | Fixed | Replaced with `inspectPngBuffer` parsing every chunk, checking IEEE CRC-32 checksums, enforcing `IHDR` dimensions/colorType/bitDepth, requiring `IEND` with zero trailing bytes, and running bounded `zlib.inflateSync` on `IDAT`. |
| Plaintext Dev Secrets & Web Storage 2FA Token | `src/lib/secrets.ts`, `src/lib/firebase.ts` | 34–115, 16–25 | Non-production `server_secrets` rows stored plaintext hex in PostgreSQL, and `totpSessionToken` was cached in browser `sessionStorage`. | High | Fixed | Sealed `server_secrets` at rest using AES-256-GCM (`enc:v1:...` via `SECRETS_MASTER_KEY` or HKDF-derived instance key with legacy row auto-upgrade), and kept `totpSessionToken` strictly in JS memory. |
| Key Backup Metadata Tampering & Downgrade | `src/crypto/cipher.ts` | 178–295 | `wrapPrivateKeyWithPassword` / `unwrapPrivateKeyWithPassword` did not bind backup metadata via AAD, enforce a 600k PBKDF2 floor, or confirm unwrapped private key matches `publicKeySpki`. | High | Fixed | Bound backup metadata as AES-GCM AAD, enforced `iterations >= 600_000`, verified canonical SPKI fingerprint and JWK `(x, y)` public-key parity on unwrap, and zeroed raw key buffers. |
| Unprobed Health Endpoint & Unstructured Logs | `src/lib/monitoring.ts`, `src/serverApp.ts` | 1–85, 200–225 | `/api/health` returned static `{ ok: true }` without checking database availability or emitting request IDs / structured telemetry. | Medium | Fixed | Added `requestTelemetry` (`X-Request-Id`, metadata-only JSON logs redacting sensitive keys), upgraded `/api/health` to probe PostgreSQL readiness (`SELECT 1`, returning `503` when degraded), and documented PITR backups/recovery in `docs/OPERATIONS.md`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| End-to-End Browser Encryption | `src/crypto/cipher.ts`, `src/crypto/packet.ts` | Uses Web Crypto API `AES-256-GCM` with random 12-byte IVs, packet header AAD binding, `PBKDF2-HMAC-SHA256` at 600,000 iterations (enforced on unwrap), backup AAD + key-parity verification, and ephemeral `ECDH P-256` + `HKDF-SHA256`. |
| Authentication, 2FA & Ownership | `src/serverApp.ts`, `src/middleware/security.ts` | Verifies Firebase ID tokens and in-memory HMAC-signed `X-2FA-Token` sessions before reading or mutating account records, and scopes drop/contact queries by owner/recipient ID. |
| Outbound Webhook & Upload Verification | `src/lib/webhook.ts`, `src/lib/keyVerify.ts` | Validates full PNG chunk/CRC-32/`IHDR`/`IDAT`/`IEND` structure with bounded zlib inflation, and resolves + pins outbound webhook sockets to globally routable IPs with redirects disabled. |
| Security Headers & Strict CSP | `src/middleware/security.ts` | Sets `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, HSTS on HTTPS, and production CSP omitting `'unsafe-inline'`/`'unsafe-eval'` scripts. |
| SQL Query Safety & Secret Sealing | `src/db/queries.ts`, `src/lib/secrets.ts` | Uses Drizzle ORM parameterized queries throughout, fails closed in production without 32+ char secrets/Redis, and seals non-production persisted secrets with AES-256-GCM at rest. |
| Zero-Content Audit & Telemetry | `src/db/queries.ts`, `src/lib/monitoring.ts` | Audit logs, telemetry, and notifications record only timestamps, request IDs, event names, and resource IDs — redacting tokens/secrets and never touching message content. |

---

## PoC Verification

### 1. Forged `X-Forwarded-For` Rate-Limit Bypass

#### Summary
| Field | Value |
|---|---|
| Issue Type | Client-Spoofable Rate-Limit Key |
| Impact | High |
| Affected File | `src/middleware/security.ts:89–93, 270` |
| Test Scenario | Sending repeated requests with forged leftmost `X-Forwarded-For` headers (`1.1.1.1, 198.51.100.42`, `9.9.9.9, 198.51.100.42`) to `/api/health`. |

#### How It Was Fixed
Removed direct inspection of `req.headers['x-forwarded-for']` and switched `createRateLimiter` to `getClientIp(req)` (`req.ip || req.socket?.remoteAddress`), letting Express's `trust proxy = 1` peel off only the trusted proxy hop.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request arrives with `X-Forwarded-For: 9.9.9.9, 198.51.100.42`. | Express computes `req.ip = 198.51.100.42` |
| 2 | `getClientIp(req)` (`src/middleware/security.ts:89`) ignores `9.9.9.9` and keys bucket on `198.51.100.42`. | Shares bucket across spoofed attempts |
| 3 | Request exceeds `maxRequests` (`src/middleware/security.ts:289`). | Returns `429 Too Many Requests` (**Handled Safely**) |

#### Conclusion
**Fix Verified** - Attackers cannot bypass shared Redis/PostgreSQL rate limits by rotating leftmost `X-Forwarded-For` headers.

---

### 2. Unverified 2FA Disable & Missing Session Enforcement

#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing 2FA Verification & Enforcement |
| Impact | High |
| Affected File | `src/serverApp.ts:109–158, 250–347` |
| Test Scenario | Accessing `/api/inbox` without `X-2FA-Token` when `totpEnabled: true`, or calling `POST /api/2fa/disable` without a valid 6-digit TOTP code. |

#### How It Was Fixed
Added `requireTotpIfEnabled` middleware enforcing `X-2FA-Token` (obtained via `/api/2fa/verify` or `/api/2fa/challenge` and invalidated if the TOTP secret changes), and required `verifyTotpCode` verification on `/api/2fa/disable`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Authenticated user with `totpEnabled: true` requests `GET /api/inbox` without `X-2FA-Token`. | Hits `requireTotpIfEnabled` (`src/serverApp.ts:138`) |
| 2 | `hasValidTotpProof` returns `false`; server responds `403 { code: 'TOTP_REQUIRED' }`. | Protected route blocked |
| 3 | User calls `POST /api/2fa/disable` without `code` (`src/serverApp.ts:327`). | Returns `400 Bad Request` (**Handled Safely**) |

#### Conclusion
**Fix Verified** - 2FA gates all protected authenticated routes and cannot be disabled without presenting a valid authenticator code.

---

### 3. Anonymous Link-Drop Burn & Client-Trusted `success` Flag

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unauthenticated State Destruction / Client-Asserted Outcome |
| Impact | High |
| Affected File | `src/serverApp.ts:485–555`, `src/db/queries.ts:457–535` |
| Test Scenario | Anonymous caller with only `/decrypt/:id` sends `POST /api/drops/:id/attempt` with `{ "success": false }` or `{ "success": true, "receiptToken": "guess" }`. |

#### How It Was Fixed
`POST /api/drops` stores a `receiptSha256` hash whose preimage `receiptToken` lives inside the AES-256-GCM envelope. `POST /api/drops/:id/attempt` ignores `success` booleans and requires either `SHA-256(receiptToken) === receiptSha256` or an authenticated inbox recipient with a signed `attemptNonce`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Anonymous caller sends `{ "success": false }` to `POST /api/drops/:id/attempt`. | Enters handler (`src/serverApp.ts:555`) |
| 2 | Neither valid `receiptToken` nor authenticated `attemptNonce` is present (`src/serverApp.ts:591`). | Rejects with `403 Forbidden` |
| 3 | Legitimate holder decrypts PNG, recovers `receiptToken`, and posts `{ receiptToken }`. | Verifies SHA-256 in DB and burns drop (**Handled Safely**) |

#### Conclusion
**Fix Verified** - Anonymous link viewers without the `#k` key or passphrase cannot burn or exhaust attempts on a link-mode drop.

---

### 4. Packet Header Integrity (`additionalData`) & Noise Pixel Whitening

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unauthenticated Header Metadata & Predictable Pixel Prefix |
| Impact | Medium |
| Affected File | `src/crypto/packet.ts:33–53`, `src/crypto/cipher.ts:240–470`, `src/crypto/stego.ts:11–115` |
| Test Scenario | Flipping header flag byte (`offset 6`) and recomputing CRC32 before calling `decryptWithLinkFragment`, and inspecting leading RGB bytes of `encodeNoisePixels` for `CPIX` (`0x43 0x50 0x49 0x58`). |

#### How It Was Fixed
Bound `buildPacketAad(...)` (`[magic | version | mode | flags | saltLen | salt | iv]`) as AES-256-GCM `additionalData`, and masked framed container bytes with a 16-byte random `carrierNonce` + ChaCha20 keystream before writing PNG pixels.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Tampered packet passes CRC32 check in `parsePacket` (`src/crypto/packet.ts:164`). | Reaches `decryptWithLinkFragment` |
| 2 | `subtle.decrypt` supplies tampered header via `additionalData` (`src/crypto/cipher.ts:460`). | Throws `DecryptionFailedError` |
| 3 | `encodeNoisePixels` (`src/crypto/stego.ts:99`) whitens framed bytes with random `carrierNonce`. | Zero visible `CPIX` pixels (**Handled Safely**) |

#### Conclusion
**Fix Verified** - Header tampering breaks AES-GCM authentication regardless of CRC32, and noise PNGs contain no unmasked `CPIX` prefix.

---

### 5. Volatile Secrets, Multi-Instance Rate Limiting & Input Validation

#### Summary
| Field | Value |
|---|---|
| Issue Type | Secret Persistence, Public-Key Binding & Upload/SSRF Guards |
| Impact | High |
| Affected File | `src/lib/secrets.ts:11–32`, `src/lib/keyVerify.ts:5–101`, `src/db/queries.ts:268–291` |
| Test Scenario | Production boot missing `CSRF_SECRET`/`TOTP_ENCRYPTION_KEY`/`REDIS_URL`, spoofed EC fingerprint submission, non-PNG upload (`<script>alert(1)</script>`), and metadata SSRF webhook URL (`169.254.169.254`). |

#### How It Was Fixed
Enforced persistent env secrets in production, added DER EC P-256 + SHA-256 verification (`verifySpkiAndFingerprint`), validated PNG magic bytes (`isValidPngBuffer`), enforced atomic SQL state transitions (`recordDropAttempt`), and blocked private/loopback webhook hosts (`isSafeWebhookUrl`).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Production boot checks `assertProductionSecretConfig()` (`src/lib/secrets.ts:11`). | Fails closed if secrets/Redis missing |
| 2 | Spoofed fingerprint or non-PNG payload hits `POST /api/me/public-key` or `POST /api/drops`. | Rejected with `400 Bad Request` |
| 3 | Internal metadata webhook URL enters `dispatchMetadataWebhook` (`src/db/queries.ts:272`). | Blocked by `isSafeWebhookUrl` (**Handled Safely**) |

#### Conclusion
**Fix Verified** - Persistent secrets, shared rate limits, key validation, PNG verification, atomic burn transitions, and SSRF guards are verified by unit and live API integration tests.

---

### 6. DNS-Rebinding & IPv6 Outbound Webhook Hardening

#### Summary
| Field | Value |
|---|---|
| Issue Type | Outbound Request Target Validation / DNS Rebinding |
| Impact | High |
| Affected File | `src/lib/keyVerify.ts:196–295`, `src/lib/webhook.ts:15–135`, `src/db/queries.ts:268–277` |
| Test Scenario | Webhook hostname resolving to `[93.184.216.34, fd12:3456:789a::1]` or `169.254.169.254`, IPv4-mapped IPv6 `::ffff:127.0.0.1`, integer IP `2130706433`, or 302 redirect response. |

#### How It Was Fixed
Implemented full IPv4/IPv6 CIDR blocking (`isPrivateOrReservedIp`) using `net.BlockList`, resolved all DNS records via `resolveAndValidateWebhookTarget`, and pinned `http/https.request` socket connections directly to the validated IP while disabling HTTP redirects.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `dispatchSafeWebhook` calls `isSafeWebhookUrl` (`src/lib/keyVerify.ts:255`). | Rejects obfuscated IPs, credentials, and local domains |
| 2 | `resolveAndValidateWebhookTarget` checks every DNS record against `isPrivateOrReservedIp` (`src/lib/webhook.ts:44`). | Blocks mixed/rebound private IPv4/IPv6 addresses |
| 3 | `transport.request` pins custom `lookup` to `target.pinnedAddress` and rejects 3xx status codes (`src/lib/webhook.ts:99–120`). | Blocks DNS rebinding and redirects (**Handled Safely**) |

#### Conclusion
**Fix Verified** - Outbound metadata webhooks cannot reach loopback, link-local metadata, private IPv4/IPv6 subnets, or redirect chains via DNS rebinding.

---

### 7. Full PNG Structural Parsing & Decompression-Bomb Guard

#### Summary
| Field | Value |
|---|---|
| Issue Type | Malformed / Polyglot Upload Bypass |
| Impact | High |
| Affected File | `src/lib/keyVerify.ts:48–160`, `src/serverApp.ts:568` |
| Test Scenario | Submitting `[PNG_MAGIC + <script>alert(1)</script>]`, valid PNG with trailing bytes after `IEND`, corrupted chunk CRC-32, or invalid zlib `IDAT` payload to `POST /api/drops`. |

#### How It Was Fixed
Replaced header-prefix checking with `inspectPngBuffer` walking every chunk, validating IEEE CRC-32 checksums, `IHDR` bounds (`<= 8192px`, `<= 16MP`), `IEND` termination with zero trailing bytes, and bounded `zlib.inflateSync` decompression.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `POST /api/drops` decodes base64 and invokes `isValidPngBuffer` (`src/serverApp.ts:568`). | Enters `inspectPngBuffer` |
| 2 | Chunk parser validates `IHDR`, chunk CRCs, `IEND`, and runs bounded `zlib.inflateSync` (`src/lib/keyVerify.ts:145–156`). | Returns `{ valid: false }` on malformed/polyglot files |
| 3 | Route returns `400 Bad Request` before persistence. | Rejects invalid PNGs (**Handled Safely**) |

#### Conclusion
**Fix Verified** - Only structurally valid, CRC-verified, zlib-decodable lossless PNGs without trailing payloads are accepted.

---

### 8. Key-Backup Integrity & Encrypted Dev Secret Storage

#### Summary
| Field | Value |
|---|---|
| Issue Type | Key-Backup Downgrade / Plaintext Secret Storage |
| Impact | High |
| Affected File | `src/crypto/cipher.ts:178–295`, `src/lib/secrets.ts:34–115` |
| Test Scenario | Modifying `iterations: 10` or swapping `publicKeySpki` on an exported key backup JSON, or reading unsealed dev secrets at rest. |

#### How It Was Fixed
Bound key-backup metadata (`version | algorithm | kdf | iterations | publicKeySpki | fingerprint`) as AES-256-GCM AAD, enforced `iterations >= 600_000` and JWK public-point parity on unwrap, and sealed non-production PostgreSQL secrets with AES-256-GCM (`enc:v1:`).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Tampered backup enters `unwrapPrivateKeyWithPassword` (`src/crypto/cipher.ts:242`). | Iteration floor & fingerprint check reject immediately |
| 2 | Even with valid iteration count, `subtle.decrypt` verifies AAD + unwrapped public point `(x, y)` (`src/crypto/cipher.ts:281–295`). | Rejects key substitution |
| 3 | `loadOrPersistDevSecret` wraps dev keys via `sealSecretValue` (`src/lib/secrets.ts:55`). | Sealed at rest (**Handled Safely**) |

#### Conclusion
**Fix Verified** - Backup downgrades/substitutions fail cryptographic checks and persisted dev secrets are encrypted at rest.


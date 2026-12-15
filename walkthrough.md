# Security Summary

**Reviewed Files**: 26
**Issues Resolved**: 13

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

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| End-to-End Browser Encryption | `src/crypto/cipher.ts`, `src/crypto/packet.ts` | Uses Web Crypto API `AES-256-GCM` with random 12-byte IVs, packet header AAD binding, `PBKDF2-HMAC-SHA256` at 600,000 iterations, and ephemeral `ECDH P-256` + `HKDF-SHA256`; plaintext, passphrases, and private keys never leave the browser. |
| Authentication, 2FA & Ownership | `src/serverApp.ts`, `src/middleware/security.ts` | Verifies Firebase ID tokens and signed `X-2FA-Token` sessions (when 2FA is active) before reading or mutating account records, and scopes drop/contact queries by owner/recipient ID. |
| Security Headers & Strict CSP | `src/middleware/security.ts` | Sets `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, HSTS on HTTPS, and production CSP omitting `'unsafe-inline'`/`'unsafe-eval'` scripts. |
| SQL Query Safety | `src/db/queries.ts` | Uses Drizzle ORM parameterized queries throughout; no string-interpolated SQL statements exist. |
| Zero-Content Audit Logging | `src/db/queries.ts` | Audit logs and notifications record only timestamps, event names, user IDs, and drop IDs — never message content, keys, or passphrases. |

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

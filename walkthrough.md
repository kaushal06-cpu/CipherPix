# Security Summary

**Reviewed Files**: 22
**Issues Resolved**: 9

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Volatile TOTP Encryption Key | `src/lib/totp.ts` | 76–80 | When `TOTP_ENCRYPTION_KEY` was omitted, TOTP secrets were encrypted with an ephemeral `crypto.randomBytes(32)` key generated in memory on boot, breaking existing 2FA enrollments after a restart. | High | Fixed | Replaced the random fallback with `getManagedSecret('TOTP_ENCRYPTION_KEY')` via `src/lib/secrets.ts`, failing closed in production if missing/weak (<32 chars) and persisting dev secrets once in PostgreSQL `server_secrets`. |
| Volatile CSRF Signing Key | `src/middleware/security.ts` | 9–11 | `CSRF_SECRET` fell back to an in-memory random key on each boot, causing CSRF token verification failures across restarts and multiple server replicas. | High | Fixed | Routed HMAC token signing and verification through `getManagedSecret('CSRF_SECRET')` backed by environment secrets in production and PostgreSQL persistence in development. |
| Single-Instance Rate Limiter | `src/middleware/security.ts` | 89–210 | Rate-limit counters lived in a process-local JavaScript `Map`, allowing attackers to bypass limits across horizontal replicas or after restarts. | High | Fixed | Replaced the in-memory `Map` with an atomic Redis Lua `INCR`/`PEXPIRE` fixed-window limiter (`ioredis` via `REDIS_URL`), plus an atomic PostgreSQL `rate_limits` table fallback (`ON CONFLICT DO UPDATE`) and fail-closed production guards. |
| Client-Trusted Key Fingerprint | `server.ts` | 173–187, 313–325 | The API accepted `publicKeySpki` and `keyFingerprint` directly from the client without validating DER curve format or recomputing the SHA-256 fingerprint, allowing fingerprint spoofing. | High | Fixed | Added `verifySpkiAndFingerprint` in `src/lib/keyVerify.ts` to validate DER EC `prime256v1` SPKI keys with Node `crypto.createPublicKey` and verify/compute the canonical SHA-256 fingerprint server-side. |
| Burn-After-Reading & Attempt Race Condition | `src/db/queries.ts` | 454–509 | `recordDropAttempt` previously read a drop row and then updated it in a second query, allowing concurrent requests to decrypt a burn-after-reading drop multiple times or exceed `maxAttempts`. | High | Fixed | Rewrote `recordDropAttempt` as a single atomic SQL `UPDATE ... WHERE status <> 'burned' AND expires_at > now AND attempts_used < max_attempts` that wipes `encryptedImageBase64` inline when burned. |
| Unvalidated PNG Image Uploads | `server.ts` | 415–419 | `POST /api/drops` checked base64 size only without checking whether decoded bytes formed a valid PNG file. | Medium | Fixed | Added `isValidPngBuffer` (`src/lib/keyVerify.ts`) to require the 8-byte PNG file signature and minimum valid PNG length before persisting. |
| Unthrottled 2FA Verification Attempts | `server.ts` | 61–65, 199–257 | `/api/2fa/setup`, `/api/2fa/verify`, and `/api/2fa/disable` shared the 120 req/min general limiter, permitting rapid 6-digit TOTP brute-force attempts. | Medium | Fixed | Applied a dedicated `totpLimiter` (5 requests per 5 minutes) backed by the shared Redis/PostgreSQL store on all `/api/2fa/*` endpoints. |
| Outbound Webhook Target Validation | `src/db/queries.ts` | 268–291 | `dispatchMetadataWebhook` fetched `NOTIFICATION_WEBHOOK_URL` without blocking loopback, link-local metadata IPs, or private LAN ranges, or enforcing a request timeout. | Medium | Fixed | Added `isSafeWebhookUrl` (`src/lib/keyVerify.ts`) to reject localhost, `.local`/`.internal`, `169.254.0.0/16`, and RFC1918/loopback IPs, plus a 3-second `AbortSignal.timeout`. |
| Lenient Handle Sanitization | `server.ts` | 127–136 | `updateUserProfile` silently stripped disallowed characters from usernames instead of rejecting malformed input, masking potential spoofing or empty-handle collisions. | Low | Fixed | Enforced `isValidUsername` (`^[a-z0-9._-]{3,32}$`) at both route and database helper boundaries with an explicit `400 Bad Request` response. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| End-to-End Browser Encryption | `src/crypto/cipher.ts` | Uses Web Crypto API `AES-256-GCM` with random 12-byte IVs, `PBKDF2-HMAC-SHA256` at 600,000 iterations, and ephemeral `ECDH P-256` + `HKDF-SHA256`; plaintext, passphrases, and private keys never leave the browser. |
| Authentication & Ownership | `src/middleware/auth.ts`, `server.ts` | Verifies Firebase ID tokens before reading or mutating user profiles, contacts, inbox drops, or audit logs, and scopes drop/contact queries by owner/recipient ID. |
| Security Headers & Strict CSP | `src/middleware/security.ts` | Sets `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, HSTS on HTTPS, and production CSP omitting `'unsafe-inline'`/`'unsafe-eval'` scripts. |
| SQL Query Safety | `src/db/queries.ts` | Uses Drizzle ORM parameterized queries throughout; no string-interpolated SQL statements exist. |
| Zero-Content Audit Logging | `src/db/queries.ts` | Audit logs and notifications record only timestamps, event names, user IDs, and drop IDs — never message content, keys, or passphrases. |
| Dependency Hygiene | `package.json` | Audited via `bun audit`: zero runtime dependency vulnerabilities (one moderate advisory resides solely in transitive `drizzle-kit > esbuild <=0.24.2` dev tooling; production runtime uses `esbuild ^0.25.0`). |

---

## PoC Verification

### 1. Volatile Production Secrets (`TOTP_ENCRYPTION_KEY` & `CSRF_SECRET`)

#### Summary
| Field | Value |
|---|---|
| Issue Type | Volatile In-Memory Secret Fallback |
| Impact | High |
| Affected File | `src/lib/secrets.ts:11–32`, `src/lib/totp.ts:78–80`, `src/middleware/security.ts:9–11` |
| Test Scenario | Booting server with `NODE_ENV=production` and missing `CSRF_SECRET` or short `TOTP_ENCRYPTION_KEY` (`"short-key"`), and verifying tokens/secrets across simulated process restarts. |

#### How It Was Fixed
Removed both `crypto.randomBytes(32)` fallbacks and centralized secret resolution in `src/lib/secrets.ts`. Production boots fail fast if either secret is missing or under 32 characters, while dev/preview environments persist generated secrets once into PostgreSQL (`server_secrets`).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `startServer()` invokes `initializePersistentSecrets()` (`server.ts:610`). | Enters secret check |
| 2 | `assertProductionSecretConfig()` (`src/lib/secrets.ts:11–23`) checks `CSRF_SECRET` and `TOTP_ENCRYPTION_KEY` lengths (`>= 32`). | Throws startup error if missing/weak |
| 3 | `encryptTotpSecret` / `issueCsrfToken` call `getManagedSecret(...)` (`src/lib/secrets.ts:83–97`). | Uses consistent secret across restarts |

#### Conclusion
**Fix Verified** - Secrets cannot silently rotate on restart in production or lose encrypted TOTP enrollments and CSRF signatures across instances.

---

### 2. Multi-Instance Rate-Limit Bypass

#### Summary
| Field | Value |
|---|---|
| Issue Type | Process-Local Abuse Control |
| Impact | High |
| Affected File | `src/middleware/security.ts:89–210` |
| Test Scenario | Sending repeated bursts to `/api/drops` and `/api/2fa/verify` across horizontal instances without a shared counter, and verifying production rejection when `REDIS_URL` is absent. |

#### How It Was Fixed
Replaced the process-local `Map` with an atomic Redis Lua script (`consumeRedisWindow`) keyed by `rl:<bucket>:<ip>`, backed by an atomic PostgreSQL `rate_limits` upsert fallback (`consumePostgresWindow`) and a `503` fail-closed guard in production if the store is unreachable.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request hits `/api/*`, `/api/drops`, or `/api/2fa/*` (`server.ts:67, 199, 384`). | Enters shared limiter |
| 2 | `createRateLimiter` (`src/middleware/security.ts:181–184`) runs `consumeRedisWindow` (`REDIS_FIXED_WINDOW_LUA`) or `consumePostgresWindow`. | Atomically increments shared bucket |
| 3 | When `count > options.maxRequests` (`src/middleware/security.ts:190–196`), sets `Retry-After` and returns `429`. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Rate limits are enforced consistently across all server instances and restarts.

---

### 3. Public-Key & Fingerprint Spoofing

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unverified Cryptographic Identity Binding |
| Impact | High |
| Affected File | `src/lib/keyVerify.ts:5–53`, `server.ts:177–186, 313–325` |
| Test Scenario | Submitting a valid P-256 `publicKeySpki` paired with a mismatched `keyFingerprint` (`"0000 1111 2222 3333 ..."`), or submitting a non-P256/secp384r1 key to `POST /api/me/public-key`. |

#### How It Was Fixed
Added `verifySpkiAndFingerprint` to parse DER bytes via `crypto.createPublicKey`, verify the curve is `ec` / `prime256v1`, compute canonical `SHA-256`, and reject mismatched claimed fingerprints.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Payload arrives at `POST /api/me/public-key` (`server.ts:173`). | Enters key validation |
| 2 | `verifySpkiAndFingerprint` (`src/lib/keyVerify.ts:25–49`) validates EC `prime256v1` SPKI and compares `SHA-256(spkiBuf)` against `claimedFingerprint`. | Returns `{ valid: false }` on mismatch/wrong curve |
| 3 | Route returns `400 Bad Request` before any DB write (`server.ts:178–180`). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Attackers cannot associate a deceptive fingerprint string or invalid curve key with a user or contact record.

---

### 4. Concurrent Burn-After-Reading Bypass

#### Summary
| Field | Value |
|---|---|
| Issue Type | Non-Atomic State Transition (Race Condition) |
| Impact | High |
| Affected File | `src/db/queries.ts:454–509` |
| Test Scenario | Two simultaneous `POST /api/drops/:id/attempt` (`{ "success": true }`) requests on a drop with `burnAfterReading: true`. |

#### How It Was Fixed
Consolidated read, authorization, expiry/attempt checks, status transition, and ciphertext erasure (`encryptedImageBase64 = ''`) into one atomic PostgreSQL `UPDATE ... WHERE` statement with `.returning()`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Two concurrent requests call `recordDropAttempt` (`src/db/queries.ts:454`). | Both execute atomic `UPDATE` |
| 2 | First update matches `ne(drops.status, 'burned')` (`src/db/queries.ts:483`), sets `status = 'burned'`, and clears `encryptedImageBase64`. | First returns updated burned row |
| 3 | Second update fails `ne(drops.status, 'burned')`, returning empty rows (`server.ts:575–577`). | Second returns `404` (**Handled Safely**) |

#### Conclusion
**Fix Verified** - Concurrent requests cannot read or transition a burned or exhausted drop more than once.

---

### 5. Non-PNG Upload Spoofing & SSRF Webhook Targets

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unvalidated File Payload & Outbound SSRF |
| Impact | Medium |
| Affected File | `src/lib/keyVerify.ts:55–101`, `server.ts:415–419`, `src/db/queries.ts:268–291` |
| Test Scenario | Uploading `<script>alert(1)</script>` base64 to `POST /api/drops`, and configuring `NOTIFICATION_WEBHOOK_URL=http://169.254.169.254/latest/meta-data/`. |

#### How It Was Fixed
Validated the 8-byte PNG header (`isValidPngBuffer`) before drop insertion, and blocked private/loopback/metadata/internal hosts with a 3-second timeout (`isSafeWebhookUrl`) before webhook dispatch.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Non-PNG base64 enters `POST /api/drops` (`server.ts:415`). | Checked by `isValidPngBuffer` (`src/lib/keyVerify.ts:55`) |
| 2 | Missing PNG magic bytes trigger `400 Bad Request` (`server.ts:416–418`). | Malformed upload rejected |
| 3 | Metadata URL `169.254.169.254` enters `dispatchMetadataWebhook` (`src/db/queries.ts:272`). | Blocked by `isSafeWebhookUrl` (`src/lib/keyVerify.ts:89`) (**Handled Safely**) |

#### Conclusion
**Fix Verified** - Non-PNG payloads are rejected at upload and outbound webhook notifications cannot target internal metadata or LAN services.

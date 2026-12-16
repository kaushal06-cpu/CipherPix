import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import Redis from 'ioredis';
import { sql } from 'drizzle-orm';
import { db, ensureDatabaseSchema, isDatabaseConfigured } from '../db/index.ts';
import { rateLimits } from '../db/schema.ts';
import { getManagedSecret } from '../lib/secrets.ts';

function getCsrfSecret(): Buffer {
  return getManagedSecret('CSRF_SECRET');
}

export function issueCsrfToken(): string {
  const nonce = crypto.randomBytes(16).toString('hex');
  const issuedAt = Math.floor(Date.now() / 1000).toString(36);
  const payload = `${nonce}.${issuedAt}`;
  const sig = crypto
    .createHmac('sha256', getCsrfSecret())
    .update(payload)
    .digest('hex');
  return `${payload}.${sig}`;
}

export function verifyCsrfToken(token: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [nonce, issuedAtStr, sig] = parts;
  if (!nonce || !issuedAtStr || !sig) return false;
  const issuedAt = parseInt(issuedAtStr, 36);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(issuedAt) || nowSec - issuedAt > 86_400 || issuedAt > nowSec + 60) {
    return false;
  }
  const expected = crypto
    .createHmac('sha256', getCsrfSecret())
    .update(`${nonce}.${issuedAtStr}`)
    .digest('hex');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}

export function csrfProtection(req: Request, res: Response, next: NextFunction): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }

  // Verify Origin matches Host/X-Forwarded-Host when Origin header is present
  const origin = req.headers.origin;
  const hostCandidates = [req.headers['x-forwarded-host'], req.headers.host]
    .flatMap((h) => (typeof h === 'string' ? h.split(',') : Array.isArray(h) ? h : []))
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);

  if (origin && hostCandidates.length > 0) {
    try {
      const originUrl = new URL(origin);
      const originHost = originUrl.host.toLowerCase();
      const originHostname = originUrl.hostname.toLowerCase();
      const matched = hostCandidates.some(
        (candidate) => candidate === originHost || candidate.split(':')[0] === originHostname,
      );
      if (!matched) {
        res.status(403).json({ error: 'CSRF check failed: origin mismatch' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'CSRF check failed: invalid origin' });
      return;
    }
  }

  // Require either valid HMAC CSRF token or custom AJAX header + Bearer token
  const csrfHeader = req.headers['x-csrf-token'];
  if (typeof csrfHeader === 'string' && verifyCsrfToken(csrfHeader)) {
    next();
    return;
  }

  const customHeader = req.headers['x-requested-with'];
  const hasBearer =
    typeof req.headers.authorization === 'string' &&
    req.headers.authorization.startsWith('Bearer ');
  if (customHeader === 'CipherPix' && hasBearer) {
    next();
    return;
  }

  res.status(403).json({ error: 'CSRF protection: missing or invalid CSRF token' });
}

export function getClientIp(req: Pick<Request, 'ip' | 'socket'>): string {
  // Rely on Express req.ip (configured via app.set('trust proxy', 1))
  // rather than raw X-Forwarded-For[0] which clients can forge.
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

export function issueTotpSessionToken(uid: string, secretVersion: string): string {
  const issuedAt = Math.floor(Date.now() / 1000).toString(36);
  const nonce = crypto.randomBytes(12).toString('hex');
  const payload = `${uid}.${secretVersion}.${issuedAt}.${nonce}`;
  const sig = crypto
    .createHmac('sha256', getCsrfSecret())
    .update(`2fa:${payload}`)
    .digest('hex');
  return `${payload}.${sig}`;
}

export function verifyTotpSessionToken(
  token: string,
  expectedUid: string,
  expectedSecretVersion: string,
  ttlSeconds = 12 * 3600,
): boolean {
  const parts = token.split('.');
  if (parts.length !== 5) return false;
  const [uid, secretVersion, issuedAtStr, nonce, sig] = parts;
  if (!uid || !secretVersion || !issuedAtStr || !nonce || !sig) return false;
  if (uid !== expectedUid || secretVersion !== expectedSecretVersion) return false;

  const issuedAt = parseInt(issuedAtStr, 36);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(issuedAt) || nowSec - issuedAt > ttlSeconds || issuedAt > nowSec + 60) {
    return false;
  }

  const expected = crypto
    .createHmac('sha256', getCsrfSecret())
    .update(`2fa:${uid}.${secretVersion}.${issuedAtStr}.${nonce}`)
    .digest('hex');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}

export function issueAttemptNonce(
  dropId: string,
  userId: number,
  attemptsUsed: number,
): string {
  const issuedAt = Math.floor(Date.now() / 1000).toString(36);
  const payload = `${dropId}.${userId}.${attemptsUsed}.${issuedAt}`;
  const sig = crypto
    .createHmac('sha256', getCsrfSecret())
    .update(`attempt:${payload}`)
    .digest('hex');
  return `${payload}.${sig}`;
}

export function verifyAttemptNonce(
  token: string,
  expectedDropId: string,
  expectedUserId: number,
  ttlSeconds = 900,
): { valid: true; attemptsUsed: number } | { valid: false } {
  const parts = token.split('.');
  if (parts.length !== 5) return { valid: false };
  const [dropId, userIdStr, attemptsStr, issuedAtStr, sig] = parts;
  if (dropId !== expectedDropId || Number(userIdStr) !== expectedUserId) {
    return { valid: false };
  }
  const attemptsUsed = Number(attemptsStr);
  const issuedAt = parseInt(issuedAtStr, 36);
  const nowSec = Math.floor(Date.now() / 1000);
  if (
    !Number.isInteger(attemptsUsed) ||
    attemptsUsed < 0 ||
    !Number.isFinite(issuedAt) ||
    nowSec - issuedAt > ttlSeconds ||
    issuedAt > nowSec + 60
  ) {
    return { valid: false };
  }
  const expected = crypto
    .createHmac('sha256', getCsrfSecret())
    .update(`attempt:${dropId}.${userIdStr}.${attemptsStr}.${issuedAtStr}`)
    .digest('hex');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return { valid: false };
  }
  return { valid: true, attemptsUsed };
}

let redisClient: Redis | null = null;

function getRedisClient(): Redis | null {
  const url = process.env['REDIS_URL']?.trim();
  if (!url) return null;
  if (!redisClient) {
    redisClient = new Redis(url, {
      maxRetriesPerRequest: 2,
      enableOfflineQueue: false,
      lazyConnect: true,
    });
    redisClient.on('error', (err) => {
      console.error('Redis rate-limiter error:', err.message);
    });
  }
  return redisClient;
}

const REDIS_FIXED_WINDOW_LUA = `
local current = redis.call("INCR", KEYS[1])
if current == 1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
local pttl = redis.call("PTTL", KEYS[1])
if pttl < 0 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
  pttl = tonumber(ARGV[1])
end
return { current, pttl }
`;

async function consumeRedisWindow(
  redis: Redis,
  key: string,
  windowMs: number,
): Promise<{ count: number; ttlMs: number }> {
  if (redis.status === 'wait') {
    await redis.connect();
  }
  const result = (await redis.eval(
    REDIS_FIXED_WINDOW_LUA,
    1,
    `rl:${key}`,
    String(windowMs),
  )) as [number, number];
  return {
    count: Number(result[0]),
    ttlMs: Math.max(1000, Number(result[1])),
  };
}

async function consumePostgresWindow(
  key: string,
  windowMs: number,
): Promise<{ count: number; ttlMs: number }> {
  await ensureDatabaseSchema();
  const now = new Date();
  const nextReset = new Date(now.getTime() + windowMs);

  const rows = await db
    .insert(rateLimits)
    .values({
      bucketKey: key,
      count: 1,
      resetAt: nextReset,
    })
    .onConflictDoUpdate({
      target: rateLimits.bucketKey,
      set: {
        count: sql`CASE WHEN ${rateLimits.resetAt} <= ${now} THEN 1 ELSE ${rateLimits.count} + 1 END`,
        resetAt: sql`CASE WHEN ${rateLimits.resetAt} <= ${now} THEN ${nextReset} ELSE ${rateLimits.resetAt} END`,
      },
    })
    .returning();

  const row = rows[0];
  const ttlMs = Math.max(1000, row.resetAt.getTime() - now.getTime());
  return { count: row.count, ttlMs };
}

const memoryRateLimitBuckets = new Map<string, { count: number; resetAt: number }>();

function consumeMemoryWindow(
  key: string,
  windowMs: number,
): { count: number; ttlMs: number } {
  const now = Date.now();
  const existing = memoryRateLimitBuckets.get(key);
  if (!existing || existing.resetAt <= now) {
    const next = { count: 1, resetAt: now + windowMs };
    memoryRateLimitBuckets.set(key, next);
    return { count: 1, ttlMs: windowMs };
  }
  existing.count += 1;
  return { count: existing.count, ttlMs: Math.max(1000, existing.resetAt - now) };
}

export type RateLimitStoreFn = (
  key: string,
  windowMs: number,
) => Promise<{ count: number; ttlMs: number }>;

export function createRateLimiter(options: {
  bucketName: string;
  windowMs: number;
  maxRequests: number;
  store?: RateLimitStoreFn;
}) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const ip = getClientIp(req);
    const key = `${options.bucketName}:${ip}`;

    try {
      let count: number;
      let ttlMs: number;
      if (options.store) {
        ({ count, ttlMs } = await options.store(key, options.windowMs));
      } else {
        const redis = getRedisClient();
        if (redis) {
          ({ count, ttlMs } = await consumeRedisWindow(redis, key, options.windowMs));
        } else if (isDatabaseConfigured()) {
          ({ count, ttlMs } = await consumePostgresWindow(key, options.windowMs));
        } else {
          ({ count, ttlMs } = consumeMemoryWindow(key, options.windowMs));
        }
      }

      const remaining = Math.max(0, options.maxRequests - count);
      res.setHeader('X-RateLimit-Limit', String(options.maxRequests));
      res.setHeader('X-RateLimit-Remaining', String(remaining));

      if (count > options.maxRequests) {
        const retryAfter = Math.ceil(ttlMs / 1000);
        res.setHeader('Retry-After', String(retryAfter));
        res.status(429).json({
          error: `Too many requests. Try again in ${retryAfter}s.`,
        });
        return;
      }

      next();
    } catch (error) {
      console.error('Shared rate limiter failure:', error);
      if (process.env['STRICT_PRODUCTION_CHECKS'] === 'true' && process.env['NODE_ENV'] === 'production') {
        res.status(503).json({ error: 'Rate limiting service temporarily unavailable.' });
        return;
      }
      const { count, ttlMs } = consumeMemoryWindow(key, options.windowMs);
      const remaining = Math.max(0, options.maxRequests - count);
      res.setHeader('X-RateLimit-Limit', String(options.maxRequests));
      res.setHeader('X-RateLimit-Remaining', String(remaining));
      if (count > options.maxRequests) {
        const retryAfter = Math.ceil(ttlMs / 1000);
        res.setHeader('Retry-After', String(retryAfter));
        res.status(429).json({
          error: `Too many requests. Try again in ${retryAfter}s.`,
        });
        return;
      }
      next();
    }
  };
}

export function securityHeaders(req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  const isDev = process.env['NODE_ENV'] !== 'production';
  const csp = [
    "default-src 'self'",
    isDev
      ? "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://apis.google.com https://www.gstatic.com"
      : "script-src 'self' https://apis.google.com https://www.gstatic.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob: https:",
    "media-src 'self' data: blob:",
    isDev
      ? "connect-src 'self' ws://localhost:* ws://127.0.0.1:* https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com https://apis.google.com"
      : "connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com https://apis.google.com",
    "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com",
    "object-src 'none'",
    "base-uri 'self'",
  ].join('; ');
  res.setHeader('Content-Security-Policy', csp);
  next();
}

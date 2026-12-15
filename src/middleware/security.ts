import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const CSRF_FALLBACK_KEY = crypto.randomBytes(32);

function getCsrfSecret(): Buffer {
  const envSecret = process.env['CSRF_SECRET'];
  if (envSecret && envSecret.length >= 16) {
    return crypto.createHash('sha256').update(envSecret).digest();
  }
  return CSRF_FALLBACK_KEY;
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
  const host = (req.headers['x-forwarded-host'] || req.headers.host || '').toString().split(',')[0].trim();
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost !== host) {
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
  const hasBearer = typeof req.headers.authorization === 'string' && req.headers.authorization.startsWith('Bearer ');
  if (customHeader === 'CipherPix' && hasBearer) {
    next();
    return;
  }

  res.status(403).json({ error: 'CSRF protection: missing or invalid CSRF token' });
}

interface RateBucket {
  count: number;
  resetAt: number;
}

const rateStore = new Map<string, RateBucket>();

export function createRateLimiter(options: {
  bucketName: string;
  windowMs: number;
  maxRequests: number;
}) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const ip =
      (req.headers['x-forwarded-for']?.toString().split(',')[0].trim()) ||
      req.ip ||
      'unknown';
    const key = `${options.bucketName}:${ip}`;
    const now = Date.now();
    const existing = rateStore.get(key);

    if (!existing || existing.resetAt <= now) {
      rateStore.set(key, { count: 1, resetAt: now + options.windowMs });
      res.setHeader('X-RateLimit-Limit', String(options.maxRequests));
      res.setHeader('X-RateLimit-Remaining', String(options.maxRequests - 1));
      next();
      return;
    }

    existing.count += 1;
    const remaining = Math.max(0, options.maxRequests - existing.count);
    res.setHeader('X-RateLimit-Limit', String(options.maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(remaining));

    if (existing.count > options.maxRequests) {
      const retryAfter = Math.ceil((existing.resetAt - now) / 1000);
      res.setHeader('Retry-After', String(retryAfter));
      res.status(429).json({
        error: `Too many requests. Try again in ${retryAfter}s.`,
      });
      return;
    }

    next();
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
    isDev
      ? "connect-src 'self' ws://localhost:* https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com https://apis.google.com"
      : "connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com https://apis.google.com",
    "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com",
    "object-src 'none'",
    "base-uri 'self'",
  ].join('; ');
  res.setHeader('Content-Security-Policy', csp);
  next();
}

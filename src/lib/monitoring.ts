import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

export type LogLevel = 'info' | 'warn' | 'error';

const SENSITIVE_KEY_PATTERN =
  /secret|password|passphrase|token|authorization|cookie|privatekey|totp|encryptedimage|receipt/i;

function sanitizeLogMeta(value: unknown, depth = 0): unknown {
  if (depth > 3) return '[truncated]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    return value.length > 256 ? `${value.slice(0, 256)}...[truncated]` : value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => sanitizeLogMeta(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(k)) {
        out[k] = '[redacted]';
      } else {
        out[k] = sanitizeLogMeta(v, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}

export function logEvent(
  level: LogLevel,
  event: string,
  meta: Record<string, unknown> = {},
): void {
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    event,
    ...(sanitizeLogMeta(meta) as Record<string, unknown>),
  };
  const line = JSON.stringify(entry);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else if (process.env['NODE_ENV'] !== 'test') {
    console.log(line);
  }
}

export const metrics = {
  startedAt: Date.now(),
  requestsTotal: 0,
  errors5xx: 0,
  rateLimitedTotal: 0,
  authFailures: 0,
  dropsCreated: 0,
  dropsBurned: 0,
  webhookDispatched: 0,
  webhookBlocked: 0,
};

export function recordMetric(name: keyof Omit<typeof metrics, 'startedAt'>, delta = 1): void {
  metrics[name] += delta;
}

export function requestTelemetry(req: Request, res: Response, next: NextFunction): void {
  const existingId = req.headers['x-request-id'];
  const requestId =
    typeof existingId === 'string' && /^[a-zA-Z0-9._-]{8,64}$/.test(existingId)
      ? existingId
      : crypto.randomUUID();
  res.setHeader('X-Request-Id', requestId);

  const startedAt = process.hrtime.bigint();
  res.on('finish', () => {
    const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
    recordMetric('requestsTotal');
    if (res.statusCode >= 500) recordMetric('errors5xx');
    if (res.statusCode === 429) recordMetric('rateLimitedTotal');
    if (res.statusCode === 401 || res.statusCode === 403) recordMetric('authFailures');

    if (req.path.startsWith('/api')) {
      logEvent(res.statusCode >= 500 ? 'error' : 'info', 'http_request', {
        requestId,
        method: req.method,
        path: req.path,
        status: res.statusCode,
        durationMs: Math.round(elapsedMs * 100) / 100,
      });
    }
  });

  next();
}

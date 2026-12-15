import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { isPrivateOrReservedIp, isSafeWebhookUrl } from './keyVerify.ts';
import { logEvent, recordMetric } from './monitoring.ts';

export interface ResolvedWebhookTarget {
  parsedUrl: URL;
  pinnedAddress: string;
  pinnedFamily: 4 | 6;
}

export type DnsLookupFn = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  const results = await dns.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
};

export async function resolveAndValidateWebhookTarget(
  rawUrl: string,
  options?: {
    allowHttpInDev?: boolean;
    lookup?: DnsLookupFn;
  },
): Promise<ResolvedWebhookTarget> {
  const allowHttpInDev = options?.allowHttpInDev ?? process.env['NODE_ENV'] !== 'production';
  if (!isSafeWebhookUrl(rawUrl, allowHttpInDev)) {
    throw new Error('Webhook URL failed static safety validation.');
  }

  const parsedUrl = new URL(rawUrl);
  const host = parsedUrl.hostname.replace(/^\[|\]$/g, '');
  const literalFamily = net.isIP(host);
  if (literalFamily === 4 || literalFamily === 6) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error('Webhook literal IP resolves to private/reserved range.');
    }
    return {
      parsedUrl,
      pinnedAddress: host,
      pinnedFamily: literalFamily,
    };
  }

  const lookup = options?.lookup ?? defaultDnsLookup;
  const resolved = await lookup(host);
  if (!resolved || resolved.length === 0) {
    throw new Error('Webhook hostname failed DNS resolution.');
  }

  // Every returned A/AAAA record must be globally routable (prevents mixed DNS rebinding)
  for (const record of resolved) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new Error(`Webhook hostname resolved to blocked IP range (${record.address}).`);
    }
  }

  const primary = resolved[0];
  const family = net.isIP(primary.address);
  if (family !== 4 && family !== 6) {
    throw new Error('Invalid IP family returned by DNS resolver.');
  }

  return {
    parsedUrl,
    pinnedAddress: primary.address,
    pinnedFamily: family,
  };
}

export async function dispatchSafeWebhook(
  rawUrl: string,
  payload: Record<string, unknown>,
  options?: {
    allowHttpInDev?: boolean;
    lookup?: DnsLookupFn;
    timeoutMs?: number;
  },
): Promise<{ ok: boolean; statusCode?: number; blocked?: boolean; reason?: string }> {
  let target: ResolvedWebhookTarget;
  try {
    target = await resolveAndValidateWebhookTarget(rawUrl, options);
  } catch (err) {
    recordMetric('webhookBlocked');
    const reason = err instanceof Error ? err.message : 'Blocked unsafe webhook URL';
    logEvent('warn', 'webhook_blocked', { reason });
    return { ok: false, blocked: true, reason };
  }

  const body = JSON.stringify(payload);
  const timeoutMs = options?.timeoutMs ?? 3000;
  const transport = target.parsedUrl.protocol === 'https:' ? https : http;
  const port = target.parsedUrl.port
    ? Number(target.parsedUrl.port)
    : target.parsedUrl.protocol === 'https:'
      ? 443
      : 80;

  return new Promise((resolve) => {
    // Pin socket connection directly to the validated DNS resolution to eliminate DNS rebinding.
    // Disable redirects natively by using low-level http/https.request (never follows 3xx Location).
    const req = transport.request(
      {
        hostname: target.parsedUrl.hostname,
        port,
        path: `${target.parsedUrl.pathname}${target.parsedUrl.search}`,
        method: 'POST',
        timeout: timeoutMs,
        ...(target.parsedUrl.protocol === 'https:'
          ? { servername: target.parsedUrl.hostname }
          : {}),
        lookup: (
          _hostname: string,
          lookupOpts: { all?: boolean },
          cb: (
            err: NodeJS.ErrnoException | null,
            address: string | Array<{ address: string; family: number }>,
            family?: number,
          ) => void,
        ) => {
          if (lookupOpts?.all) {
            cb(null, [{ address: target.pinnedAddress, family: target.pinnedFamily }]);
          } else {
            cb(null, target.pinnedAddress, target.pinnedFamily);
          }
        },
        headers: {
          Host: target.parsedUrl.host,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          'User-Agent': 'CipherPix-Webhook/1.0',
        },
      },
      (res) => {
        res.resume(); // Drain response body without buffering
        const statusCode = res.statusCode ?? 0;
        if (statusCode >= 300 && statusCode < 400) {
          recordMetric('webhookBlocked');
          logEvent('warn', 'webhook_redirect_blocked', { statusCode });
          resolve({ ok: false, blocked: true, statusCode, reason: 'Redirects are disabled.' });
          return;
        }
        recordMetric('webhookDispatched');
        resolve({ ok: statusCode >= 200 && statusCode < 300, statusCode });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error('Webhook timeout'));
    });
    req.on('error', (err) => {
      resolve({ ok: false, reason: err.message });
    });

    req.write(body);
    req.end();
  });
}

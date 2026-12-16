import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServerApp } from '../src/serverApp.ts';

export const config = {
  api: {
    bodyParser: false,
  },
};

type VercelRequest = IncomingMessage & {
  query?: Record<string, string | string[] | undefined>;
  body?: unknown;
};

let cachedApp: ReturnType<typeof createServerApp> | null = null;

function getVercelApp() {
  if (!cachedApp) {
    cachedApp = createServerApp();
  }
  return cachedApp;
}

function normalizeVercelUrl(req: VercelRequest): void {
  const rawUrl = req.url || '/api';
  const qIndex = rawUrl.indexOf('?');
  const pathOnly = qIndex === -1 ? rawUrl : rawUrl.slice(0, qIndex);
  const queryOnly = qIndex === -1 ? '' : rawUrl.slice(qIndex + 1);

  if (pathOnly.startsWith('/api/[...slug]') || !pathOnly.startsWith('/api')) {
    const slugParam = req.query?.['slug'];
    const slugParts = Array.isArray(slugParam)
      ? slugParam
      : typeof slugParam === 'string'
        ? [slugParam]
        : [];
    const params = new URLSearchParams(queryOnly);
    params.delete('slug');
    const qs = params.toString();
    const targetPath = slugParts.length > 0 ? `/api/${slugParts.join('/')}` : '/api';
    req.url = qs ? `${targetPath}?${qs}` : targetPath;
  }
}

export default function handler(req: VercelRequest, res: ServerResponse) {
  normalizeVercelUrl(req);
  if (req.body !== undefined && req.readableEnded) {
    (req as VercelRequest & { _body?: boolean })._body = true;
  }
  const app = getVercelApp();
  return app(req as never, res as never);
}

import { IncomingMessage, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import { Duplex } from 'node:stream';
import { createServerApp } from '../../src/serverApp.ts';

interface NetlifyEvent {
  httpMethod?: string;
  path?: string;
  rawUrl?: string;
  rawQuery?: string;
  queryStringParameters?: Record<string, string | undefined> | null;
  multiValueQueryStringParameters?: Record<string, string[] | undefined> | null;
  headers?: Record<string, string | undefined>;
  multiValueHeaders?: Record<string, string[] | undefined>;
  body?: string | null;
  isBase64Encoded?: boolean;
}

interface NetlifyResponse {
  statusCode: number;
  headers: Record<string, string>;
  multiValueHeaders?: Record<string, string[]>;
  body: string;
  isBase64Encoded?: boolean;
}

let cachedApp: ReturnType<typeof createServerApp> | null = null;

export function getNetlifyApp() {
  if (!cachedApp) {
    cachedApp = createServerApp();
  }
  return cachedApp;
}

function normalizeNetlifyPath(event: NetlifyEvent): string {
  let pathPart = event.path || '/';
  if (pathPart.startsWith('/.netlify/functions/api')) {
    pathPart = `/api${pathPart.slice('/.netlify/functions/api'.length)}`;
  } else if (!pathPart.startsWith('/api')) {
    pathPart = pathPart === '/' ? '/api' : `/api${pathPart.startsWith('/') ? '' : '/'}${pathPart}`;
  }
  if (pathPart === '/api/' || pathPart === '') {
    pathPart = '/api';
  }

  let queryString = event.rawQuery ?? '';
  if (!queryString && event.multiValueQueryStringParameters) {
    const params = new URLSearchParams();
    for (const [k, vals] of Object.entries(event.multiValueQueryStringParameters)) {
      if (!vals) continue;
      for (const v of vals) params.append(k, v);
    }
    queryString = params.toString();
  } else if (!queryString && event.queryStringParameters) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(event.queryStringParameters)) {
      if (v !== undefined) params.set(k, v);
    }
    queryString = params.toString();
  }

  return queryString ? `${pathPart}?${queryString}` : pathPart;
}

export async function dispatchToExpressApp(
  app: ReturnType<typeof createServerApp>,
  event: NetlifyEvent,
): Promise<NetlifyResponse> {
  const headers: Record<string, string> = {};
  if (event.headers) {
    for (const [k, v] of Object.entries(event.headers)) {
      if (v !== undefined) headers[k.toLowerCase()] = v;
    }
  }
  if (event.multiValueHeaders) {
    for (const [k, vals] of Object.entries(event.multiValueHeaders)) {
      if (vals && vals.length > 0) {
        headers[k.toLowerCase()] = vals.join(', ');
      }
    }
  }

  const bodyBuf = event.body
    ? Buffer.from(event.body, event.isBase64Encoded ? 'base64' : 'utf8')
    : Buffer.alloc(0);

  if (bodyBuf.length > 0 && !headers['content-length']) {
    headers['content-length'] = String(bodyBuf.length);
  }

  const clientIp =
    headers['x-nf-client-connection-ip'] ||
    headers['x-forwarded-for']?.split(',').pop()?.trim() ||
    '127.0.0.1';

  const socket = new Duplex({
    read() {},
    write(_chunk, _enc, callback) {
      callback();
    },
  }) as unknown as Socket;
  Object.defineProperty(socket, 'remoteAddress', {
    value: clientIp,
    configurable: true,
  });

  const req = new IncomingMessage(socket);
  req.method = (event.httpMethod || 'GET').toUpperCase();
  req.url = normalizeNetlifyPath(event);
  req.headers = headers;

  if (bodyBuf.length > 0) {
    req.push(bodyBuf);
  }
  req.push(null);

  return new Promise<NetlifyResponse>((resolve, reject) => {
    const res = new ServerResponse(req);
    const bodyChunks: Buffer[] = [];
    const customHeaders: Record<string, string | string[]> = {};
    let finished = false;

    res.setHeader = function (name: string, value: number | string | readonly string[]) {
      const key = name.toLowerCase();
      customHeaders[key] = Array.isArray(value) ? [...value] : String(value);
      return ServerResponse.prototype.setHeader.call(this, name, value);
    };

    res.removeHeader = function (name: string) {
      delete customHeaders[name.toLowerCase()];
      return ServerResponse.prototype.removeHeader.call(this, name);
    };

    const origWriteHead = res.writeHead.bind(res);
    res.writeHead = function (
      statusCode: number,
      reasonOrHeaders?: unknown,
      maybeHeaders?: unknown,
    ) {
      res.statusCode = statusCode;
      const hdrObj =
        typeof reasonOrHeaders === 'object' && reasonOrHeaders !== null
          ? reasonOrHeaders
          : typeof maybeHeaders === 'object' && maybeHeaders !== null
            ? maybeHeaders
            : null;
      if (hdrObj) {
        for (const [k, v] of Object.entries(hdrObj as Record<string, string | string[]>)) {
          if (v !== undefined) customHeaders[k.toLowerCase()] = v;
        }
      }
      return origWriteHead(statusCode, reasonOrHeaders as never, maybeHeaders as never);
    } as typeof res.writeHead;

    res.write = function (
      chunk: unknown,
      encodingOrCb?: BufferEncoding | ((error?: Error | null) => void),
      cb?: (error?: Error | null) => void,
    ) {
      if (chunk !== undefined && chunk !== null) {
        const encoding = typeof encodingOrCb === 'string' ? encodingOrCb : 'utf8';
        bodyChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), encoding));
      }
      const callback = typeof encodingOrCb === 'function' ? encodingOrCb : cb;
      if (callback) callback(null);
      return true;
    };

    res.end = function (
      chunkOrCb?: unknown,
      encodingOrCb?: BufferEncoding | (() => void),
      cb?: () => void,
    ) {
      if (
        chunkOrCb !== undefined &&
        chunkOrCb !== null &&
        typeof chunkOrCb !== 'function'
      ) {
        const encoding = typeof encodingOrCb === 'string' ? encodingOrCb : 'utf8';
        bodyChunks.push(
          Buffer.isBuffer(chunkOrCb) ? chunkOrCb : Buffer.from(String(chunkOrCb), encoding),
        );
      }

      if (!finished) {
        finished = true;
        const singleHeaders: Record<string, string> = {};
        const multiValueHeaders: Record<string, string[]> = {};
        const merged = { ...res.getHeaders(), ...customHeaders };
        for (const [k, v] of Object.entries(merged)) {
          if (v === undefined) continue;
          if (Array.isArray(v)) {
            multiValueHeaders[k] = v.map(String);
          } else {
            singleHeaders[k] = String(v);
          }
        }
        const outBuf = Buffer.concat(bodyChunks);
        const ct = (singleHeaders['content-type'] || '').toLowerCase();
        const isText =
          !ct ||
          ct.startsWith('text/') ||
          ct.includes('json') ||
          ct.includes('javascript') ||
          ct.includes('xml');

        resolve({
          statusCode: res.statusCode || 200,
          headers: singleHeaders,
          ...(Object.keys(multiValueHeaders).length > 0 ? { multiValueHeaders } : {}),
          body: isText ? outBuf.toString('utf8') : outBuf.toString('base64'),
          isBase64Encoded: !isText,
        });
      }

      const callback =
        typeof chunkOrCb === 'function'
          ? chunkOrCb
          : typeof encodingOrCb === 'function'
            ? encodingOrCb
            : cb;
      if (callback) callback();
      return res;
    };

    res.on('error', reject);
    app(req as never, res as never);
  });
}

export async function handler(event: NetlifyEvent): Promise<NetlifyResponse> {
  return dispatchToExpressApp(getNetlifyApp(), event);
}

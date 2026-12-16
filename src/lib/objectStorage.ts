import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { eq } from 'drizzle-orm';
import { db, ensureDatabaseSchema, isDatabaseConfigured } from '../db/index.ts';
import { mediaObjects } from '../db/schema.ts';

export interface MediaObjectStore {
  readonly backendName: 's3' | 'postgres' | 'local-fs' | 'memory';
  putObject(key: string, data: Buffer, contentType: string): Promise<void>;
  getObject(key: string): Promise<Buffer | null>;
  deleteObject(key: string): Promise<void>;
}

export interface S3Config {
  endpoint: string;
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle: boolean;
}

export function getS3Config(env: NodeJS.ProcessEnv = process.env): S3Config | null {
  const bucket = env['S3_BUCKET']?.trim();
  const accessKeyId = env['S3_ACCESS_KEY_ID']?.trim();
  const secretAccessKey = env['S3_SECRET_ACCESS_KEY']?.trim();
  if (!bucket || !accessKeyId || !secretAccessKey) {
    return null;
  }
  const region = env['S3_REGION']?.trim() || 'us-east-1';
  const rawEndpoint = env['S3_ENDPOINT']?.trim() || `https://s3.${region}.amazonaws.com`;
  const endpoint = rawEndpoint.replace(/\/+$/, '');
  const forcePathStyle = env['S3_FORCE_PATH_STYLE'] !== 'false';
  return {
    endpoint,
    bucket,
    region,
    accessKeyId,
    secretAccessKey,
    forcePathStyle,
  };
}

export function isS3Configured(env: NodeJS.ProcessEnv = process.env): boolean {
  return getS3Config(env) !== null;
}

function normalizeObjectKey(key: string): string {
  const trimmed = key.replace(/^\/+/, '');
  if (!trimmed || trimmed.includes('..') || trimmed.includes('\\') || trimmed.includes('\0')) {
    throw new Error(`Invalid object storage key: ${key}`);
  }
  return trimmed;
}

function encodeRfc3986Path(key: string): string {
  return key
    .split('/')
    .map((seg) => encodeURIComponent(seg).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`))
    .join('/');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function createS3SignedHeaders(params: {
  method: 'GET' | 'PUT' | 'DELETE';
  url: URL;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  payloadHash: string;
  contentType?: string;
  now?: Date;
}): Record<string, string> {
  const now = params.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);

  const canonicalHeadersList: Array<[string, string]> = [
    ['host', params.url.host],
    ['x-amz-content-sha256', params.payloadHash],
    ['x-amz-date', amzDate],
  ];
  if (params.contentType) {
    canonicalHeadersList.push(['content-type', params.contentType]);
  }
  canonicalHeadersList.sort((a, b) => a[0].localeCompare(b[0]));

  const canonicalHeaders = canonicalHeadersList.map(([k, v]) => `${k}:${v}\n`).join('');
  const signedHeaders = canonicalHeadersList.map(([k]) => k).join(';');

  const canonicalRequest = [
    params.method,
    params.url.pathname,
    params.url.searchParams.toString(),
    canonicalHeaders,
    signedHeaders,
    params.payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${params.region}/s3/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, 's3');
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');

  const authorization = `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const out: Record<string, string> = {
    Authorization: authorization,
    'x-amz-date': amzDate,
    'x-amz-content-sha256': params.payloadHash,
  };
  if (params.contentType) {
    out['Content-Type'] = params.contentType;
  }
  return out;
}

export class S3ObjectStore implements MediaObjectStore {
  readonly backendName = 's3' as const;
  private readonly config: S3Config;

  constructor(config: S3Config) {
    this.config = config;
  }

  private buildObjectUrl(key: string): URL {
    const cleanKey = normalizeObjectKey(key);
    const encodedKey = encodeRfc3986Path(cleanKey);
    const base = new URL(this.config.endpoint);
    if (this.config.forcePathStyle) {
      const basePath = base.pathname.replace(/\/+$/, '');
      base.pathname = `${basePath}/${encodeURIComponent(this.config.bucket)}/${encodedKey}`;
    } else {
      base.hostname = `${this.config.bucket}.${base.hostname}`;
      const basePath = base.pathname.replace(/\/+$/, '');
      base.pathname = `${basePath}/${encodedKey}`;
    }
    return base;
  }

  async putObject(key: string, data: Buffer, contentType: string): Promise<void> {
    const url = this.buildObjectUrl(key);
    const payloadHash = sha256Hex(data);
    const headers = createS3SignedHeaders({
      method: 'PUT',
      url,
      region: this.config.region,
      accessKeyId: this.config.accessKeyId,
      secretAccessKey: this.config.secretAccessKey,
      payloadHash,
      contentType,
    });
    const res = await fetch(url, {
      method: 'PUT',
      headers,
      body: new Uint8Array(data),
    });
    if (!res.ok) {
      const bodyText = await res.text().catch(() => '');
      throw new Error(`S3 putObject failed (${res.status}): ${bodyText.slice(0, 200)}`);
    }
  }

  async getObject(key: string): Promise<Buffer | null> {
    const url = this.buildObjectUrl(key);
    const payloadHash = sha256Hex('');
    const headers = createS3SignedHeaders({
      method: 'GET',
      url,
      region: this.config.region,
      accessKeyId: this.config.accessKeyId,
      secretAccessKey: this.config.secretAccessKey,
      payloadHash,
    });
    const res = await fetch(url, { method: 'GET', headers });
    if (res.status === 404) {
      return null;
    }
    if (!res.ok) {
      const bodyText = await res.text().catch(() => '');
      throw new Error(`S3 getObject failed (${res.status}): ${bodyText.slice(0, 200)}`);
    }
    const arrayBuf = await res.arrayBuffer();
    return Buffer.from(arrayBuf);
  }

  async deleteObject(key: string): Promise<void> {
    const url = this.buildObjectUrl(key);
    const payloadHash = sha256Hex('');
    const headers = createS3SignedHeaders({
      method: 'DELETE',
      url,
      region: this.config.region,
      accessKeyId: this.config.accessKeyId,
      secretAccessKey: this.config.secretAccessKey,
      payloadHash,
    });
    const res = await fetch(url, { method: 'DELETE', headers });
    if (res.status === 404 || res.ok) {
      return;
    }
    const bodyText = await res.text().catch(() => '');
    throw new Error(`S3 deleteObject failed (${res.status}): ${bodyText.slice(0, 200)}`);
  }
}

export class PostgresObjectStore implements MediaObjectStore {
  readonly backendName = 'postgres' as const;

  async putObject(key: string, data: Buffer, contentType: string): Promise<void> {
    await ensureDatabaseSchema();
    const cleanKey = normalizeObjectKey(key);
    await db
      .insert(mediaObjects)
      .values({
        storageKey: cleanKey,
        contentType,
        dataBase64: data.toString('base64'),
      })
      .onConflictDoUpdate({
        target: mediaObjects.storageKey,
        set: {
          contentType,
          dataBase64: data.toString('base64'),
        },
      });
  }

  async getObject(key: string): Promise<Buffer | null> {
    await ensureDatabaseSchema();
    const cleanKey = normalizeObjectKey(key);
    const rows = await db
      .select({ dataBase64: mediaObjects.dataBase64 })
      .from(mediaObjects)
      .where(eq(mediaObjects.storageKey, cleanKey))
      .limit(1);
    if (!rows[0]) return null;
    return Buffer.from(rows[0].dataBase64, 'base64');
  }

  async deleteObject(key: string): Promise<void> {
    await ensureDatabaseSchema();
    const cleanKey = normalizeObjectKey(key);
    await db.delete(mediaObjects).where(eq(mediaObjects.storageKey, cleanKey));
  }
}

export class LocalFileObjectStore implements MediaObjectStore {
  readonly backendName = 'local-fs' as const;
  private rootDir: string;
  private readonly explicitRoot: boolean;

  constructor(rootDir?: string) {
    this.explicitRoot = Boolean(rootDir || process.env['MEDIA_STORAGE_DIR']?.trim());
    const isServerless = Boolean(
      process.env['VERCEL'] || process.env['NETLIFY'] || process.env['AWS_LAMBDA_FUNCTION_NAME'],
    );
    this.rootDir = path.resolve(
      rootDir ||
        process.env['MEDIA_STORAGE_DIR']?.trim() ||
        (isServerless
          ? path.join(os.tmpdir(), '.cipherpix-media')
          : path.join(process.cwd(), '.cipherpix-media')),
    );
  }

  private resolveSafePath(key: string): string {
    const cleanKey = normalizeObjectKey(key);
    const resolved = path.resolve(this.rootDir, cleanKey);
    const prefix = this.rootDir.endsWith(path.sep) ? this.rootDir : `${this.rootDir}${path.sep}`;
    if (!resolved.startsWith(prefix)) {
      throw new Error(`Resolved media path escapes root directory: ${key}`);
    }
    return resolved;
  }

  async putObject(key: string, data: Buffer): Promise<void> {
    const filePath = this.resolveSafePath(key);
    try {
      await fs.mkdir(path.dirname(filePath), { recursive: true });
      await fs.writeFile(filePath, data);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      const tmpFallback = path.resolve(path.join(os.tmpdir(), '.cipherpix-media'));
      if (
        !this.explicitRoot &&
        (code === 'EROFS' || code === 'EACCES' || code === 'EPERM') &&
        this.rootDir !== tmpFallback
      ) {
        this.rootDir = tmpFallback;
        const retryPath = this.resolveSafePath(key);
        await fs.mkdir(path.dirname(retryPath), { recursive: true });
        await fs.writeFile(retryPath, data);
        return;
      }
      throw error;
    }
  }

  async getObject(key: string): Promise<Buffer | null> {
    const filePath = this.resolveSafePath(key);
    try {
      return await fs.readFile(filePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw error;
    }
  }

  async deleteObject(key: string): Promise<void> {
    const filePath = this.resolveSafePath(key);
    try {
      await fs.unlink(filePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw error;
      }
    }
  }
}

export function createMemoryObjectStore(): MediaObjectStore {
  const map = new Map<string, Buffer>();
  return {
    backendName: 'memory',
    async putObject(key: string, data: Buffer) {
      map.set(normalizeObjectKey(key), Buffer.from(data));
    },
    async getObject(key: string) {
      const found = map.get(normalizeObjectKey(key));
      return found ? Buffer.from(found) : null;
    },
    async deleteObject(key: string) {
      map.delete(normalizeObjectKey(key));
    },
  };
}

let defaultStore: MediaObjectStore | null = null;

export function getMediaObjectStore(): MediaObjectStore {
  if (!defaultStore) {
    const s3 = getS3Config();
    if (s3) {
      defaultStore = new S3ObjectStore(s3);
    } else if (isDatabaseConfigured()) {
      defaultStore = new PostgresObjectStore();
    } else {
      defaultStore = new LocalFileObjectStore();
    }
  }
  return defaultStore;
}

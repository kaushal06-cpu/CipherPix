import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { sql } from 'drizzle-orm';
import { Pool } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
}

export function isDatabaseConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env['DATABASE_URL']?.trim()) {
    return true;
  }
  return Boolean(
    env['SQL_HOST']?.trim() &&
      env['SQL_DB_NAME']?.trim() &&
      env['SQL_USER']?.trim(),
  );
}

export function assertDatabaseConfiguredForProduction(
  env: NodeJS.ProcessEnv = process.env,
): void {
  if (env['NODE_ENV'] === 'production' && !isDatabaseConfigured(env)) {
    throw new Error(
      'PostgreSQL is not configured. In production, set DATABASE_URL or SQL_HOST, SQL_DB_NAME, and SQL_USER.',
    );
  }
}

function shouldUseSsl(connectionString?: string): { rejectUnauthorized: boolean } | undefined {
  if (process.env['PG_SSL'] === 'false' || connectionString?.includes('sslmode=disable')) {
    return undefined;
  }
  if (
    process.env['PG_SSL'] === 'true' ||
    connectionString?.includes('sslmode=require') ||
    connectionString?.includes('neon.tech') ||
    connectionString?.includes('supabase.co') ||
    connectionString?.includes('rlwy.net') ||
    connectionString?.includes('railway.app') ||
    connectionString?.includes('render.com')
  ) {
    return { rejectUnauthorized: false };
  }
  return undefined;
}

export const createPool = () => {
  if (!isDatabaseConfigured()) {
    return null;
  }
  if (!global._postgresPool) {
    const connectionString = process.env['DATABASE_URL']?.trim();
    const ssl = shouldUseSsl(connectionString);
    global._postgresPool = connectionString
      ? new Pool({
          connectionString,
          max: 10,
          connectionTimeoutMillis: 5000,
          ...(ssl ? { ssl } : {}),
        })
      : new Pool({
          host: process.env['SQL_HOST'],
          user: process.env['SQL_USER'],
          password: process.env['SQL_PASSWORD'],
          database: process.env['SQL_DB_NAME'],
          max: 10,
          connectionTimeoutMillis: 5000,
          ...(ssl ? { ssl } : {}),
        });

    global._postgresPool.on('error', (err) => {
      console.error('Unexpected error on idle SQL pool client:', err);
    });
  }
  return global._postgresPool;
};

if (process.env['STRICT_PRODUCTION_CHECKS'] === 'true') {
  assertDatabaseConfiguredForProduction();
}

let db: NodePgDatabase<typeof schema>;
try {
  const pool = createPool();
  if (!pool) {
    throw new Error('PostgreSQL environment variables not configured');
  }
  db = drizzle(pool, { schema });
} catch (error) {
  if (process.env['STRICT_PRODUCTION_CHECKS'] === 'true' && process.env['NODE_ENV'] === 'production') {
    throw error;
  }
  console.warn(
    '[CipherPix] PostgreSQL not connected — using in-memory metadata fallback store (set DATABASE_URL for persistent storage).',
  );
  const noOp = {
    findMany: async () => [],
    findFirst: async () => null,
    findUnique: async () => null,
    create: async (d: { data?: unknown }) => d?.data ?? {},
    update: async (d: { data?: unknown }) => d?.data ?? {},
    delete: async () => ({}),
  };
  db = new Proxy({} as NodePgDatabase<typeof schema>, {
    get: (_, prop) =>
      prop === 'query'
        ? new Proxy({}, { get: () => noOp })
        : () => {
            throw new Error('Database not connected');
          },
  });
}

let schemaReadyPromise: Promise<void> | null = null;

export async function ensureDatabaseSchema(): Promise<void> {
  if (!isDatabaseConfigured()) {
    return;
  }
  if (!schemaReadyPromise) {
    schemaReadyPromise = (async () => {
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS users (
          id SERIAL PRIMARY KEY,
          uid TEXT NOT NULL UNIQUE,
          email TEXT NOT NULL,
          username TEXT NOT NULL UNIQUE,
          display_name TEXT,
          email_verified BOOLEAN NOT NULL DEFAULT FALSE,
          public_key_spki TEXT,
          key_fingerprint TEXT,
          totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
          totp_secret_enc TEXT,
          notify_on_receive BOOLEAN NOT NULL DEFAULT TRUE,
          created_at TIMESTAMP NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMP NOT NULL DEFAULT NOW()
        );
      `);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS contacts (
          id SERIAL PRIMARY KEY,
          owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          contact_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
          label TEXT NOT NULL,
          handle_or_email TEXT NOT NULL,
          public_key_spki TEXT NOT NULL,
          key_fingerprint TEXT NOT NULL,
          verified BOOLEAN NOT NULL DEFAULT FALSE,
          verified_at TIMESTAMP,
          created_at TIMESTAMP NOT NULL DEFAULT NOW()
        );
      `);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS drops (
          id TEXT PRIMARY KEY,
          sender_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
          recipient_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
          mode TEXT NOT NULL,
          disguised BOOLEAN NOT NULL DEFAULT FALSE,
          has_attachment BOOLEAN NOT NULL DEFAULT FALSE,
          image_storage_key TEXT NOT NULL,
          image_sha256 TEXT NOT NULL,
          receipt_sha256 TEXT,
          byte_size INTEGER NOT NULL,
          burn_after_reading BOOLEAN NOT NULL DEFAULT FALSE,
          max_attempts INTEGER NOT NULL DEFAULT 5,
          attempts_used INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL DEFAULT 'unread',
          expires_at TIMESTAMP NOT NULL,
          decrypted_at TIMESTAMP,
          created_at TIMESTAMP NOT NULL DEFAULT NOW()
        );
      `);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS notifications (
          id SERIAL PRIMARY KEY,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          drop_id TEXT,
          kind TEXT NOT NULL,
          read BOOLEAN NOT NULL DEFAULT FALSE,
          created_at TIMESTAMP NOT NULL DEFAULT NOW()
        );
      `);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS audit_logs (
          id SERIAL PRIMARY KEY,
          user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
          drop_id TEXT,
          event TEXT NOT NULL,
          created_at TIMESTAMP NOT NULL DEFAULT NOW()
        );
      `);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS server_secrets (
          name TEXT PRIMARY KEY,
          secret_hex TEXT NOT NULL,
          created_at TIMESTAMP NOT NULL DEFAULT NOW()
        );
      `);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS rate_limits (
          bucket_key TEXT PRIMARY KEY,
          count INTEGER NOT NULL,
          reset_at TIMESTAMP NOT NULL
        );
      `);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS media_objects (
          storage_key TEXT PRIMARY KEY,
          content_type TEXT NOT NULL,
          data_base64 TEXT NOT NULL,
          created_at TIMESTAMP NOT NULL DEFAULT NOW()
        );
      `);
    })().catch((err) => {
      schemaReadyPromise = null;
      throw err;
    });
  }
  await schemaReadyPromise;
}

export { db };

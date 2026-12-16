import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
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

export const createPool = () => {
  if (!isDatabaseConfigured()) {
    return null;
  }
  if (!global._postgresPool) {
    const connectionString = process.env['DATABASE_URL']?.trim();
    global._postgresPool = connectionString
      ? new Pool({
          connectionString,
          max: 10,
          connectionTimeoutMillis: 5000,
        })
      : new Pool({
          host: process.env['SQL_HOST'],
          user: process.env['SQL_USER'],
          password: process.env['SQL_PASSWORD'],
          database: process.env['SQL_DB_NAME'],
          max: 10,
          connectionTimeoutMillis: 5000,
        });

    global._postgresPool.on('error', (err) => {
      console.error('Unexpected error on idle SQL pool client:', err);
    });
  }
  return global._postgresPool;
};

assertDatabaseConfiguredForProduction();

let db: NodePgDatabase<typeof schema>;
try {
  const pool = createPool();
  if (!pool) {
    throw new Error('PostgreSQL environment variables not configured');
  }
  db = drizzle(pool, { schema });
} catch (error) {
  if (process.env['NODE_ENV'] === 'production') {
    throw error;
  }
  console.warn('[AI Studio] PostgreSQL not connected — using in-memory fallback store (non-production only)');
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

export { db };

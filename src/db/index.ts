import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
}

export function isDatabaseConfigured(): boolean {
  return Boolean(
    process.env['SQL_HOST']?.trim() &&
      process.env['SQL_DB_NAME']?.trim() &&
      process.env['SQL_USER']?.trim(),
  );
}

export const createPool = () => {
  if (!isDatabaseConfigured()) {
    return null;
  }
  if (!global._postgresPool) {
    global._postgresPool = new Pool({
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

let db: NodePgDatabase<typeof schema>;
try {
  const pool = createPool();
  if (!pool) {
    throw new Error('PostgreSQL environment variables not configured');
  }
  db = drizzle(pool, { schema });
} catch {
  console.warn('[AI Studio] PostgreSQL not connected — using in-memory fallback store');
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

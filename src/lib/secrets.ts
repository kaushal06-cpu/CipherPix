import crypto from 'node:crypto';
import { eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { serverSecrets } from '../db/schema.ts';

export type ManagedSecretName = 'CSRF_SECRET' | 'TOTP_ENCRYPTION_KEY';

const MIN_SECRET_LENGTH = 32;
const secretCache = new Map<ManagedSecretName, Buffer>();

export function assertProductionSecretConfig(env: NodeJS.ProcessEnv = process.env): void {
  if (env['NODE_ENV'] !== 'production') {
    return;
  }

  for (const key of ['CSRF_SECRET', 'TOTP_ENCRYPTION_KEY'] as const) {
    const val = env[key];
    if (!val || val.trim().length < MIN_SECRET_LENGTH) {
      throw new Error(
        `Missing or weak required production secret: ${key} must be configured with at least ${MIN_SECRET_LENGTH} characters.`,
      );
    }
  }

  const hasRedis = Boolean(env['REDIS_URL']?.trim());
  const allowPgFallback = env['ALLOW_POSTGRES_RATE_LIMIT'] === 'true';
  if (!hasRedis && !allowPgFallback) {
    throw new Error(
      'Production rate limiting requires REDIS_URL (or explicit ALLOW_POSTGRES_RATE_LIMIT=true for single-region PostgreSQL fallback).',
    );
  }
}

async function loadOrPersistDevSecret(name: ManagedSecretName): Promise<Buffer> {
  const existing = await db
    .select()
    .from(serverSecrets)
    .where(eq(serverSecrets.name, name))
    .limit(1);

  if (existing[0]?.secretHex) {
    return crypto.createHash('sha256').update(existing[0].secretHex).digest();
  }

  const generatedHex = crypto.randomBytes(32).toString('hex');
  await db
    .insert(serverSecrets)
    .values({ name, secretHex: generatedHex })
    .onConflictDoNothing({ target: serverSecrets.name });

  const persisted = await db
    .select()
    .from(serverSecrets)
    .where(eq(serverSecrets.name, name))
    .limit(1);

  if (!persisted[0]?.secretHex) {
    throw new Error(`Failed to persist secret ${name} in PostgreSQL.`);
  }
  return crypto.createHash('sha256').update(persisted[0].secretHex).digest();
}

export async function initializePersistentSecrets(): Promise<void> {
  assertProductionSecretConfig(process.env);

  for (const name of ['CSRF_SECRET', 'TOTP_ENCRYPTION_KEY'] as const) {
    const envVal = process.env[name];
    if (envVal && envVal.trim().length >= 16) {
      secretCache.set(name, crypto.createHash('sha256').update(envVal.trim()).digest());
      continue;
    }

    if (process.env['NODE_ENV'] === 'production') {
      throw new Error(`Required production secret ${name} is not configured.`);
    }

    // Non-production dev/preview: persist once in PostgreSQL so restarts preserve keys
    const durableKey = await loadOrPersistDevSecret(name);
    secretCache.set(name, durableKey);
  }
}

export function getManagedSecret(name: ManagedSecretName): Buffer {
  const cached = secretCache.get(name);
  if (cached) return cached;

  const envVal = process.env[name];
  if (envVal && envVal.trim().length >= 16) {
    const derived = crypto.createHash('sha256').update(envVal.trim()).digest();
    secretCache.set(name, derived);
    return derived;
  }

  throw new Error(
    `Secret ${name} is not initialized. Configure ${name} in environment variables and call initializePersistentSecrets().`,
  );
}

export function setSecretForTesting(name: ManagedSecretName, rawSecret: string): void {
  secretCache.set(name, crypto.createHash('sha256').update(rawSecret).digest());
}

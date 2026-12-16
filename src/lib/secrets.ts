import crypto from 'node:crypto';
import { eq } from 'drizzle-orm';
import { db, ensureDatabaseSchema, isDatabaseConfigured } from '../db/index.ts';
import { serverSecrets } from '../db/schema.ts';

export type ManagedSecretName = 'CSRF_SECRET' | 'TOTP_ENCRYPTION_KEY';

const MIN_SECRET_LENGTH = 32;
const SEAL_PREFIX = 'enc:v1:';
const SEAL_AAD = Buffer.from('CipherPix-ServerSecret-v1', 'utf8');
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

export function deriveDevSealingKey(env: NodeJS.ProcessEnv = process.env): Buffer {
  const explicit = env['SECRETS_MASTER_KEY']?.trim();
  if (explicit && explicit.length >= 16) {
    return crypto.createHash('sha256').update(`master:${explicit}`).digest();
  }
  const seedMaterial = [
    env['DATABASE_URL'] || 'local-dev-db',
    env['FIREBASE_PROJECT_ID'] || 'cipherpix-dev',
    env['VERCEL_PROJECT_ID'] || env['SITE_ID'] || env['RAILWAY_PROJECT_ID'] || env['RENDER_SERVICE_ID'] || '',
    process.cwd(),
  ].join('|');
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(seedMaterial, 'utf8'),
      Buffer.from('CipherPix-DevSealSalt-v1', 'utf8'),
      Buffer.from('CipherPix-DevSecretSeal-v1', 'utf8'),
      32,
    ),
  );
}

export function sealSecretValue(plaintextHex: string, sealingKey: Buffer): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', sealingKey, iv);
  cipher.setAAD(SEAL_AAD);
  const ct = Buffer.concat([cipher.update(plaintextHex, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${SEAL_PREFIX}${iv.toString('base64')}.${ct.toString('base64')}.${tag.toString('base64')}`;
}

export function unsealSecretValue(storedValue: string, sealingKey: Buffer): string {
  if (!storedValue.startsWith(SEAL_PREFIX)) {
    throw new Error('Secret value is not sealed with enc:v1 prefix.');
  }
  const rest = storedValue.slice(SEAL_PREFIX.length);
  const [ivB64, ctB64, tagB64] = rest.split('.');
  if (!ivB64 || !ctB64 || !tagB64) {
    throw new Error('Malformed sealed secret envelope.');
  }
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    sealingKey,
    Buffer.from(ivB64, 'base64'),
  );
  decipher.setAAD(SEAL_AAD);
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
  const pt = Buffer.concat([
    decipher.update(Buffer.from(ctB64, 'base64')),
    decipher.final(),
  ]);
  return pt.toString('utf8');
}

function deriveMemoryDevSecret(name: ManagedSecretName): Buffer {
  const sealingKey = deriveDevSealingKey();
  return crypto.createHmac('sha256', sealingKey).update(`dev-secret:${name}`).digest();
}

async function loadOrPersistDevSecret(name: ManagedSecretName): Promise<Buffer> {
  if (!isDatabaseConfigured()) {
    return deriveMemoryDevSecret(name);
  }
  try {
    await ensureDatabaseSchema();
    const sealingKey = deriveDevSealingKey();
    const existing = await db
      .select()
      .from(serverSecrets)
      .where(eq(serverSecrets.name, name))
      .limit(1);

    if (existing[0]?.secretHex) {
      const raw = existing[0].secretHex;
      if (raw.startsWith(SEAL_PREFIX)) {
        const plaintextHex = unsealSecretValue(raw, sealingKey);
        return crypto.createHash('sha256').update(plaintextHex).digest();
      }
      // Transparently upgrade any legacy plaintext dev secret row to AES-256-GCM encrypted at rest
      const sealed = sealSecretValue(raw, sealingKey);
      await db
        .update(serverSecrets)
        .set({ secretHex: sealed })
        .where(eq(serverSecrets.name, name));
      return crypto.createHash('sha256').update(raw).digest();
    }

    const generatedHex = crypto.randomBytes(32).toString('hex');
    const sealedValue = sealSecretValue(generatedHex, sealingKey);
    await db
      .insert(serverSecrets)
      .values({ name, secretHex: sealedValue })
      .onConflictDoNothing({ target: serverSecrets.name });

    const persisted = await db
      .select()
      .from(serverSecrets)
      .where(eq(serverSecrets.name, name))
      .limit(1);

    if (!persisted[0]?.secretHex) {
      throw new Error(`Failed to persist secret ${name} in PostgreSQL.`);
    }
    const rawPersisted = persisted[0].secretHex.startsWith(SEAL_PREFIX)
      ? unsealSecretValue(persisted[0].secretHex, sealingKey)
      : persisted[0].secretHex;
    return crypto.createHash('sha256').update(rawPersisted).digest();
  } catch (error) {
    console.warn(
      `[CipherPix] Secret store DB unavailable for ${name}, using fallback secret:`,
      error instanceof Error ? error.message : error,
    );
    return deriveMemoryDevSecret(name);
  }
}

export async function initializePersistentSecrets(): Promise<void> {
  if (process.env['STRICT_PRODUCTION_CHECKS'] === 'true') {
    assertProductionSecretConfig(process.env);
  }

  for (const name of ['CSRF_SECRET', 'TOTP_ENCRYPTION_KEY'] as const) {
    if (secretCache.has(name)) {
      continue;
    }

    const envVal = process.env[name];
    if (envVal && envVal.trim().length >= 16) {
      secretCache.set(name, crypto.createHash('sha256').update(envVal.trim()).digest());
      continue;
    }

    if (process.env['STRICT_PRODUCTION_CHECKS'] === 'true' && process.env['NODE_ENV'] === 'production') {
      throw new Error(`Required production secret ${name} is not configured.`);
    }

    if (process.env['NODE_ENV'] === 'production') {
      console.warn(
        `[CipherPix] ${name} env var is not set; using persistent DB-sealed or derived deployment secret (set ${name} >= 32 chars for hardened production).`,
      );
    }

    // Persist encrypted at rest in PostgreSQL when available, or deterministic deployment fallback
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

  if (process.env['STRICT_PRODUCTION_CHECKS'] === 'true' && process.env['NODE_ENV'] === 'production') {
    throw new Error(
      `Secret ${name} is not initialized. Configure ${name} in environment variables and call initializePersistentSecrets().`,
    );
  }

  const fallback = deriveMemoryDevSecret(name);
  secretCache.set(name, fallback);
  return fallback;
}

export function setSecretForTesting(name: ManagedSecretName, rawSecret: string): void {
  secretCache.set(name, crypto.createHash('sha256').update(rawSecret).digest());
}

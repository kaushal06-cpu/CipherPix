import crypto from 'node:crypto';
import { and, desc, eq, gt, isNull, lt, ne, or, sql } from 'drizzle-orm';
import { isValidUsername } from '../lib/keyVerify.ts';
import { recordMetric } from '../lib/monitoring.ts';
import { getMediaObjectStore, type MediaObjectStore } from '../lib/objectStorage.ts';
import { dispatchSafeWebhook } from '../lib/webhook.ts';
import { db, ensureDatabaseSchema, isDatabaseConfigured } from './index.ts';
import { auditLogs, contacts, drops, notifications, users } from './schema.ts';

type UserRow = typeof users.$inferSelect;
type ContactRow = typeof contacts.$inferSelect;
type DropRow = typeof drops.$inferSelect;
type NotificationRow = typeof notifications.$inferSelect;

const memState = {
  nextUserId: 1,
  nextContactId: 1,
  nextNotifId: 1,
  nextAuditId: 1,
  usersByUid: new Map<string, UserRow>(),
  contacts: [] as ContactRow[],
  drops: new Map<string, DropRow>(),
  notifications: [] as NotificationRow[],
  auditLogs: [] as Array<{
    id: number;
    userId: number | null;
    dropId: string | null;
    event: string;
    createdAt: Date;
  }>,
};

function findMemUserById(userId: number): UserRow | undefined {
  for (const u of memState.usersByUid.values()) {
    if (u.id === userId) return u;
  }
  return undefined;
}

async function purgeExpiredMemDrops(store: MediaObjectStore): Promise<void> {
  const now = Date.now();
  for (const [id, d] of memState.drops.entries()) {
    if (d.expiresAt.getTime() <= now) {
      memState.drops.delete(id);
      await store.deleteObject(d.imageStorageKey).catch(() => {});
    }
  }
}

export async function checkDatabaseReady(): Promise<boolean> {
  if (!isDatabaseConfigured()) {
    return false;
  }
  try {
    await ensureDatabaseSchema();
    await db.execute(sql`SELECT 1`);
    return true;
  } catch {
    return false;
  }
}

function deriveDefaultUsername(email: string, uid: string): string {
  const localPart = email.split('@')[0] || 'cipher';
  const clean = localPart
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '')
    .slice(0, 18);
  const suffix = uid.slice(0, 4).toLowerCase().replace(/[^a-z0-9]/g, '0');
  return `${clean || 'user'}_${suffix}`;
}

export async function getOrCreateUser(params: {
  uid: string;
  email: string;
  emailVerified: boolean;
  displayName?: string | null;
}) {
  if (!isDatabaseConfigured()) {
    const existing = memState.usersByUid.get(params.uid);
    const now = new Date();
    if (existing) {
      existing.email = params.email;
      existing.emailVerified = params.emailVerified;
      existing.displayName = params.displayName ?? existing.displayName;
      existing.updatedAt = now;
      return existing;
    }
    const created: UserRow = {
      id: memState.nextUserId++,
      uid: params.uid,
      email: params.email,
      username: deriveDefaultUsername(params.email, params.uid),
      displayName: params.displayName ?? null,
      emailVerified: params.emailVerified,
      publicKeySpki: null,
      keyFingerprint: null,
      totpEnabled: false,
      totpSecretEnc: null,
      notifyOnReceive: true,
      createdAt: now,
      updatedAt: now,
    };
    memState.usersByUid.set(params.uid, created);
    return created;
  }

  try {
    await ensureDatabaseSchema();
    const existing = await db
      .select()
      .from(users)
      .where(eq(users.uid, params.uid))
      .limit(1);

    if (existing.length > 0) {
      const updated = await db
        .update(users)
        .set({
          email: params.email,
          emailVerified: params.emailVerified,
          displayName: params.displayName ?? existing[0].displayName,
          updatedAt: new Date(),
        })
        .where(eq(users.uid, params.uid))
        .returning();
      return updated[0];
    }

    const baseUsername = deriveDefaultUsername(params.email, params.uid);
    const inserted = await db
      .insert(users)
      .values({
        uid: params.uid,
        email: params.email,
        username: baseUsername,
        displayName: params.displayName ?? null,
        emailVerified: params.emailVerified,
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email: params.email,
          emailVerified: params.emailVerified,
          updatedAt: new Date(),
        },
      })
      .returning();
    return inserted[0];
  } catch (error) {
    console.error('Database user upsert failed:', error);
    throw new Error('Failed to load user profile.', { cause: error });
  }
}

export async function updateUserProfile(
  userId: number,
  updates: {
    username?: string;
    displayName?: string;
    notifyOnReceive?: boolean;
  },
) {
  if (!isDatabaseConfigured()) {
    const user = findMemUserById(userId);
    if (!user) throw new Error('User not found.');
    if (updates.username !== undefined) {
      const normalized = updates.username.trim().toLowerCase();
      if (!isValidUsername(normalized)) {
        throw new Error(
          'Username must be 3–32 characters using lowercase letters, digits, dots, underscores, or hyphens.',
        );
      }
      for (const other of memState.usersByUid.values()) {
        if (other.id !== userId && other.username === normalized) {
          throw new Error('Could not update profile (username may already be taken).');
        }
      }
      user.username = normalized;
    }
    if (updates.displayName !== undefined) {
      user.displayName = updates.displayName.trim().slice(0, 64);
    }
    if (updates.notifyOnReceive !== undefined) {
      user.notifyOnReceive = updates.notifyOnReceive;
    }
    user.updatedAt = new Date();
    return user;
  }

  try {
    const patch: Partial<typeof users.$inferInsert> = {
      updatedAt: new Date(),
    };
    if (updates.username !== undefined) {
      const normalized = updates.username.trim().toLowerCase();
      if (!isValidUsername(normalized)) {
        throw new Error(
          'Username must be 3–32 characters using lowercase letters, digits, dots, underscores, or hyphens.',
        );
      }
      patch.username = normalized;
    }
    if (updates.displayName !== undefined) {
      patch.displayName = updates.displayName.trim().slice(0, 64);
    }
    if (updates.notifyOnReceive !== undefined) {
      patch.notifyOnReceive = updates.notifyOnReceive;
    }

    const rows = await db.update(users).set(patch).where(eq(users.id, userId)).returning();
    return rows[0];
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('Username must be')) {
      throw error;
    }
    console.error('Database profile update failed:', error);
    throw new Error('Could not update profile (username may already be taken).', {
      cause: error,
    });
  }
}

export async function updateUserPublicKey(
  userId: number,
  publicKeySpki: string,
  keyFingerprint: string,
) {
  if (!isDatabaseConfigured()) {
    const user = findMemUserById(userId);
    if (!user) throw new Error('User not found.');
    user.publicKeySpki = publicKeySpki;
    user.keyFingerprint = keyFingerprint;
    user.updatedAt = new Date();
    memState.auditLogs.unshift({
      id: memState.nextAuditId++,
      userId,
      dropId: null,
      event: 'key_rotated',
      createdAt: new Date(),
    });
    return user;
  }

  try {
    const rows = await db
      .update(users)
      .set({
        publicKeySpki,
        keyFingerprint,
        updatedAt: new Date(),
      })
      .where(eq(users.id, userId))
      .returning();

    await db.insert(auditLogs).values({
      userId,
      event: 'key_rotated',
    });
    return rows[0];
  } catch (error) {
    console.error('Public key update failed:', error);
    throw new Error('Failed to publish public key.', { cause: error });
  }
}

export async function setUserTotp(
  userId: number,
  totpEnabled: boolean,
  totpSecretEnc: string | null,
) {
  if (!isDatabaseConfigured()) {
    const user = findMemUserById(userId);
    if (!user) throw new Error('User not found.');
    user.totpEnabled = totpEnabled;
    user.totpSecretEnc = totpSecretEnc;
    user.updatedAt = new Date();
    memState.auditLogs.unshift({
      id: memState.nextAuditId++,
      userId,
      dropId: null,
      event: totpEnabled ? 'totp_enabled' : 'totp_disabled',
      createdAt: new Date(),
    });
    return user;
  }

  try {
    const rows = await db
      .update(users)
      .set({
        totpEnabled,
        totpSecretEnc,
        updatedAt: new Date(),
      })
      .where(eq(users.id, userId))
      .returning();

    await db.insert(auditLogs).values({
      userId,
      event: totpEnabled ? 'totp_enabled' : 'totp_disabled',
    });
    return rows[0];
  } catch (error) {
    console.error('TOTP update failed:', error);
    throw new Error('Failed to update 2FA settings.', { cause: error });
  }
}

export async function lookupRecipient(handleOrEmail: string) {
  if (!isDatabaseConfigured()) {
    const query = handleOrEmail.trim().toLowerCase();
    if (!query) return null;
    for (const u of memState.usersByUid.values()) {
      if (u.username === query || u.email.toLowerCase() === query) {
        return {
          id: u.id,
          username: u.username,
          displayName: u.displayName,
          emailVerified: u.emailVerified,
          publicKeySpki: u.publicKeySpki,
          keyFingerprint: u.keyFingerprint,
        };
      }
    }
    return null;
  }

  try {
    const query = handleOrEmail.trim().toLowerCase();
    if (!query) return null;
    const rows = await db
      .select({
        id: users.id,
        username: users.username,
        displayName: users.displayName,
        emailVerified: users.emailVerified,
        publicKeySpki: users.publicKeySpki,
        keyFingerprint: users.keyFingerprint,
      })
      .from(users)
      .where(or(eq(users.username, query), eq(users.email, query)))
      .limit(1);
    return rows[0] ?? null;
  } catch (error) {
    console.error('Recipient lookup failed:', error);
    throw new Error('Recipient lookup failed.', { cause: error });
  }
}

export async function listContacts(ownerUserId: number) {
  if (!isDatabaseConfigured()) {
    return memState.contacts
      .filter((c) => c.ownerUserId === ownerUserId)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }

  try {
    return await db
      .select()
      .from(contacts)
      .where(eq(contacts.ownerUserId, ownerUserId))
      .orderBy(desc(contacts.createdAt));
  } catch (error) {
    console.error('Contacts fetch failed:', error);
    throw new Error('Failed to load contacts.', { cause: error });
  }
}

export async function addContact(params: {
  ownerUserId: number;
  contactUserId?: number | null;
  label: string;
  handleOrEmail: string;
  publicKeySpki: string;
  keyFingerprint: string;
  verified?: boolean;
}) {
  if (!isDatabaseConfigured()) {
    const now = new Date();
    const created: ContactRow = {
      id: memState.nextContactId++,
      ownerUserId: params.ownerUserId,
      contactUserId: params.contactUserId ?? null,
      label: params.label.trim().slice(0, 64),
      handleOrEmail: params.handleOrEmail.trim().toLowerCase().slice(0, 128),
      publicKeySpki: params.publicKeySpki.trim(),
      keyFingerprint: params.keyFingerprint.trim(),
      verified: Boolean(params.verified),
      verifiedAt: params.verified ? now : null,
      createdAt: now,
    };
    memState.contacts.unshift(created);
    return created;
  }

  try {
    const rows = await db
      .insert(contacts)
      .values({
        ownerUserId: params.ownerUserId,
        contactUserId: params.contactUserId ?? null,
        label: params.label.trim().slice(0, 64),
        handleOrEmail: params.handleOrEmail.trim().toLowerCase().slice(0, 128),
        publicKeySpki: params.publicKeySpki.trim(),
        keyFingerprint: params.keyFingerprint.trim(),
        verified: Boolean(params.verified),
        verifiedAt: params.verified ? new Date() : null,
      })
      .returning();
    return rows[0];
  } catch (error) {
    console.error('Add contact failed:', error);
    throw new Error('Failed to save contact.', { cause: error });
  }
}

export async function verifyContact(ownerUserId: number, contactId: number, verified: boolean) {
  if (!isDatabaseConfigured()) {
    const found = memState.contacts.find(
      (c) => c.id === contactId && c.ownerUserId === ownerUserId,
    );
    if (!found) return null;
    found.verified = verified;
    found.verifiedAt = verified ? new Date() : null;
    if (verified) {
      memState.auditLogs.unshift({
        id: memState.nextAuditId++,
        userId: ownerUserId,
        dropId: null,
        event: 'contact_verified',
        createdAt: new Date(),
      });
    }
    return found;
  }

  try {
    const rows = await db
      .update(contacts)
      .set({
        verified,
        verifiedAt: verified ? new Date() : null,
      })
      .where(and(eq(contacts.id, contactId), eq(contacts.ownerUserId, ownerUserId)))
      .returning();

    if (rows[0] && verified) {
      await db.insert(auditLogs).values({
        userId: ownerUserId,
        event: 'contact_verified',
      });
    }
    return (rows[0] as (typeof rows)[number] | undefined) ?? null;
  } catch (error) {
    console.error('Verify contact failed:', error);
    throw new Error('Failed to verify contact.', { cause: error });
  }
}

export async function deleteContact(ownerUserId: number, contactId: number) {
  if (!isDatabaseConfigured()) {
    const idx = memState.contacts.findIndex(
      (c) => c.id === contactId && c.ownerUserId === ownerUserId,
    );
    if (idx === -1) return null;
    return memState.contacts.splice(idx, 1)[0];
  }

  try {
    const deleted = await db
      .delete(contacts)
      .where(and(eq(contacts.id, contactId), eq(contacts.ownerUserId, ownerUserId)))
      .returning();
    return (deleted[0] as (typeof deleted)[number] | undefined) ?? null;
  } catch (error) {
    console.error('Delete contact failed:', error);
    throw new Error('Failed to delete contact.', { cause: error });
  }
}

async function dispatchMetadataWebhook(dropId: string, recipientUserId: number) {
  const webhookUrl = process.env['NOTIFICATION_WEBHOOK_URL'];
  if (!webhookUrl) return;
  await dispatchSafeWebhook(webhookUrl, {
    event: 'new_encrypted_image',
    dropId,
    recipientUserId,
    timestamp: new Date().toISOString(),
  });
}

function contentTypeForExt(ext: 'png' | 'wav' | 'mp4' | 'webm'): string {
  if (ext === 'wav') return 'audio/wav';
  if (ext === 'mp4') return 'video/mp4';
  if (ext === 'webm') return 'video/webm';
  return 'image/png';
}

export async function purgeExpiredDrops(store: MediaObjectStore = getMediaObjectStore()) {
  if (!isDatabaseConfigured()) {
    await purgeExpiredMemDrops(store);
    return;
  }
  try {
    const now = new Date();
    const deleted = await db
      .delete(drops)
      .where(lt(drops.expiresAt, now))
      .returning({ imageStorageKey: drops.imageStorageKey });
    for (const row of deleted) {
      await store.deleteObject(row.imageStorageKey).catch(() => {});
    }
  } catch (error) {
    console.error('Expired drop cleanup failed:', error);
  }
}

export type DropContainerType = 'image' | 'audio' | 'video';

function inferContainerTypeFromKey(storageKey: string | null | undefined): DropContainerType {
  if (!storageKey) return 'image';
  if (storageKey.endsWith('.wav')) return 'audio';
  if (storageKey.endsWith('.mp4') || storageKey.endsWith('.webm')) return 'video';
  return 'image';
}

export async function createDrop(
  params: {
    senderUserId: number | null;
    recipientUserId: number | null;
    mode: 'receiver_key' | 'passphrase' | 'link_fragment';
    containerType?: DropContainerType;
    fileExt?: 'png' | 'wav' | 'mp4' | 'webm';
    disguised: boolean;
    hasAttachment: boolean;
    encryptedImageBase64: string;
    receiptSha256?: string | null;
    burnAfterReading: boolean;
    maxAttempts: number;
    expiresInHours: number;
  },
  store: MediaObjectStore = getMediaObjectStore(),
) {
  const dropId = crypto.randomBytes(16).toString('base64url');
  const rawBuf = Buffer.from(params.encryptedImageBase64, 'base64');
  const imageSha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');
  const now = new Date();
  const expiresAt = new Date(Date.now() + params.expiresInHours * 3600 * 1000);
  const ext =
    params.fileExt ??
    (params.containerType === 'audio'
      ? 'wav'
      : params.containerType === 'video'
        ? 'webm'
        : 'png');
  const imageStorageKey = `cipherpix/drops/${dropId}.${ext}`;

  await store.putObject(imageStorageKey, rawBuf, contentTypeForExt(ext));

  if (!isDatabaseConfigured()) {
    const created: DropRow = {
      id: dropId,
      senderUserId: params.senderUserId,
      recipientUserId: params.recipientUserId,
      mode: params.mode,
      disguised: params.disguised,
      hasAttachment: params.hasAttachment,
      imageStorageKey,
      imageSha256,
      receiptSha256: params.receiptSha256 ?? null,
      byteSize: rawBuf.byteLength,
      burnAfterReading: params.burnAfterReading,
      maxAttempts: Math.max(1, Math.min(20, params.maxAttempts)),
      attemptsUsed: 0,
      status: 'unread',
      expiresAt,
      decryptedAt: null,
      createdAt: now,
    };
    memState.drops.set(dropId, created);
    recordMetric('dropsCreated');
    memState.auditLogs.unshift({
      id: memState.nextAuditId++,
      userId: params.senderUserId,
      dropId,
      event: 'drop_created',
      createdAt: now,
    });
    if (params.recipientUserId) {
      const recipient = findMemUserById(params.recipientUserId);
      if (recipient?.notifyOnReceive) {
        memState.notifications.unshift({
          id: memState.nextNotifId++,
          userId: params.recipientUserId,
          dropId,
          kind: 'new_encrypted_image',
          read: false,
          createdAt: now,
        });
        void dispatchMetadataWebhook(dropId, params.recipientUserId);
      }
    }
    return created;
  }

  try {
    await ensureDatabaseSchema();
    const inserted = await db
      .insert(drops)
      .values({
        id: dropId,
        senderUserId: params.senderUserId,
        recipientUserId: params.recipientUserId,
        mode: params.mode,
        disguised: params.disguised,
        hasAttachment: params.hasAttachment,
        imageStorageKey,
        imageSha256,
        receiptSha256: params.receiptSha256 ?? null,
        byteSize: rawBuf.byteLength,
        burnAfterReading: params.burnAfterReading,
        maxAttempts: Math.max(1, Math.min(20, params.maxAttempts)),
        attemptsUsed: 0,
        status: 'unread',
        expiresAt,
      })
      .returning();

    recordMetric('dropsCreated');
    await db.insert(auditLogs).values({
      userId: params.senderUserId,
      dropId,
      event: 'drop_created',
    });

    if (params.recipientUserId) {
      const recipientRow = await db
        .select({ notifyOnReceive: users.notifyOnReceive })
        .from(users)
        .where(eq(users.id, params.recipientUserId))
        .limit(1);

      if (recipientRow[0]?.notifyOnReceive) {
        await db.insert(notifications).values({
          userId: params.recipientUserId,
          dropId,
          kind: 'new_encrypted_image',
        });
        void dispatchMetadataWebhook(dropId, params.recipientUserId);
      }
    }

    return inserted[0];
  } catch (error) {
    await store.deleteObject(imageStorageKey).catch(() => {});
    console.error('Create drop failed:', error);
    throw new Error('Failed to store encrypted container.', { cause: error });
  }
}

export async function listInboxDrops(recipientUserId: number) {
  if (!isDatabaseConfigured()) {
    await purgeExpiredMemDrops(getMediaObjectStore());
    return [...memState.drops.values()]
      .filter((d) => d.recipientUserId === recipientUserId)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
      .map((d) => ({
        id: d.id,
        mode: d.mode,
        disguised: d.disguised,
        hasAttachment: d.hasAttachment,
        byteSize: d.byteSize,
        burnAfterReading: d.burnAfterReading,
        maxAttempts: d.maxAttempts,
        attemptsUsed: d.attemptsUsed,
        status: d.status,
        expiresAt: d.expiresAt,
        decryptedAt: d.decryptedAt,
        createdAt: d.createdAt,
        senderUsername: d.senderUserId ? (findMemUserById(d.senderUserId)?.username ?? null) : null,
        containerType: inferContainerTypeFromKey(d.imageStorageKey),
      }));
  }

  try {
    await purgeExpiredDrops();
    const rows = await db
      .select({
        id: drops.id,
        mode: drops.mode,
        disguised: drops.disguised,
        hasAttachment: drops.hasAttachment,
        imageStorageKey: drops.imageStorageKey,
        byteSize: drops.byteSize,
        burnAfterReading: drops.burnAfterReading,
        maxAttempts: drops.maxAttempts,
        attemptsUsed: drops.attemptsUsed,
        status: drops.status,
        expiresAt: drops.expiresAt,
        decryptedAt: drops.decryptedAt,
        createdAt: drops.createdAt,
        senderUsername: users.username,
      })
      .from(drops)
      .leftJoin(users, eq(drops.senderUserId, users.id))
      .where(eq(drops.recipientUserId, recipientUserId))
      .orderBy(desc(drops.createdAt));

    return rows.map(({ imageStorageKey, ...rest }) => ({
      ...rest,
      containerType: inferContainerTypeFromKey(imageStorageKey),
    }));
  } catch (error) {
    console.error('Inbox fetch failed:', error);
    throw new Error('Failed to load inbox.', { cause: error });
  }
}

export async function getDropForDecrypt(
  dropId: string,
  requesterUserId?: number,
  store: MediaObjectStore = getMediaObjectStore(),
) {
  if (!isDatabaseConfigured()) {
    await purgeExpiredMemDrops(store);
    const drop = memState.drops.get(dropId);
    if (!drop) return { status: 'not_found' as const };
    if (drop.status === 'burned') {
      return { status: 'burned' as const };
    }
    if (drop.expiresAt.getTime() <= Date.now()) {
      memState.drops.delete(dropId);
      await store.deleteObject(drop.imageStorageKey).catch(() => {});
      return { status: 'expired' as const };
    }
    if (drop.attemptsUsed >= drop.maxAttempts) {
      return { status: 'burned' as const };
    }
    if (drop.recipientUserId !== null && drop.recipientUserId !== requesterUserId) {
      return { status: 'forbidden' as const };
    }
    const rawMedia = await store.getObject(drop.imageStorageKey);
    if (!rawMedia) {
      return { status: 'burned' as const };
    }
    memState.auditLogs.unshift({
      id: memState.nextAuditId++,
      userId: requesterUserId ?? null,
      dropId,
      event: 'drop_fetched',
      createdAt: new Date(),
    });
    return {
      status: 'ok' as const,
      drop: {
        id: drop.id,
        mode: drop.mode,
        containerType: inferContainerTypeFromKey(drop.imageStorageKey),
        disguised: drop.disguised,
        hasAttachment: drop.hasAttachment,
        encryptedImageBase64: rawMedia.toString('base64'),
        imageSha256: drop.imageSha256,
        byteSize: drop.byteSize,
        burnAfterReading: drop.burnAfterReading,
        maxAttempts: drop.maxAttempts,
        attemptsUsed: drop.attemptsUsed,
        dropStatus: drop.status,
        expiresAt: drop.expiresAt,
        createdAt: drop.createdAt,
      },
    };
  }

  try {
    await ensureDatabaseSchema();
    await purgeExpiredDrops(store);
    const rows = await db.select().from(drops).where(eq(drops.id, dropId)).limit(1);
    const drop = rows[0];
    if (!drop) return { status: 'not_found' as const };
    if (drop.status === 'burned') {
      return { status: 'burned' as const };
    }
    if (drop.expiresAt.getTime() <= Date.now()) {
      await db.delete(drops).where(eq(drops.id, dropId));
      await store.deleteObject(drop.imageStorageKey).catch(() => {});
      return { status: 'expired' as const };
    }
    if (drop.attemptsUsed >= drop.maxAttempts) {
      return { status: 'burned' as const };
    }
    if (drop.recipientUserId !== null && drop.recipientUserId !== requesterUserId) {
      return { status: 'forbidden' as const };
    }

    const rawMedia = await store.getObject(drop.imageStorageKey);
    if (!rawMedia) {
      return { status: 'burned' as const };
    }

    await db.insert(auditLogs).values({
      userId: requesterUserId ?? null,
      dropId,
      event: 'drop_fetched',
    });

    return {
      status: 'ok' as const,
      drop: {
        id: drop.id,
        mode: drop.mode,
        containerType: inferContainerTypeFromKey(drop.imageStorageKey),
        disguised: drop.disguised,
        hasAttachment: drop.hasAttachment,
        encryptedImageBase64: rawMedia.toString('base64'),
        imageSha256: drop.imageSha256,
        byteSize: drop.byteSize,
        burnAfterReading: drop.burnAfterReading,
        maxAttempts: drop.maxAttempts,
        attemptsUsed: drop.attemptsUsed,
        dropStatus: drop.status,
        expiresAt: drop.expiresAt,
        createdAt: drop.createdAt,
      },
    };
  } catch (error) {
    console.error('Fetch drop failed:', error);
    throw new Error('Failed to retrieve encrypted container.', { cause: error });
  }
}

export async function recordDropAttempt(
  params: {
    dropId: string;
    receiptToken?: string;
    expectedAttemptsUsed?: number;
    requesterUserId?: number;
  },
  store: MediaObjectStore = getMediaObjectStore(),
): Promise<
  | { status: 'ok'; row: typeof drops.$inferSelect }
  | { status: 'forbidden' | 'invalid_proof' | 'not_found' }
> {
  if (!isDatabaseConfigured()) {
    const now = new Date();
    const { dropId, receiptToken, expectedAttemptsUsed, requesterUserId } = params;
    const drop = memState.drops.get(dropId);
    if (
      !drop ||
      drop.status === 'burned' ||
      drop.expiresAt.getTime() <= now.getTime() ||
      drop.attemptsUsed >= drop.maxAttempts
    ) {
      return { status: receiptToken ? 'invalid_proof' : 'not_found' };
    }

    if (typeof receiptToken === 'string' && receiptToken.trim().length > 0) {
      const providedSha256 = crypto
        .createHash('sha256')
        .update(receiptToken.trim(), 'utf8')
        .digest('hex');
      const owns =
        requesterUserId !== undefined
          ? drop.recipientUserId === null || drop.recipientUserId === requesterUserId
          : drop.recipientUserId === null;
      if (!owns || drop.receiptSha256 !== providedSha256) {
        return { status: 'invalid_proof' };
      }
      drop.attemptsUsed += 1;
      drop.status = drop.burnAfterReading ? 'burned' : 'decrypted';
      drop.decryptedAt = now;
      if (drop.burnAfterReading) {
        await store.deleteObject(drop.imageStorageKey).catch(() => {});
        recordMetric('dropsBurned');
      }
      memState.auditLogs.unshift({
        id: memState.nextAuditId++,
        userId: requesterUserId ?? null,
        dropId,
        event: drop.status === 'burned' ? 'drop_burned' : 'drop_decrypted',
        createdAt: now,
      });
      return { status: 'ok', row: drop };
    }

    if (requesterUserId === undefined || expectedAttemptsUsed === undefined) {
      return { status: 'forbidden' };
    }
    if (drop.recipientUserId !== requesterUserId) {
      return { status: 'forbidden' };
    }
    if (drop.attemptsUsed !== expectedAttemptsUsed) {
      return { status: 'not_found' };
    }
    drop.attemptsUsed += 1;
    if (drop.attemptsUsed >= drop.maxAttempts) {
      drop.status = 'burned';
      await store.deleteObject(drop.imageStorageKey).catch(() => {});
      recordMetric('dropsBurned');
    }
    memState.auditLogs.unshift({
      id: memState.nextAuditId++,
      userId: requesterUserId,
      dropId,
      event: drop.status === 'burned' ? 'drop_burned' : 'drop_decrypt_failed_attempt',
      createdAt: now,
    });
    return { status: 'ok', row: drop };
  }

  try {
    const now = new Date();
    const { dropId, receiptToken, expectedAttemptsUsed, requesterUserId } = params;

    // 1. Cryptographic proof-of-decryption path (server never trusts a client 'success' boolean)
    if (typeof receiptToken === 'string' && receiptToken.trim().length > 0) {
      const providedSha256 = crypto
        .createHash('sha256')
        .update(receiptToken.trim(), 'utf8')
        .digest('hex');

      const ownershipCond =
        requesterUserId !== undefined
          ? or(isNull(drops.recipientUserId), eq(drops.recipientUserId, requesterUserId))
          : isNull(drops.recipientUserId);

      const updated = await db
        .update(drops)
        .set({
          attemptsUsed: sql`${drops.attemptsUsed} + 1`,
          status: sql`CASE WHEN ${drops.burnAfterReading} THEN 'burned' ELSE 'decrypted' END`,
          decryptedAt: now,
        })
        .where(
          and(
            eq(drops.id, dropId),
            ownershipCond,
            eq(drops.receiptSha256, providedSha256),
            ne(drops.status, 'burned'),
            gt(drops.expiresAt, now),
            lt(drops.attemptsUsed, drops.maxAttempts),
          ),
        )
        .returning();

      const row = updated[0];
      if (!row) {
        return { status: 'invalid_proof' };
      }

      if (row.status === 'burned') {
        await store.deleteObject(row.imageStorageKey).catch(() => {});
        recordMetric('dropsBurned');
      }
      await db.insert(auditLogs).values({
        userId: requesterUserId ?? null,
        dropId,
        event: row.status === 'burned' ? 'drop_burned' : 'drop_decrypted',
      });

      return { status: 'ok', row };
    }

    // 2. Failed attempt path: NEVER allowed for anonymous/link-mode drops
    if (requesterUserId === undefined || expectedAttemptsUsed === undefined) {
      return { status: 'forbidden' };
    }

    const updated = await db
      .update(drops)
      .set({
        attemptsUsed: sql`${drops.attemptsUsed} + 1`,
        status: sql`CASE WHEN ${drops.attemptsUsed} + 1 >= ${drops.maxAttempts} THEN 'burned' ELSE ${drops.status} END`,
      })
      .where(
        and(
          eq(drops.id, dropId),
          eq(drops.recipientUserId, requesterUserId),
          eq(drops.attemptsUsed, expectedAttemptsUsed),
          ne(drops.status, 'burned'),
          gt(drops.expiresAt, now),
          lt(drops.attemptsUsed, drops.maxAttempts),
        ),
      )
      .returning();

    const row = updated[0];
    if (!row) {
      return { status: 'not_found' };
    }

    if (row.status === 'burned') {
      await store.deleteObject(row.imageStorageKey).catch(() => {});
      recordMetric('dropsBurned');
    }
    await db.insert(auditLogs).values({
      userId: requesterUserId,
      dropId,
      event: row.status === 'burned' ? 'drop_burned' : 'drop_decrypt_failed_attempt',
    });

    return { status: 'ok', row };
  } catch (error) {
    console.error('Record drop attempt failed:', error);
    throw new Error('Failed to update drop status.', { cause: error });
  }
}

export async function deleteDropById(
  dropId: string,
  requesterUserId: number,
  store: MediaObjectStore = getMediaObjectStore(),
) {
  if (!isDatabaseConfigured()) {
    const drop = memState.drops.get(dropId);
    if (!drop || (drop.recipientUserId !== requesterUserId && drop.senderUserId !== requesterUserId)) {
      return null;
    }
    memState.drops.delete(dropId);
    await store.deleteObject(drop.imageStorageKey).catch(() => {});
    memState.auditLogs.unshift({
      id: memState.nextAuditId++,
      userId: requesterUserId,
      dropId,
      event: 'drop_deleted',
      createdAt: new Date(),
    });
    return drop;
  }

  try {
    const deleted = await db
      .delete(drops)
      .where(
        and(
          eq(drops.id, dropId),
          or(
            eq(drops.recipientUserId, requesterUserId),
            eq(drops.senderUserId, requesterUserId),
          ),
        ),
      )
      .returning();

    if (deleted[0]) {
      await store.deleteObject(deleted[0].imageStorageKey).catch(() => {});
      await db.insert(auditLogs).values({
        userId: requesterUserId,
        dropId,
        event: 'drop_deleted',
      });
    }
    return (deleted[0] as (typeof deleted)[number] | undefined) ?? null;
  } catch (error) {
    console.error('Delete drop failed:', error);
    throw new Error('Failed to delete encrypted image.', { cause: error });
  }
}

export async function listNotifications(userId: number) {
  if (!isDatabaseConfigured()) {
    return memState.notifications
      .filter((n) => n.userId === userId)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
      .slice(0, 30);
  }

  try {
    return await db
      .select()
      .from(notifications)
      .where(eq(notifications.userId, userId))
      .orderBy(desc(notifications.createdAt))
      .limit(30);
  } catch (error) {
    console.error('Notifications fetch failed:', error);
    throw new Error('Failed to load notifications.', { cause: error });
  }
}

export async function markAllNotificationsRead(userId: number) {
  if (!isDatabaseConfigured()) {
    for (const n of memState.notifications) {
      if (n.userId === userId) n.read = true;
    }
    return;
  }

  try {
    await db
      .update(notifications)
      .set({ read: true })
      .where(eq(notifications.userId, userId));
  } catch (error) {
    console.error('Mark notifications read failed:', error);
    throw new Error('Failed to update notifications.', { cause: error });
  }
}

export async function listAuditLogs(userId: number) {
  if (!isDatabaseConfigured()) {
    return memState.auditLogs
      .filter((a) => a.userId === userId)
      .slice(0, 50)
      .map(({ id, dropId, event, createdAt }) => ({ id, dropId, event, createdAt }));
  }

  try {
    return await db
      .select({
        id: auditLogs.id,
        dropId: auditLogs.dropId,
        event: auditLogs.event,
        createdAt: auditLogs.createdAt,
      })
      .from(auditLogs)
      .where(eq(auditLogs.userId, userId))
      .orderBy(desc(auditLogs.createdAt))
      .limit(50);
  } catch (error) {
    console.error('Audit logs fetch failed:', error);
    throw new Error('Failed to load audit log.', { cause: error });
  }
}

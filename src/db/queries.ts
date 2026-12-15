import crypto from 'node:crypto';
import { and, desc, eq, gt, isNull, lt, ne, or, sql } from 'drizzle-orm';
import { isValidUsername } from '../lib/keyVerify.ts';
import { recordMetric } from '../lib/monitoring.ts';
import { dispatchSafeWebhook } from '../lib/webhook.ts';
import { db } from './index.ts';
import { auditLogs, contacts, drops, notifications, users } from './schema.ts';

export async function checkDatabaseReady(): Promise<boolean> {
  try {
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
  try {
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

export async function purgeExpiredDrops() {
  try {
    const now = new Date();
    await db
      .delete(drops)
      .where(lt(drops.expiresAt, now));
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

export async function createDrop(params: {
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
}) {
  try {
    const dropId = crypto.randomBytes(16).toString('base64url');
    const rawBuf = Buffer.from(params.encryptedImageBase64, 'base64');
    const imageSha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');
    const expiresAt = new Date(Date.now() + params.expiresInHours * 3600 * 1000);
    const ext =
      params.fileExt ??
      (params.containerType === 'audio'
        ? 'wav'
        : params.containerType === 'video'
          ? 'webm'
          : 'png');
    const imageStorageKey = `cipherpix/drops/${dropId}.${ext}`;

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
        encryptedImageBase64: params.encryptedImageBase64,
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
    console.error('Create drop failed:', error);
    throw new Error('Failed to store encrypted container.', { cause: error });
  }
}

export async function listInboxDrops(recipientUserId: number) {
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

export async function getDropForDecrypt(dropId: string, requesterUserId?: number) {
  try {
    await purgeExpiredDrops();
    const rows = await db.select().from(drops).where(eq(drops.id, dropId)).limit(1);
    const drop = rows[0];
    if (!drop) return { status: 'not_found' as const };
    if (drop.status === 'burned' || !drop.encryptedImageBase64) {
      return { status: 'burned' as const };
    }
    if (drop.expiresAt.getTime() <= Date.now()) {
      await db.delete(drops).where(eq(drops.id, dropId));
      return { status: 'expired' as const };
    }
    if (drop.attemptsUsed >= drop.maxAttempts) {
      return { status: 'burned' as const };
    }
    if (drop.recipientUserId !== null && drop.recipientUserId !== requesterUserId) {
      return { status: 'forbidden' as const };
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
        encryptedImageBase64: drop.encryptedImageBase64,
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

export async function recordDropAttempt(params: {
  dropId: string;
  receiptToken?: string;
  expectedAttemptsUsed?: number;
  requesterUserId?: number;
}): Promise<
  | { status: 'ok'; row: typeof drops.$inferSelect }
  | { status: 'forbidden' | 'invalid_proof' | 'not_found' }
> {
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
          encryptedImageBase64: sql`CASE WHEN ${drops.burnAfterReading} THEN '' ELSE ${drops.encryptedImageBase64} END`,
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
        encryptedImageBase64: sql`CASE WHEN ${drops.attemptsUsed} + 1 >= ${drops.maxAttempts} THEN '' ELSE ${drops.encryptedImageBase64} END`,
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

export async function deleteDropById(dropId: string, requesterUserId: number) {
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

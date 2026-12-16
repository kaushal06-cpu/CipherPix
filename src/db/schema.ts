import { relations } from 'drizzle-orm';
import {
  boolean,
  integer,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  username: text('username').notNull().unique(),
  displayName: text('display_name'),
  emailVerified: boolean('email_verified').notNull().default(false),
  publicKeySpki: text('public_key_spki'),
  keyFingerprint: text('key_fingerprint'),
  totpEnabled: boolean('totp_enabled').notNull().default(false),
  totpSecretEnc: text('totp_secret_enc'),
  notifyOnReceive: boolean('notify_on_receive').notNull().default(true),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const contacts = pgTable('contacts', {
  id: serial('id').primaryKey(),
  ownerUserId: integer('owner_user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  contactUserId: integer('contact_user_id').references(() => users.id, {
    onDelete: 'set null',
  }),
  label: text('label').notNull(),
  handleOrEmail: text('handle_or_email').notNull(),
  publicKeySpki: text('public_key_spki').notNull(),
  keyFingerprint: text('key_fingerprint').notNull(),
  verified: boolean('verified').notNull().default(false),
  verifiedAt: timestamp('verified_at'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const drops = pgTable('drops', {
  id: text('id').primaryKey(),
  senderUserId: integer('sender_user_id').references(() => users.id, {
    onDelete: 'set null',
  }),
  recipientUserId: integer('recipient_user_id').references(() => users.id, {
    onDelete: 'cascade',
  }),
  mode: text('mode').notNull(), // 'receiver_key' | 'passphrase' | 'link_fragment'
  disguised: boolean('disguised').notNull().default(false),
  hasAttachment: boolean('has_attachment').notNull().default(false),
  imageStorageKey: text('image_storage_key').notNull(),
  imageSha256: text('image_sha256').notNull(),
  receiptSha256: text('receipt_sha256'),
  byteSize: integer('byte_size').notNull(),
  burnAfterReading: boolean('burn_after_reading').notNull().default(false),
  maxAttempts: integer('max_attempts').notNull().default(5),
  attemptsUsed: integer('attempts_used').notNull().default(0),
  status: text('status').notNull().default('unread'), // 'unread' | 'decrypted' | 'burned' | 'expired'
  expiresAt: timestamp('expires_at').notNull(),
  decryptedAt: timestamp('decrypted_at'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const notifications = pgTable('notifications', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  dropId: text('drop_id'),
  kind: text('kind').notNull(), // 'new_encrypted_image' | 'key_verified'
  read: boolean('read').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const auditLogs = pgTable('audit_logs', {
  id: serial('id').primaryKey(),
  userId: integer('user_id').references(() => users.id, {
    onDelete: 'set null',
  }),
  dropId: text('drop_id'),
  event: text('event').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const serverSecrets = pgTable('server_secrets', {
  name: text('name').primaryKey(),
  secretHex: text('secret_hex').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const rateLimits = pgTable('rate_limits', {
  bucketKey: text('bucket_key').primaryKey(),
  count: integer('count').notNull(),
  resetAt: timestamp('reset_at').notNull(),
});

export const mediaObjects = pgTable('media_objects', {
  storageKey: text('storage_key').primaryKey(),
  contentType: text('content_type').notNull(),
  dataBase64: text('data_base64').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const usersRelations = relations(users, ({ many }) => ({
  contacts: many(contacts),
  receivedDrops: many(drops),
  notifications: many(notifications),
  auditLogs: many(auditLogs),
}));

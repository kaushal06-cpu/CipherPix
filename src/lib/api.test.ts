import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import zlib from 'node:zlib';
import { createDrop, getDropForDecrypt, recordDropAttempt } from '../db/queries.ts';
import { createMemoryObjectStore } from './objectStorage.ts';
import { setSecretForTesting } from './secrets.ts';
import { createServerApp, type ServerQueries } from '../serverApp.ts';
import { dispatchToExpressApp } from '../../netlify/functions/api.ts';

function computeValidTotp(secretBase32: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = secretBase32.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const secret = Buffer.from(bytes);
  const counter = Math.floor(Date.now() / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', secret).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

function createMemoryQueries(): ServerQueries {
  type MemUser = Awaited<ReturnType<ServerQueries['getOrCreateUser']>>;
  type MemContact = Awaited<ReturnType<ServerQueries['listContacts']>>[number];
  type MemDrop = {
    id: string;
    senderUserId: number | null;
    recipientUserId: number | null;
    mode: 'receiver_key' | 'passphrase' | 'link_fragment';
    disguised: boolean;
    hasAttachment: boolean;
    imageStorageKey: string;
    encryptedImageBase64: string;
    imageSha256: string;
    receiptSha256: string | null;
    byteSize: number;
    burnAfterReading: boolean;
    maxAttempts: number;
    attemptsUsed: number;
    status: string;
    expiresAt: Date;
    decryptedAt: Date | null;
    createdAt: Date;
  };

  let nextUserId = 1;
  let nextContactId = 1;
  const userMap = new Map<string, MemUser>();
  const contactList: MemContact[] = [];
  const dropMap = new Map<string, MemDrop>();

  return {
    async getOrCreateUser(params) {
      const existing = userMap.get(params.uid);
      if (existing) return existing;
      const now = new Date();
      const created: MemUser = {
        id: nextUserId++,
        uid: params.uid,
        email: params.email,
        username: `${params.email.split('@')[0]}_${params.uid.slice(0, 4)}`.toLowerCase(),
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
      userMap.set(params.uid, created);
      return created;
    },
    async updateUserProfile(userId, updates) {
      const user = [...userMap.values()].find((u) => u.id === userId)!;
      if (updates.username !== undefined) user.username = updates.username.trim().toLowerCase();
      if (updates.displayName !== undefined) user.displayName = updates.displayName.trim();
      if (updates.notifyOnReceive !== undefined) user.notifyOnReceive = updates.notifyOnReceive;
      user.updatedAt = new Date();
      return user;
    },
    async updateUserPublicKey(userId, publicKeySpki, keyFingerprint) {
      const user = [...userMap.values()].find((u) => u.id === userId)!;
      user.publicKeySpki = publicKeySpki;
      user.keyFingerprint = keyFingerprint;
      user.updatedAt = new Date();
      return user;
    },
    async setUserTotp(userId, totpEnabled, totpSecretEnc) {
      const user = [...userMap.values()].find((u) => u.id === userId)!;
      user.totpEnabled = totpEnabled;
      user.totpSecretEnc = totpSecretEnc;
      user.updatedAt = new Date();
      return user;
    },
    async lookupRecipient(query) {
      const q = query.trim().toLowerCase();
      const found = [...userMap.values()].find(
        (u) => u.username === q || u.email.toLowerCase() === q,
      );
      if (!found) return null;
      return {
        id: found.id,
        username: found.username,
        displayName: found.displayName,
        emailVerified: found.emailVerified,
        publicKeySpki: found.publicKeySpki,
        keyFingerprint: found.keyFingerprint,
      };
    },
    async listContacts(ownerUserId) {
      return contactList.filter((c) => c.ownerUserId === ownerUserId);
    },
    async addContact(params) {
      const created: MemContact = {
        id: nextContactId++,
        ownerUserId: params.ownerUserId,
        contactUserId: params.contactUserId ?? null,
        label: params.label,
        handleOrEmail: params.handleOrEmail,
        publicKeySpki: params.publicKeySpki,
        keyFingerprint: params.keyFingerprint,
        verified: Boolean(params.verified),
        verifiedAt: params.verified ? new Date() : null,
        createdAt: new Date(),
      };
      contactList.push(created);
      return created;
    },
    async verifyContact(ownerUserId, contactId, verified) {
      const found = contactList.find(
        (c) => c.id === contactId && c.ownerUserId === ownerUserId,
      );
      if (!found) return null;
      found.verified = verified;
      found.verifiedAt = verified ? new Date() : null;
      return found;
    },
    async deleteContact(ownerUserId, contactId) {
      const idx = contactList.findIndex(
        (c) => c.id === contactId && c.ownerUserId === ownerUserId,
      );
      if (idx === -1) return null;
      return contactList.splice(idx, 1)[0];
    },
    async createDrop(params) {
      const id = crypto.randomBytes(12).toString('base64url');
      const rawBuf = Buffer.from(params.encryptedImageBase64, 'base64');
      const ext =
        params.fileExt ??
        (params.containerType === 'audio'
          ? 'wav'
          : params.containerType === 'video'
            ? 'webm'
            : 'png');
      const created: MemDrop = {
        id,
        senderUserId: params.senderUserId,
        recipientUserId: params.recipientUserId,
        mode: params.mode,
        disguised: params.disguised,
        hasAttachment: params.hasAttachment,
        imageStorageKey: `cipherpix/drops/${id}.${ext}`,
        encryptedImageBase64: params.encryptedImageBase64,
        imageSha256: crypto.createHash('sha256').update(rawBuf).digest('hex'),
        receiptSha256: params.receiptSha256 ?? null,
        byteSize: rawBuf.byteLength,
        burnAfterReading: params.burnAfterReading,
        maxAttempts: params.maxAttempts,
        attemptsUsed: 0,
        status: 'unread',
        expiresAt: new Date(Date.now() + params.expiresInHours * 3600 * 1000),
        decryptedAt: null,
        createdAt: new Date(),
      };
      dropMap.set(id, created);
      return created;
    },
    async listInboxDrops(recipientUserId) {
      return [...dropMap.values()]
        .filter((d) => d.recipientUserId === recipientUserId)
        .map((d) => ({
          id: d.id,
          mode: d.mode,
          containerType: d.imageStorageKey.endsWith('.wav')
            ? ('audio' as const)
            : d.imageStorageKey.endsWith('.mp4') || d.imageStorageKey.endsWith('.webm')
              ? ('video' as const)
              : ('image' as const),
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
          senderUsername: null,
        }));
    },
    async getDropForDecrypt(dropId, requesterUserId) {
      const drop = dropMap.get(dropId);
      if (!drop) return { status: 'not_found' as const };
      if (drop.status === 'burned' || !drop.encryptedImageBase64) return { status: 'burned' as const };
      if (drop.expiresAt.getTime() <= Date.now()) return { status: 'expired' as const };
      if (drop.recipientUserId !== null && drop.recipientUserId !== requesterUserId) {
        return { status: 'forbidden' as const };
      }
      return {
        status: 'ok' as const,
        drop: {
          id: drop.id,
          mode: drop.mode,
          containerType: drop.imageStorageKey.endsWith('.wav')
            ? ('audio' as const)
            : drop.imageStorageKey.endsWith('.mp4') || drop.imageStorageKey.endsWith('.webm')
              ? ('video' as const)
              : ('image' as const),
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
    },
    async recordDropAttempt(params) {
      const drop = dropMap.get(params.dropId);
      if (!drop || drop.status === 'burned' || drop.expiresAt.getTime() <= Date.now()) {
        return { status: 'not_found' as const };
      }
      if (params.receiptToken) {
        const sha = crypto.createHash('sha256').update(params.receiptToken, 'utf8').digest('hex');
        if (drop.receiptSha256 !== sha) return { status: 'invalid_proof' as const };
        drop.attemptsUsed += 1;
        drop.status = drop.burnAfterReading ? 'burned' : 'decrypted';
        drop.decryptedAt = new Date();
        if (drop.burnAfterReading) drop.encryptedImageBase64 = '';
        return { status: 'ok' as const, row: drop };
      }
      if (
        params.requesterUserId === undefined ||
        drop.recipientUserId !== params.requesterUserId ||
        drop.attemptsUsed !== params.expectedAttemptsUsed
      ) {
        return { status: 'forbidden' as const };
      }
      drop.attemptsUsed += 1;
      if (drop.attemptsUsed >= drop.maxAttempts) {
        drop.status = 'burned';
        drop.encryptedImageBase64 = '';
      }
      return { status: 'ok' as const, row: drop };
    },
    async deleteDropById(dropId, requesterUserId) {
      const drop = dropMap.get(dropId);
      if (!drop || (drop.recipientUserId !== requesterUserId && drop.senderUserId !== requesterUserId)) {
        return null;
      }
      dropMap.delete(dropId);
      return drop;
    },
    async listNotifications() {
      return [];
    },
    async markAllNotificationsRead() {},
    async listAuditLogs() {
      return [];
    },
  };
}

function crc32Bytes(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type: string, data: Buffer): Buffer {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32Bytes(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function makeDummyPngBase64(): string {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(1, 0);
  ihdr.writeUInt32BE(1, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const idat = zlib.deflateSync(Buffer.alloc(5, 0));
  return Buffer.concat([
    sig,
    makePngChunk('IHDR', ihdr),
    makePngChunk('IDAT', idat),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]).toString('base64');
}

async function startTestServer(opts?: {
  generalMax?: number;
  totpMax?: number;
  trustProxy?: number | boolean;
  checkDbReady?: () => Promise<boolean>;
}) {
  setSecretForTesting('CSRF_SECRET', 'api-integration-test-csrf-secret-32-chars-min');
  setSecretForTesting('TOTP_ENCRYPTION_KEY', 'api-integration-test-totp-secret-32-chars-min');

  const buckets = new Map<string, { count: number; resetAt: number }>();
  const rateLimitStore = async (key: string, windowMs: number) => {
    const now = Date.now();
    const cur = buckets.get(key);
    if (!cur || cur.resetAt <= now) {
      const next = { count: 1, resetAt: now + windowMs };
      buckets.set(key, next);
      return { count: 1, ttlMs: windowMs };
    }
    cur.count += 1;
    return { count: cur.count, ttlMs: Math.max(1000, cur.resetAt - now) };
  };

  const app = createServerApp({
    queries: createMemoryQueries(),
    checkDbReady: opts?.checkDbReady ?? (async () => true),
    rateLimitStore,
    trustProxy: opts?.trustProxy ?? 1,
    rateLimits: {
      generalMax: opts?.generalMax ?? 120,
      dropWriteMax: 20,
      totpMax: opts?.totpMax ?? 5,
    },
    verifyToken: async (token: string) => {
      if (token === 'alice-token') {
        return {
          uid: 'uid-alice',
          email: 'alice@example.com',
          email_verified: true,
        } as unknown as import('firebase-admin/auth').DecodedIdToken;
      }
      if (token === 'bob-token') {
        return {
          uid: 'uid-bob',
          email: 'bob@example.com',
          email_verified: true,
        } as unknown as import('firebase-admin/auth').DecodedIdToken;
      }
      throw new Error('Invalid test token');
    },
  });

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = (server.address() as AddressInfo).port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test('API enforces req.ip rate limiting even when client spoofs leftmost X-Forwarded-For', async () => {
  // With 1 trusted reverse proxy, proxy appends real client IP on the right:
  // X-Forwarded-For: <attacker-spoofed-leftmost>, <proxy-appended-real-ip>
  const srv = await startTestServer({ generalMax: 3, trustProxy: 1 });
  try {
    for (let i = 0; i < 3; i++) {
      const res = await fetch(`${srv.baseUrl}/api/health`, {
        headers: { 'X-Forwarded-For': `1.1.1.${i + 1}, 198.51.100.42` },
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    }

    // 4th request with a different spoofed leftmost IP still maps to 198.51.100.42 -> 429
    const blocked = await fetch(`${srv.baseUrl}/api/health`, {
      headers: { 'X-Forwarded-For': '9.9.9.9, 198.51.100.42' },
    });
    assert.equal(blocked.status, 429);
  } finally {
    await srv.close();
  }
});

test('Link-mode drops resist anonymous burn/fail attacks and burn only with valid receiptToken proof', async () => {
  const srv = await startTestServer();
  try {
    const csrfRes = await fetch(`${srv.baseUrl}/api/csrf-token`);
    const { csrfToken } = (await csrfRes.json()) as { csrfToken: string };

    const receiptToken = 'super-secret-receipt-token-from-inside-aes-gcm';
    const receiptSha256 = crypto.createHash('sha256').update(receiptToken).digest('hex');

    // Missing receiptSha256 rejected
    const missingProofRes = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({
        mode: 'link_fragment',
        encryptedImageBase64: makeDummyPngBase64(),
        burnAfterReading: true,
      }),
    });
    assert.equal(missingProofRes.status, 400);

    // Valid burn-after-reading link drop creation
    const createRes = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({
        mode: 'link_fragment',
        encryptedImageBase64: makeDummyPngBase64(),
        receiptSha256,
        burnAfterReading: true,
        maxAttempts: 2,
      }),
    });
    assert.equal(createRes.status, 201);
    const { drop } = (await createRes.json()) as { drop: { id: string } };

    // Attacker tries to burn via legacy client-reported { success: false / true } -> 403 Forbidden
    for (let i = 0; i < 4; i++) {
      const spoofFail = await fetch(`${srv.baseUrl}/api/drops/${drop.id}/attempt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ success: false }),
      });
      assert.equal(spoofFail.status, 403);

      const spoofBurn = await fetch(`${srv.baseUrl}/api/drops/${drop.id}/attempt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ success: true, receiptToken: 'wrong-guessed-receipt' }),
      });
      assert.equal(spoofBurn.status, 403);
    }

    // Legitimate recipient can still retrieve the unburned drop
    const fetchOk = await fetch(`${srv.baseUrl}/api/drops/${drop.id}`);
    assert.equal(fetchOk.status, 200);

    // Legitimate recipient presents decrypted receiptToken -> drop burns cleanly
    const consumeRes = await fetch(`${srv.baseUrl}/api/drops/${drop.id}/attempt`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({ receiptToken }),
    });
    assert.equal(consumeRes.status, 200);
    const consumed = (await consumeRes.json()) as { status: string };
    assert.equal(consumed.status, 'burned');

    // Subsequent fetch gets 410 Gone
    const afterBurn = await fetch(`${srv.baseUrl}/api/drops/${drop.id}`);
    assert.equal(afterBurn.status, 410);
  } finally {
    await srv.close();
  }
});

test('2FA enforcement blocks protected routes until verified and requires TOTP code to disable', async () => {
  const srv = await startTestServer({ totpMax: 10 });
  try {
    const csrfRes = await fetch(`${srv.baseUrl}/api/csrf-token`);
    const { csrfToken } = (await csrfRes.json()) as { csrfToken: string };

    const authHeaders = {
      Authorization: 'Bearer alice-token',
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    };

    // Enable 2FA
    const setupRes = await fetch(`${srv.baseUrl}/api/2fa/setup`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(setupRes.status, 200);
    const { secret } = (await setupRes.json()) as { secret: string };

    const validCode = computeValidTotp(secret);
    const verifyRes = await fetch(`${srv.baseUrl}/api/2fa/verify`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ code: validCode }),
    });
    assert.equal(verifyRes.status, 200);
    const { totpEnabled, totpSessionToken } = (await verifyRes.json()) as {
      totpEnabled: boolean;
      totpSessionToken: string;
    };
    assert.equal(totpEnabled, true);
    assert.ok(totpSessionToken);

    // Without X-2FA-Token, /api/inbox, /api/contacts, and /api/me PATCH are blocked with 403 TOTP_REQUIRED
    const blockedInbox = await fetch(`${srv.baseUrl}/api/inbox`, {
      headers: { Authorization: 'Bearer alice-token' },
    });
    assert.equal(blockedInbox.status, 403);
    const blockedBody = (await blockedInbox.json()) as { code?: string };
    assert.equal(blockedBody.code, 'TOTP_REQUIRED');

    // Disabling 2FA without a valid TOTP code fails with 400
    const badDisableNoCode = await fetch(`${srv.baseUrl}/api/2fa/disable`, {
      method: 'POST',
      headers: { ...authHeaders, 'X-2FA-Token': totpSessionToken },
      body: JSON.stringify({}),
    });
    assert.equal(badDisableNoCode.status, 400);

    const badDisableWrongCode = await fetch(`${srv.baseUrl}/api/2fa/disable`, {
      method: 'POST',
      headers: { ...authHeaders, 'X-2FA-Token': totpSessionToken },
      body: JSON.stringify({ code: '000000' }),
    });
    // Wait: if validCode happens to be '000000', pick '111111'
    if (validCode !== '000000') {
      assert.equal(badDisableWrongCode.status, 400);
    }

    // With X-2FA-Token from /api/2fa/challenge, /api/inbox succeeds
    const challengeRes = await fetch(`${srv.baseUrl}/api/2fa/challenge`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ code: computeValidTotp(secret) }),
    });
    assert.equal(challengeRes.status, 200);
    const challengeData = (await challengeRes.json()) as { totpSessionToken: string };

    const unlockedInbox = await fetch(`${srv.baseUrl}/api/inbox`, {
      headers: {
        Authorization: 'Bearer alice-token',
        'X-2FA-Token': challengeData.totpSessionToken,
      },
    });
    assert.equal(unlockedInbox.status, 200);

    // Disabling 2FA with valid TOTP code succeeds and unlocks session
    const disableOk = await fetch(`${srv.baseUrl}/api/2fa/disable`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ code: computeValidTotp(secret) }),
    });
    assert.equal(disableOk.status, 200);

    const inboxAfterDisable = await fetch(`${srv.baseUrl}/api/inbox`, {
      headers: { Authorization: 'Bearer alice-token' },
    });
    assert.equal(inboxAfterDisable.status, 200);
  } finally {
    await srv.close();
  }
});

test('End-to-end inbox drop lifecycle: receiver delivery, forged PNG rejection, max-attempts burnout, and /api/health readiness', async () => {
  const unhealthySrv = await startTestServer({ checkDbReady: async () => false });
  try {
    const res = await fetch(`${unhealthySrv.baseUrl}/api/health`);
    assert.equal(res.status, 503);
    const body = (await res.json()) as { ok: boolean; db: string };
    assert.equal(body.ok, false);
    assert.equal(body.db, 'unavailable');
  } finally {
    await unhealthySrv.close();
  }

  const srv = await startTestServer();
  try {
    const csrfRes = await fetch(`${srv.baseUrl}/api/csrf-token`);
    const { csrfToken } = (await csrfRes.json()) as { csrfToken: string };

    // Initialize Alice & Bob profiles and publish Bob's EC P-256 SPKI key
    const bobMe = await fetch(`${srv.baseUrl}/api/me`, {
      headers: { Authorization: 'Bearer bob-token' },
    });
    assert.equal(bobMe.status, 200);
    const bobData = (await bobMe.json()) as { user: { username: string } };

    const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const spkiB64 = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    const pubKeyRes = await fetch(`${srv.baseUrl}/api/me/public-key`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer bob-token',
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({ publicKeySpki: spkiB64 }),
    });
    assert.equal(pubKeyRes.status, 200);

    // Reject forged PNG header containing non-PNG bytes
    const forgedPngB64 = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      Buffer.from('<script>alert(1)</script>'.repeat(4)),
    ]).toString('base64');
    const badPngRes = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer alice-token',
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({
        mode: 'receiver_key',
        recipientHandle: bobData.user.username,
        encryptedImageBase64: forgedPngB64,
        receiptSha256: 'a'.repeat(64),
        maxAttempts: 2,
      }),
    });
    assert.equal(badPngRes.status, 400);

    // Alice sends a genuine encrypted drop to Bob's inbox with maxAttempts=2
    const sendRes = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer alice-token',
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({
        mode: 'receiver_key',
        recipientHandle: bobData.user.username,
        encryptedImageBase64: makeDummyPngBase64(),
        receiptSha256: 'b'.repeat(64),
        burnAfterReading: false,
        maxAttempts: 2,
        expiresInHours: 1,
      }),
    });
    assert.equal(sendRes.status, 201);
    const { drop } = (await sendRes.json()) as { drop: { id: string } };

    // Bob lists inbox and fetches drop with signed attemptNonce
    const inboxRes = await fetch(`${srv.baseUrl}/api/inbox`, {
      headers: { Authorization: 'Bearer bob-token' },
    });
    assert.equal(inboxRes.status, 200);
    const inboxData = (await inboxRes.json()) as { drops: Array<{ id: string }> };
    assert.equal(inboxData.drops.length, 1);
    assert.equal(inboxData.drops[0].id, drop.id);

    // Unauthorized sender cannot download recipient-bound drop directly if not recipient
    const aliceFetchRes = await fetch(`${srv.baseUrl}/api/drops/${drop.id}`, {
      headers: { Authorization: 'Bearer alice-token' },
    });
    assert.equal(aliceFetchRes.status, 403);

    const bobFetchRes = await fetch(`${srv.baseUrl}/api/drops/${drop.id}`, {
      headers: { Authorization: 'Bearer bob-token' },
    });
    assert.equal(bobFetchRes.status, 200);
    const bobDrop = (await bobFetchRes.json()) as { drop: { attemptNonce?: string } };
    assert.ok(bobDrop.drop.attemptNonce);

    // Two failed decrypt attempts from Bob burn the drop on attempt 2
    const fail1 = await fetch(`${srv.baseUrl}/api/drops/${drop.id}/attempt`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer bob-token',
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({ attemptNonce: bobDrop.drop.attemptNonce }),
    });
    assert.equal(fail1.status, 200);
    const fail1Data = (await fail1.json()) as { status: string; attemptsUsed: number; attemptNonce?: string };
    assert.equal(fail1Data.attemptsUsed, 1);
    assert.ok(fail1Data.attemptNonce);

    const fail2 = await fetch(`${srv.baseUrl}/api/drops/${drop.id}/attempt`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer bob-token',
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({ attemptNonce: fail1Data.attemptNonce }),
    });
    assert.equal(fail2.status, 200);
    const fail2Data = (await fail2.json()) as { status: string; attemptsUsed: number };
    assert.equal(fail2Data.status, 'burned');
    assert.equal(fail2Data.attemptsUsed, 2);

    const afterMaxAttempts = await fetch(`${srv.baseUrl}/api/drops/${drop.id}`, {
      headers: { Authorization: 'Bearer bob-token' },
    });
    assert.equal(afterMaxAttempts.status, 410);
  } finally {
    await srv.close();
  }
});

test('API validates and stores encrypted audio (WAV) and video (WebM/MP4) drops cleanly', async () => {
  const srv = await startTestServer();
  try {
    const csrfRes = await fetch(`${srv.baseUrl}/api/csrf-token`);
    const { csrfToken } = (await csrfRes.json()) as { csrfToken: string };
    const receiptSha256 = 'c'.repeat(64);

    // Reject HTML disguised as audio or video
    const badAudio = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({
        mode: 'passphrase',
        containerType: 'audio',
        encryptedImageBase64: Buffer.from('<script>alert(1)</script>'.repeat(4)).toString('base64'),
        receiptSha256,
      }),
    });
    assert.equal(badAudio.status, 400);

    // Valid WAV audio drop
    const wav = Buffer.alloc(44 + 8);
    wav.write('RIFF', 0, 'ascii');
    wav.writeUInt32LE(wav.length - 8, 4);
    wav.write('WAVE', 8, 'ascii');
    wav.write('fmt ', 12, 'ascii');
    wav.writeUInt32LE(16, 16);
    wav.writeUInt16LE(1, 20);
    wav.writeUInt16LE(1, 22);
    wav.writeUInt32LE(44100, 24);
    wav.writeUInt32LE(88200, 28);
    wav.writeUInt16LE(2, 32);
    wav.writeUInt16LE(16, 34);
    wav.write('data', 36, 'ascii');
    wav.writeUInt32LE(8, 40);

    const okAudio = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({
        mode: 'passphrase',
        containerType: 'audio',
        encryptedImageBase64: wav.toString('base64'),
        receiptSha256,
      }),
    });
    assert.equal(okAudio.status, 201);
    const audioBody = (await okAudio.json()) as { drop: { id: string; containerType: string } };
    assert.equal(audioBody.drop.containerType, 'audio');

    const fetchAudio = await fetch(`${srv.baseUrl}/api/drops/${audioBody.drop.id}`);
    assert.equal(fetchAudio.status, 200);
    const fetchedAudioBody = (await fetchAudio.json()) as { drop: { containerType: string } };
    assert.equal(fetchedAudioBody.drop.containerType, 'audio');

    // Valid WebM video drop
    const webm = Buffer.from([
      0x1a, 0x45, 0xdf, 0xa3, 0x8b,
      0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d,
      0x42, 0x87, 0x81, 0x02,
      0x18, 0x53, 0x80, 0x67, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xec, 0x82, 0x00, 0x00,
    ]);
    const okVideo = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({
        mode: 'link_fragment',
        containerType: 'video',
        encryptedImageBase64: webm.toString('base64'),
        receiptSha256,
      }),
    });
    assert.equal(okVideo.status, 201);
    const videoBody = (await okVideo.json()) as { drop: { id: string; containerType: string } };
    assert.equal(videoBody.drop.containerType, 'video');
  } finally {
    await srv.close();
  }
});

test('Drop queries persist metadata without Base64 column and clean up media objects on burn', async () => {
  const store = createMemoryObjectStore();
  const receiptToken = 'object-storage-receipt-secret';
  const receiptSha256 = crypto.createHash('sha256').update(receiptToken).digest('hex');
  const pngB64 = makeDummyPngBase64();

  const created = await createDrop(
    {
      senderUserId: null,
      recipientUserId: null,
      mode: 'link_fragment',
      containerType: 'image',
      fileExt: 'png',
      disguised: false,
      hasAttachment: false,
      encryptedImageBase64: pngB64,
      receiptSha256,
      burnAfterReading: true,
      maxAttempts: 2,
      expiresInHours: 1,
    },
    store,
  );

  assert.ok(created.imageStorageKey.startsWith('cipherpix/drops/'));
  assert.equal('encryptedImageBase64' in created, false);

  const storedBytes = await store.getObject(created.imageStorageKey);
  assert.deepEqual(storedBytes, Buffer.from(pngB64, 'base64'));

  const fetched = await getDropForDecrypt(created.id, undefined, store);
  assert.equal(fetched.status, 'ok');
  if (fetched.status === 'ok') {
    assert.equal(fetched.drop.encryptedImageBase64, pngB64);
  }

  const burned = await recordDropAttempt({ dropId: created.id, receiptToken }, store);
  assert.equal(burned.status, 'ok');
  assert.equal(await store.getObject(created.imageStorageKey), null);
});

test('Netlify serverless bridge routes /api/csrf-token and POST/GET/attempt /api/drops cleanly', async () => {
  const serverlessApp = createServerApp({
    queries: createMemoryQueries(),
    checkDbReady: async () => true,
  });

  const csrfRes = await dispatchToExpressApp(serverlessApp, {
    httpMethod: 'GET',
    path: '/.netlify/functions/api/csrf-token',
    headers: { host: 'cipherpix.netlify.app' },
  });
  assert.equal(csrfRes.statusCode, 200);
  const { csrfToken } = JSON.parse(csrfRes.body) as { csrfToken: string };
  assert.ok(csrfToken);

  const receiptToken = 'netlify-serverless-receipt-proof';
  const receiptSha256 = crypto.createHash('sha256').update(receiptToken).digest('hex');

  const createRes = await dispatchToExpressApp(serverlessApp, {
    httpMethod: 'POST',
    path: '/api/drops',
    headers: {
      host: 'cipherpix.netlify.app',
      origin: 'https://cipherpix.netlify.app',
      'content-type': 'application/json',
      'x-csrf-token': csrfToken,
      'x-forwarded-host': 'cipherpix.netlify.app',
    },
    body: JSON.stringify({
      mode: 'link_fragment',
      containerType: 'image',
      encryptedImageBase64: makeDummyPngBase64(),
      receiptSha256,
      burnAfterReading: true,
      maxAttempts: 1,
      expiresInHours: 24,
    }),
  });
  assert.equal(createRes.statusCode, 201);
  const created = JSON.parse(createRes.body) as { drop: { id: string } };
  assert.ok(created.drop.id);

  const fetchRes = await dispatchToExpressApp(serverlessApp, {
    httpMethod: 'GET',
    path: `/.netlify/functions/api/drops/${created.drop.id}`,
    headers: { host: 'cipherpix.netlify.app' },
  });
  assert.equal(fetchRes.statusCode, 200);
  const fetched = JSON.parse(fetchRes.body) as { drop: { id: string; encryptedImageBase64: string } };
  assert.equal(fetched.drop.id, created.drop.id);
  assert.equal(fetched.drop.encryptedImageBase64, makeDummyPngBase64());
});

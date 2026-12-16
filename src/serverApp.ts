import express, { type NextFunction, type Response } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import * as defaultQueries from './db/queries.ts';
import { adminAuth } from './lib/firebase-admin.ts';
import {
  inspectVideoContainerBuffer,
  isValidPngBuffer,
  isValidUsername,
  isValidWavBuffer,
  verifySpkiAndFingerprint,
} from './lib/keyVerify.ts';
import { logEvent, metrics, requestTelemetry } from './lib/monitoring.ts';
import { getMediaObjectStore } from './lib/objectStorage.ts';
import { initializePersistentSecrets } from './lib/secrets.ts';
import {
  buildTotpUri,
  decryptTotpSecret,
  encryptTotpSecret,
  generateBase32Secret,
  hashTotpSecretForSession,
  verifyTotpCode,
} from './lib/totp.ts';
import type { AuthRequest } from './middleware/auth.ts';
import {
  createRateLimiter,
  csrfProtection,
  issueAttemptNonce,
  issueCsrfToken,
  issueTotpSessionToken,
  securityHeaders,
  verifyAttemptNonce,
  verifyTotpSessionToken,
  type RateLimitStoreFn,
} from './middleware/security.ts';

export type ServerQueries = Pick<
  typeof defaultQueries,
  | 'addContact'
  | 'createDrop'
  | 'deleteContact'
  | 'deleteDropById'
  | 'getDropForDecrypt'
  | 'getOrCreateUser'
  | 'listAuditLogs'
  | 'listContacts'
  | 'listInboxDrops'
  | 'listNotifications'
  | 'lookupRecipient'
  | 'markAllNotificationsRead'
  | 'recordDropAttempt'
  | 'setUserTotp'
  | 'updateUserProfile'
  | 'updateUserPublicKey'
  | 'verifyContact'
>;

export interface CreateServerAppOptions {
  queries?: ServerQueries;
  checkDbReady?: () => Promise<boolean>;
  verifyToken?: (idToken: string) => Promise<DecodedIdToken>;
  rateLimitStore?: RateLimitStoreFn;
  trustProxy?: number | boolean;
  rateLimits?: {
    generalMax?: number;
    dropWriteMax?: number;
    totpMax?: number;
  };
}

export function createServerApp(options: CreateServerAppOptions = {}) {
  const queries = options.queries ?? defaultQueries;
  const checkDbReady = options.checkDbReady ?? defaultQueries.checkDatabaseReady;
  const verifyToken = options.verifyToken ?? ((idToken: string) => adminAuth.verifyIdToken(idToken));

  const app = express();
  app.set('trust proxy', options.trustProxy ?? 1);
  app.use(securityHeaders);
  app.use(requestTelemetry);
  app.use(express.json({ limit: '6mb' }));

  let initPromise: Promise<void> | null = null;
  app.use('/api', async (_req, _res, next) => {
    try {
      if (!initPromise) {
        initPromise = initializePersistentSecrets().catch((err) => {
          initPromise = null;
          throw err;
        });
      }
      await initPromise;
      next();
    } catch (err) {
      next(err);
    }
  });

  const requireAuth = async (
    req: AuthRequest,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Authentication required. Please sign in.' });
      return;
    }
    const idToken = authHeader.slice(7).trim();
    if (!idToken) {
      res.status(401).json({ error: 'Empty authentication token.' });
      return;
    }
    try {
      req.user = await verifyToken(idToken);
      next();
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'Invalid or expired authentication token.';
      res.status(401).json({ error: message });
    }
  };

  const optionalAuth = async (
    req: AuthRequest,
    _res: Response,
    next: NextFunction,
  ): Promise<void> => {
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const idToken = authHeader.slice(7).trim();
      if (idToken) {
        try {
          req.user = await verifyToken(idToken);
        } catch {
          // Treat invalid optional auth header as anonymous
        }
      }
    }
    next();
  };

  const hasValidTotpProof = (
    req: AuthRequest,
    user: { uid: string; totpEnabled: boolean; totpSecretEnc: string | null },
  ): boolean => {
    if (!user.totpEnabled || !user.totpSecretEnc) return true;

    const sessionHeader = req.headers['x-2fa-token'];
    if (typeof sessionHeader === 'string' && sessionHeader.trim()) {
      const version = hashTotpSecretForSession(user.totpSecretEnc);
      if (verifyTotpSessionToken(sessionHeader.trim(), user.uid, version)) {
        return true;
      }
    }

    const codeHeader = req.headers['x-totp-code'];
    if (typeof codeHeader === 'string' && codeHeader.trim()) {
      try {
        const secret = decryptTotpSecret(user.totpSecretEnc);
        return verifyTotpCode(secret, codeHeader.trim());
      } catch {
        return false;
      }
    }

    return false;
  };

  const loadSyncedUser = async (req: AuthRequest) =>
    queries.getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
      displayName: typeof req.user!.name === 'string' ? req.user!.name : null,
    });

  const requireTotpIfEnabled = async (
    req: AuthRequest,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const user = await loadSyncedUser(req);
      if (!hasValidTotpProof(req, user)) {
        res.status(403).json({
          error: 'Two-factor authentication required. Enter your 6-digit authenticator code.',
          code: 'TOTP_REQUIRED',
          totpRequired: true,
        });
        return;
      }
      next();
    } catch (error) {
      const msg = error instanceof Error ? error.message : '2FA verification check failed';
      res.status(500).json({ error: msg });
    }
  };

  const generalLimiter = createRateLimiter({
    bucketName: 'api-general',
    windowMs: 60_000,
    maxRequests: options.rateLimits?.generalMax ?? 120,
    store: options.rateLimitStore,
  });

  const dropWriteLimiter = createRateLimiter({
    bucketName: 'api-drop-write',
    windowMs: 60_000,
    maxRequests: options.rateLimits?.dropWriteMax ?? 25,
    store: options.rateLimitStore,
  });

  const totpLimiter = createRateLimiter({
    bucketName: 'api-totp',
    windowMs: 300_000,
    maxRequests: options.rateLimits?.totpMax ?? 5,
    store: options.rateLimitStore,
  });

  app.use('/api', generalLimiter);

  app.get('/api/csrf-token', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.json({ csrfToken: issueCsrfToken() });
  });

  app.use('/api', csrfProtection);

  app.get('/api/health', async (_req, res) => {
    const dbReady = await checkDbReady();
    const uptimeSeconds = Math.floor((Date.now() - metrics.startedAt) / 1000);
    const payload = {
      ok: dbReady,
      db: dbReady ? 'ok' : 'unavailable',
      rateLimiterBackend: process.env['REDIS_URL']?.trim() ? 'redis' : 'postgresql',
      mediaStorageBackend: getMediaObjectStore().backendName,
      uptimeSeconds,
      metrics: {
        requestsTotal: metrics.requestsTotal,
        errors5xx: metrics.errors5xx,
        rateLimitedTotal: metrics.rateLimitedTotal,
        dropsCreated: metrics.dropsCreated,
        dropsBurned: metrics.dropsBurned,
      },
    };
    res.status(dbReady ? 200 : 503).json(payload);
  });

  app.get('/api/me', requireAuth, async (req: AuthRequest, res) => {
    try {
      const user = await loadSyncedUser(req);
      const totpVerified = hasValidTotpProof(req, user);
      res.json({
        totpVerified,
        user: {
          id: user.id,
          uid: user.uid,
          email: user.email,
          username: user.username,
          displayName: user.displayName,
          emailVerified: user.emailVerified,
          publicKeySpki: user.publicKeySpki,
          keyFingerprint: user.keyFingerprint,
          totpEnabled: user.totpEnabled,
          notifyOnReceive: user.notifyOnReceive,
          createdAt: user.createdAt,
        },
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to load profile';
      res.status(500).json({ error: msg });
    }
  });

  app.patch('/api/me', requireAuth, requireTotpIfEnabled, async (req: AuthRequest, res) => {
    try {
      const user = await loadSyncedUser(req);
      const body = req.body as {
        username?: string;
        displayName?: string;
        notifyOnReceive?: boolean;
      };

      if (body.username !== undefined) {
        const normalized = body.username.trim().toLowerCase();
        if (!isValidUsername(normalized)) {
          res.status(400).json({
            error:
              'Username must be 3–32 characters using lowercase letters, digits, dots, underscores, or hyphens.',
          });
          return;
        }
      }

      const updated = await queries.updateUserProfile(user.id, {
        username: body.username,
        displayName: body.displayName,
        notifyOnReceive: body.notifyOnReceive,
      });

      res.json({
        user: {
          id: updated.id,
          uid: updated.uid,
          email: updated.email,
          username: updated.username,
          displayName: updated.displayName,
          emailVerified: updated.emailVerified,
          publicKeySpki: updated.publicKeySpki,
          keyFingerprint: updated.keyFingerprint,
          totpEnabled: updated.totpEnabled,
          notifyOnReceive: updated.notifyOnReceive,
        },
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Profile update failed';
      res.status(400).json({ error: msg });
    }
  });

  app.post(
    '/api/me/public-key',
    requireAuth,
    requireTotpIfEnabled,
    async (req: AuthRequest, res) => {
      try {
        const user = await loadSyncedUser(req);
        const { publicKeySpki, keyFingerprint } = req.body as {
          publicKeySpki?: string;
          keyFingerprint?: string;
        };
        const keyCheck = verifySpkiAndFingerprint(publicKeySpki ?? '', keyFingerprint);
        if (!keyCheck.valid) {
          res.status(400).json({ error: keyCheck.error });
          return;
        }

        const updated = await queries.updateUserPublicKey(
          user.id,
          publicKeySpki!.trim(),
          keyCheck.canonicalFingerprint,
        );
        res.json({
          publicKeySpki: updated.publicKeySpki,
          keyFingerprint: updated.keyFingerprint,
        });
      } catch (error) {
        const msg = error instanceof Error ? error.message : 'Failed to save public key';
        res.status(500).json({ error: msg });
      }
    },
  );

  // 2FA setup, verify, session challenge, and code-verified disable
  app.post(
    '/api/2fa/setup',
    totpLimiter,
    requireAuth,
    requireTotpIfEnabled,
    async (req: AuthRequest, res) => {
      try {
        const user = await loadSyncedUser(req);
        const secret = generateBase32Secret();
        const encrypted = encryptTotpSecret(secret);
        await queries.setUserTotp(user.id, false, encrypted);
        res.json({
          secret,
          otpauthUri: buildTotpUri(secret, user.username),
        });
      } catch (error) {
        const msg = error instanceof Error ? error.message : '2FA setup failed';
        res.status(500).json({ error: msg });
      }
    },
  );

  app.post('/api/2fa/verify', totpLimiter, requireAuth, async (req: AuthRequest, res) => {
    try {
      const user = await loadSyncedUser(req);
      const { code } = req.body as { code?: string };
      if (!user.totpSecretEnc || typeof code !== 'string') {
        res.status(400).json({ error: '2FA setup not initialized or code missing.' });
        return;
      }
      const secret = decryptTotpSecret(user.totpSecretEnc);
      if (!verifyTotpCode(secret, code)) {
        res.status(400).json({ error: 'Invalid 6-digit authenticator code.' });
        return;
      }
      await queries.setUserTotp(user.id, true, user.totpSecretEnc);
      const totpSessionToken = issueTotpSessionToken(
        user.uid,
        hashTotpSecretForSession(user.totpSecretEnc),
      );
      res.json({ totpEnabled: true, totpSessionToken });
    } catch (error) {
      const msg = error instanceof Error ? error.message : '2FA verification failed';
      res.status(500).json({ error: msg });
    }
  });

  app.post('/api/2fa/challenge', totpLimiter, requireAuth, async (req: AuthRequest, res) => {
    try {
      const user = await loadSyncedUser(req);
      const { code } = req.body as { code?: string };
      if (!user.totpEnabled || !user.totpSecretEnc) {
        res.status(400).json({ error: 'Two-factor authentication is not enabled on this account.' });
        return;
      }
      if (typeof code !== 'string' || !code.trim()) {
        res.status(400).json({ error: '6-digit authenticator code is required.' });
        return;
      }
      const secret = decryptTotpSecret(user.totpSecretEnc);
      if (!verifyTotpCode(secret, code)) {
        res.status(400).json({ error: 'Invalid 6-digit authenticator code.' });
        return;
      }
      const totpSessionToken = issueTotpSessionToken(
        user.uid,
        hashTotpSecretForSession(user.totpSecretEnc),
      );
      res.json({ totpVerified: true, totpSessionToken });
    } catch (error) {
      const msg = error instanceof Error ? error.message : '2FA challenge failed';
      res.status(500).json({ error: msg });
    }
  });

  app.post('/api/2fa/disable', totpLimiter, requireAuth, async (req: AuthRequest, res) => {
    try {
      const user = await loadSyncedUser(req);
      const { code } = (req.body ?? {}) as { code?: string };
      if (user.totpEnabled) {
        if (!user.totpSecretEnc || typeof code !== 'string' || !code.trim()) {
          res.status(400).json({
            error: 'Current 6-digit authenticator code is required to disable 2FA.',
          });
          return;
        }
        const secret = decryptTotpSecret(user.totpSecretEnc);
        if (!verifyTotpCode(secret, code)) {
          res.status(400).json({ error: 'Invalid 6-digit authenticator code.' });
          return;
        }
      }
      await queries.setUserTotp(user.id, false, null);
      res.json({ totpEnabled: false });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to disable 2FA';
      res.status(500).json({ error: msg });
    }
  });

  app.get('/api/users/lookup', requireAuth, async (req: AuthRequest, res) => {
    try {
      const query = typeof req.query['q'] === 'string' ? req.query['q'] : '';
      if (!query.trim()) {
        res.status(400).json({ error: 'Search handle or email is required.' });
        return;
      }
      const found = await queries.lookupRecipient(query);
      if (!found) {
        res.status(404).json({ error: 'No CipherPix user found with that username or email.' });
        return;
      }
      res.json({ recipient: found });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Lookup failed';
      res.status(500).json({ error: msg });
    }
  });

  app.get('/api/contacts', requireAuth, requireTotpIfEnabled, async (req: AuthRequest, res) => {
    try {
      const user = await loadSyncedUser(req);
      const rows = await queries.listContacts(user.id);
      res.json({ contacts: rows });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to fetch contacts';
      res.status(500).json({ error: msg });
    }
  });

  app.post('/api/contacts', requireAuth, requireTotpIfEnabled, async (req: AuthRequest, res) => {
    try {
      const user = await loadSyncedUser(req);
      const { label, handleOrEmail, publicKeySpki, keyFingerprint, contactUserId } = req.body as {
        label?: string;
        handleOrEmail?: string;
        publicKeySpki?: string;
        keyFingerprint?: string;
        contactUserId?: number;
      };
      if (!label?.trim() || !handleOrEmail?.trim() || !publicKeySpki?.trim()) {
        res.status(400).json({ error: 'Contact label, handle, and public key are required.' });
        return;
      }
      const keyCheck = verifySpkiAndFingerprint(publicKeySpki, keyFingerprint);
      if (!keyCheck.valid) {
        res.status(400).json({ error: keyCheck.error });
        return;
      }
      const created = await queries.addContact({
        ownerUserId: user.id,
        contactUserId: contactUserId ?? null,
        label,
        handleOrEmail,
        publicKeySpki: publicKeySpki.trim(),
        keyFingerprint: keyCheck.canonicalFingerprint,
        verified: false,
      });
      res.status(201).json({ contact: created });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to save contact';
      res.status(500).json({ error: msg });
    }
  });

  app.patch(
    '/api/contacts/:id/verify',
    requireAuth,
    requireTotpIfEnabled,
    async (req: AuthRequest, res) => {
      try {
        const user = await loadSyncedUser(req);
        const contactId = Number(req.params['id']);
        if (!Number.isInteger(contactId) || contactId <= 0) {
          res.status(400).json({ error: 'Invalid contact ID.' });
          return;
        }
        const { verified } = req.body as { verified?: boolean };
        const updated = await queries.verifyContact(user.id, contactId, verified !== false);
        if (!updated) {
          res.status(404).json({ error: 'Contact not found.' });
          return;
        }
        res.json({ contact: updated });
      } catch (error) {
        const msg = error instanceof Error ? error.message : 'Failed to verify contact';
        res.status(500).json({ error: msg });
      }
    },
  );

  app.delete(
    '/api/contacts/:id',
    requireAuth,
    requireTotpIfEnabled,
    async (req: AuthRequest, res) => {
      try {
        const user = await loadSyncedUser(req);
        const contactId = Number(req.params['id']);
        if (!Number.isInteger(contactId) || contactId <= 0) {
          res.status(400).json({ error: 'Invalid contact ID.' });
          return;
        }
        const deleted = await queries.deleteContact(user.id, contactId);
        if (!deleted) {
          res.status(404).json({ error: 'Contact not found.' });
          return;
        }
        res.json({ ok: true });
      } catch (error) {
        const msg = error instanceof Error ? error.message : 'Failed to delete contact';
        res.status(500).json({ error: msg });
      }
    },
  );

  app.post('/api/drops', dropWriteLimiter, optionalAuth, async (req: AuthRequest, res) => {
    try {
      const body = req.body as {
        mode?: 'receiver_key' | 'passphrase' | 'link_fragment';
        containerType?: 'image' | 'audio' | 'video';
        recipientHandle?: string;
        disguised?: boolean;
        hasAttachment?: boolean;
        encryptedImageBase64?: string;
        receiptSha256?: string;
        burnAfterReading?: boolean;
        maxAttempts?: number;
        expiresInHours?: number;
      };

      if (
        !body.mode ||
        !['receiver_key', 'passphrase', 'link_fragment'].includes(body.mode)
      ) {
        res.status(400).json({ error: 'Invalid encryption mode.' });
        return;
      }

      const containerType = body.containerType ?? 'image';
      if (!['image', 'audio', 'video'].includes(containerType)) {
        res.status(400).json({ error: 'Invalid containerType. Must be image, audio, or video.' });
        return;
      }

      if (typeof body.encryptedImageBase64 !== 'string' || body.encryptedImageBase64.length < 32) {
        res.status(400).json({ error: 'Missing encrypted container payload.' });
        return;
      }

      if (
        typeof body.receiptSha256 !== 'string' ||
        !/^[a-f0-9]{64}$/i.test(body.receiptSha256.trim())
      ) {
        res.status(400).json({
          error: 'Valid SHA-256 decryption receipt commitment (receiptSha256) is required.',
        });
        return;
      }

      const cleanB64 = body.encryptedImageBase64.replace(
        /^data:(image\/png|audio\/(wav|wave|x-wav)|video\/(mp4|webm|quicktime));base64,/,
        '',
      );
      if (cleanB64.length > 7_000_000) {
        res.status(413).json({ error: 'Encrypted container exceeds 5 MB limit.' });
        return;
      }
      const decodedBuf = Buffer.from(cleanB64, 'base64');

      let fileExt: 'png' | 'wav' | 'mp4' | 'webm' = 'png';
      if (containerType === 'image') {
        if (!isValidPngBuffer(decodedBuf)) {
          res.status(400).json({ error: 'Uploaded payload is not a valid lossless PNG image.' });
          return;
        }
        fileExt = 'png';
      } else if (containerType === 'audio') {
        if (!isValidWavBuffer(decodedBuf)) {
          res.status(400).json({ error: 'Uploaded payload is not a valid 16-bit PCM WAV audio file.' });
          return;
        }
        fileExt = 'wav';
      } else {
        const videoCheck = inspectVideoContainerBuffer(decodedBuf);
        if (!videoCheck.valid) {
          res.status(400).json({ error: videoCheck.reason });
          return;
        }
        fileExt = videoCheck.format;
      }

      let senderUserId: number | null = null;
      if (req.user) {
        const sender = await loadSyncedUser(req);
        if (!hasValidTotpProof(req, sender)) {
          res.status(403).json({
            error: 'Two-factor authentication required before sending from your account.',
            code: 'TOTP_REQUIRED',
            totpRequired: true,
          });
          return;
        }
        senderUserId = sender.id;
      }

      let recipientUserId: number | null = null;
      if (body.recipientHandle && body.recipientHandle.trim()) {
        if (!req.user) {
          res.status(401).json({ error: 'Sign in required to deliver to a user inbox.' });
          return;
        }
        const recipient = await queries.lookupRecipient(body.recipientHandle);
        if (!recipient) {
          res.status(404).json({ error: 'Recipient not found.' });
          return;
        }
        recipientUserId = recipient.id;
      }

      const allowedHours = [1, 24, 168];
      const expiresInHours = allowedHours.includes(Number(body.expiresInHours))
        ? Number(body.expiresInHours)
        : 24;

      const drop = await queries.createDrop({
        senderUserId,
        recipientUserId,
        mode: body.mode,
        containerType,
        fileExt,
        disguised: Boolean(body.disguised),
        hasAttachment: Boolean(body.hasAttachment),
        encryptedImageBase64: cleanB64,
        receiptSha256: body.receiptSha256.trim().toLowerCase(),
        burnAfterReading: Boolean(body.burnAfterReading),
        maxAttempts: Number(body.maxAttempts ?? 5),
        expiresInHours,
      });

      res.status(201).json({
        drop: {
          id: drop.id,
          mode: drop.mode,
          containerType,
          expiresAt: drop.expiresAt,
          burnAfterReading: drop.burnAfterReading,
          maxAttempts: drop.maxAttempts,
          byteSize: drop.byteSize,
          imageSha256: drop.imageSha256,
        },
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to store encrypted container';
      res.status(500).json({ error: msg });
    }
  });

  app.get('/api/inbox', requireAuth, requireTotpIfEnabled, async (req: AuthRequest, res) => {
    try {
      const user = await loadSyncedUser(req);
      const items = await queries.listInboxDrops(user.id);
      const notifs = await queries.listNotifications(user.id);
      const logs = await queries.listAuditLogs(user.id);
      res.json({ drops: items, notifications: notifs, auditLogs: logs });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to load inbox';
      res.status(500).json({ error: msg });
    }
  });

  app.post(
    '/api/notifications/read',
    requireAuth,
    requireTotpIfEnabled,
    async (req: AuthRequest, res) => {
      try {
        const user = await loadSyncedUser(req);
        await queries.markAllNotificationsRead(user.id);
        res.json({ ok: true });
      } catch (error) {
        const msg = error instanceof Error ? error.message : 'Failed to mark notifications read';
        res.status(500).json({ error: msg });
      }
    },
  );

  app.get('/api/drops/:id', optionalAuth, async (req: AuthRequest, res) => {
    try {
      const dropId = req.params['id'];
      if (!dropId || dropId.length < 8 || dropId.length > 64) {
        res.status(400).json({ error: 'Invalid drop ID.' });
        return;
      }
      let requesterUserId: number | undefined;
      let syncedUser: Awaited<ReturnType<typeof loadSyncedUser>> | undefined;
      if (req.user) {
        syncedUser = await loadSyncedUser(req);
        requesterUserId = syncedUser.id;
      }

      const result = await queries.getDropForDecrypt(dropId, requesterUserId);
      if (result.status === 'not_found') {
        res.status(404).json({ error: 'Encrypted image not found or already deleted.' });
        return;
      }
      if (result.status === 'burned') {
        res
          .status(410)
          .json({ error: 'This message has burned after reading or reached max attempts.' });
        return;
      }
      if (result.status === 'expired') {
        res.status(410).json({ error: 'This message has expired and been permanently purged.' });
        return;
      }
      if (result.status === 'forbidden') {
        res
          .status(403)
          .json({ error: 'Sign in as the intended recipient to retrieve this inbox image.' });
        return;
      }

      if (syncedUser && !hasValidTotpProof(req, syncedUser)) {
        res.status(403).json({
          error: 'Two-factor authentication required to access inbox images.',
          code: 'TOTP_REQUIRED',
          totpRequired: true,
        });
        return;
      }

      const attemptNonce =
        requesterUserId !== undefined
          ? issueAttemptNonce(dropId, requesterUserId, result.drop.attemptsUsed)
          : undefined;

      res.json({
        drop: {
          ...result.drop,
          ...(attemptNonce ? { attemptNonce } : {}),
        },
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to retrieve encrypted image';
      res.status(500).json({ error: msg });
    }
  });

  // Record decryption completion (cryptographic receiptToken) or authenticated recipient failed attempt
  app.post('/api/drops/:id/attempt', dropWriteLimiter, optionalAuth, async (req: AuthRequest, res) => {
    try {
      const dropId = req.params['id'];
      const { receiptToken, attemptNonce } = (req.body ?? {}) as {
        receiptToken?: unknown;
        attemptNonce?: unknown;
      };

      let requesterUserId: number | undefined;
      if (req.user) {
        const user = await loadSyncedUser(req);
        if (!hasValidTotpProof(req, user)) {
          res.status(403).json({
            error: 'Two-factor authentication required.',
            code: 'TOTP_REQUIRED',
            totpRequired: true,
          });
          return;
        }
        requesterUserId = user.id;
      }

      // Case 1: Cryptographic receipt proof from actual AES-GCM decryption
      if (typeof receiptToken === 'string' && receiptToken.trim().length > 0) {
        const result = await queries.recordDropAttempt({
          dropId,
          receiptToken: receiptToken.trim(),
          requesterUserId,
        });
        if (result.status !== 'ok') {
          res.status(403).json({
            error: 'Invalid decryption receipt or drop is no longer active.',
          });
          return;
        }
        res.json({
          status: result.row.status,
          attemptsUsed: result.row.attemptsUsed,
          maxAttempts: result.row.maxAttempts,
        });
        return;
      }

      // Case 2: Failed attempt tracking — strictly forbidden for anonymous / link-mode callers
      if (requesterUserId === undefined || typeof attemptNonce !== 'string') {
        res.status(403).json({
          error:
            'Decryption receipt proof is required. Anonymous callers cannot burn or exhaust link drops.',
        });
        return;
      }

      const nonceCheck = verifyAttemptNonce(attemptNonce, dropId, requesterUserId);
      if (!nonceCheck.valid) {
        res.status(403).json({ error: 'Invalid or expired attempt token.' });
        return;
      }

      const result = await queries.recordDropAttempt({
        dropId,
        expectedAttemptsUsed: nonceCheck.attemptsUsed,
        requesterUserId,
      });
      if (result.status !== 'ok') {
        res.status(result.status === 'forbidden' ? 403 : 404).json({
          error:
            result.status === 'forbidden'
              ? 'Only the authenticated intended recipient can record failed decrypt attempts.'
              : 'Drop not found, already burned, or attempt token consumed.',
        });
        return;
      }

      res.json({
        status: result.row.status,
        attemptsUsed: result.row.attemptsUsed,
        maxAttempts: result.row.maxAttempts,
        attemptNonce:
          result.row.status !== 'burned'
            ? issueAttemptNonce(dropId, requesterUserId, result.row.attemptsUsed)
            : undefined,
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to record attempt';
      res.status(500).json({ error: msg });
    }
  });

  app.delete(
    '/api/drops/:id',
    requireAuth,
    requireTotpIfEnabled,
    async (req: AuthRequest, res) => {
      try {
        const user = await loadSyncedUser(req);
        const deleted = await queries.deleteDropById(req.params['id'], user.id);
        if (!deleted) {
          res.status(404).json({ error: 'Drop not found or unauthorized.' });
          return;
        }
        res.json({ ok: true });
      } catch (error) {
        const msg = error instanceof Error ? error.message : 'Failed to delete drop';
        res.status(500).json({ error: msg });
      }
    },
  );

  app.use(
    (
      err: unknown,
      req: express.Request,
      res: express.Response,
      _next: express.NextFunction,
    ) => {
      const errObj = err as { status?: number; type?: string; message?: string };
      if (errObj?.type === 'entity.too.large' || errObj?.status === 413) {
        if (!res.headersSent) {
          res.status(413).json({
            error: 'Encrypted container exceeds upload limit. Try a smaller cover file or attachment.',
          });
        }
        return;
      }
      const message = err instanceof Error ? err.message : 'Unexpected server error';
      logEvent('error', 'unhandled_api_error', {
        path: req.path,
        method: req.method,
        error: message,
      });
      if (!res.headersSent) {
        res.status(500).json({ error: 'Internal server error.' });
      }
    },
  );

  return app;
}

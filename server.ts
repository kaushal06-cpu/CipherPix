import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import {
  addContact,
  createDrop,
  deleteContact,
  deleteDropById,
  getDropForDecrypt,
  getOrCreateUser,
  listAuditLogs,
  listContacts,
  listInboxDrops,
  listNotifications,
  lookupRecipient,
  markAllNotificationsRead,
  recordDropAttempt,
  setUserTotp,
  updateUserProfile,
  updateUserPublicKey,
  verifyContact,
} from './src/db/queries.ts';
import { isValidPngBuffer, isValidUsername, verifySpkiAndFingerprint } from './src/lib/keyVerify.ts';
import { initializePersistentSecrets } from './src/lib/secrets.ts';
import {
  buildTotpUri,
  decryptTotpSecret,
  encryptTotpSecret,
  generateBase32Secret,
  verifyTotpCode,
} from './src/lib/totp.ts';
import { optionalAuth, requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import {
  createRateLimiter,
  csrfProtection,
  issueCsrfToken,
  securityHeaders,
} from './src/middleware/security.ts';

const app = express();
const PORT = 3000;

app.set('trust proxy', 1);
app.use(securityHeaders);
app.use(express.json({ limit: '6mb' }));

const generalLimiter = createRateLimiter({
  bucketName: 'api-general',
  windowMs: 60_000,
  maxRequests: 120,
});

const dropWriteLimiter = createRateLimiter({
  bucketName: 'api-drop-write',
  windowMs: 60_000,
  maxRequests: 25,
});

const totpLimiter = createRateLimiter({
  bucketName: 'api-totp',
  windowMs: 300_000,
  maxRequests: 5,
});

app.use('/api', generalLimiter);

// CSRF token issuer (no secrets exposed)
app.get('/api/csrf-token', (_req, res) => {
  res.json({ csrfToken: issueCsrfToken() });
});

// Apply CSRF protection to all mutating /api routes
app.use('/api', csrfProtection);

// Health check
app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

// Sync / fetch authenticated user profile
app.get('/api/me', requireAuth, async (req: AuthRequest, res) => {
  try {
    const uid = req.user!.uid;
    const email = req.user!.email ?? `${uid}@cipherpix.local`;
    const emailVerified = Boolean(req.user!.email_verified);
    const displayName = typeof req.user!.name === 'string' ? req.user!.name : null;

    const user = await getOrCreateUser({ uid, email, emailVerified, displayName });
    res.json({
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

// Update profile settings (username, displayName, notifications)
app.patch('/api/me', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });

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

    const updated = await updateUserProfile(user.id, {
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

// Publish or rotate user's public ECDH key (never accepts private key!)
app.post('/api/me/public-key', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });

    const { publicKeySpki, keyFingerprint } = req.body as {
      publicKeySpki?: string;
      keyFingerprint?: string;
    };
    const keyCheck = verifySpkiAndFingerprint(publicKeySpki ?? '', keyFingerprint);
    if (!keyCheck.valid) {
      res.status(400).json({ error: keyCheck.error });
      return;
    }

    const updated = await updateUserPublicKey(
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
});

// Optional 2FA (TOTP) setup & verification (strict 5 attempts per 5 minutes)
app.post('/api/2fa/setup', totpLimiter, requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
    const secret = generateBase32Secret();
    const encrypted = encryptTotpSecret(secret);
    await setUserTotp(user.id, false, encrypted);
    res.json({
      secret,
      otpauthUri: buildTotpUri(secret, user.username),
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : '2FA setup failed';
    res.status(500).json({ error: msg });
  }
});

app.post('/api/2fa/verify', totpLimiter, requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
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
    await setUserTotp(user.id, true, user.totpSecretEnc);
    res.json({ totpEnabled: true });
  } catch (error) {
    const msg = error instanceof Error ? error.message : '2FA verification failed';
    res.status(500).json({ error: msg });
  }
});

app.post('/api/2fa/disable', totpLimiter, requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
    await setUserTotp(user.id, false, null);
    res.json({ totpEnabled: false });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to disable 2FA';
    res.status(500).json({ error: msg });
  }
});

// Lookup a receiver's public key by username or email
app.get('/api/users/lookup', requireAuth, async (req: AuthRequest, res) => {
  try {
    const query = typeof req.query['q'] === 'string' ? req.query['q'] : '';
    if (!query.trim()) {
      res.status(400).json({ error: 'Search handle or email is required.' });
      return;
    }
    const found = await lookupRecipient(query);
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

// Contacts CRUD + QR fingerprint verification
app.get('/api/contacts', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
    const rows = await listContacts(user.id);
    res.json({ contacts: rows });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to fetch contacts';
    res.status(500).json({ error: msg });
  }
});

app.post('/api/contacts', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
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
    const created = await addContact({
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

app.patch('/api/contacts/:id/verify', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
    const contactId = Number(req.params['id']);
    if (!Number.isInteger(contactId) || contactId <= 0) {
      res.status(400).json({ error: 'Invalid contact ID.' });
      return;
    }
    const { verified } = req.body as { verified?: boolean };
    const updated = await verifyContact(user.id, contactId, verified !== false);
    if (!updated) {
      res.status(404).json({ error: 'Contact not found.' });
      return;
    }
    res.json({ contact: updated });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to verify contact';
    res.status(500).json({ error: msg });
  }
});

app.delete('/api/contacts/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
    const contactId = Number(req.params['id']);
    if (!Number.isInteger(contactId) || contactId <= 0) {
      res.status(400).json({ error: 'Invalid contact ID.' });
      return;
    }
    const deleted = await deleteContact(user.id, contactId);
    if (!deleted) {
      res.status(404).json({ error: 'Contact not found.' });
      return;
    }
    res.json({ ok: true });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to delete contact';
    res.status(500).json({ error: msg });
  }
});

// Encrypted image drops (one-time secure links or inbox delivery)
app.post('/api/drops', dropWriteLimiter, optionalAuth, async (req: AuthRequest, res) => {
  try {
    const body = req.body as {
      mode?: 'receiver_key' | 'passphrase' | 'link_fragment';
      recipientHandle?: string;
      disguised?: boolean;
      hasAttachment?: boolean;
      encryptedImageBase64?: string;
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

    if (typeof body.encryptedImageBase64 !== 'string' || body.encryptedImageBase64.length < 32) {
      res.status(400).json({ error: 'Missing encrypted PNG payload.' });
      return;
    }

    const cleanB64 = body.encryptedImageBase64.replace(/^data:image\/png;base64,/, '');
    if (cleanB64.length > 7_000_000) {
      res.status(413).json({ error: 'Encrypted PNG exceeds 5 MB limit.' });
      return;
    }
    const decodedPng = Buffer.from(cleanB64, 'base64');
    if (!isValidPngBuffer(decodedPng)) {
      res.status(400).json({ error: 'Uploaded payload is not a valid lossless PNG image.' });
      return;
    }

    let senderUserId: number | null = null;
    if (req.user) {
      const sender = await getOrCreateUser({
        uid: req.user.uid,
        email: req.user.email ?? `${req.user.uid}@cipherpix.local`,
        emailVerified: Boolean(req.user.email_verified),
      });
      senderUserId = sender.id;
    }

    let recipientUserId: number | null = null;
    if (body.recipientHandle && body.recipientHandle.trim()) {
      if (!req.user) {
        res.status(401).json({ error: 'Sign in required to deliver to a user inbox.' });
        return;
      }
      const recipient = await lookupRecipient(body.recipientHandle);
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

    const drop = await createDrop({
      senderUserId,
      recipientUserId,
      mode: body.mode,
      disguised: Boolean(body.disguised),
      hasAttachment: Boolean(body.hasAttachment),
      encryptedImageBase64: cleanB64,
      burnAfterReading: Boolean(body.burnAfterReading),
      maxAttempts: Number(body.maxAttempts ?? 5),
      expiresInHours,
    });

    res.status(201).json({
      drop: {
        id: drop.id,
        mode: drop.mode,
        expiresAt: drop.expiresAt,
        burnAfterReading: drop.burnAfterReading,
        maxAttempts: drop.maxAttempts,
        byteSize: drop.byteSize,
        imageSha256: drop.imageSha256,
      },
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to store encrypted drop';
    res.status(500).json({ error: msg });
  }
});

// Inbox (requires auth)
app.get('/api/inbox', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
    const items = await listInboxDrops(user.id);
    const notifs = await listNotifications(user.id);
    const logs = await listAuditLogs(user.id);
    res.json({ drops: items, notifications: notifs, auditLogs: logs });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to load inbox';
    res.status(500).json({ error: msg });
  }
});

app.post('/api/notifications/read', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
    await markAllNotificationsRead(user.id);
    res.json({ ok: true });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to mark notifications read';
    res.status(500).json({ error: msg });
  }
});

// Retrieve encrypted PNG drop for decryption
app.get('/api/drops/:id', optionalAuth, async (req: AuthRequest, res) => {
  try {
    const dropId = req.params['id'];
    if (!dropId || dropId.length < 8 || dropId.length > 64) {
      res.status(400).json({ error: 'Invalid drop ID.' });
      return;
    }
    let requesterUserId: number | undefined;
    if (req.user) {
      const user = await getOrCreateUser({
        uid: req.user.uid,
        email: req.user.email ?? `${req.user.uid}@cipherpix.local`,
        emailVerified: Boolean(req.user.email_verified),
      });
      requesterUserId = user.id;
    }

    const result = await getDropForDecrypt(dropId, requesterUserId);
    if (result.status === 'not_found') {
      res.status(404).json({ error: 'Encrypted image not found or already deleted.' });
      return;
    }
    if (result.status === 'burned') {
      res.status(410).json({ error: 'This message has burned after reading or reached max attempts.' });
      return;
    }
    if (result.status === 'expired') {
      res.status(410).json({ error: 'This message has expired and been permanently purged.' });
      return;
    }
    if (result.status === 'forbidden') {
      res.status(403).json({ error: 'Sign in as the intended recipient to retrieve this inbox image.' });
      return;
    }

    res.json({ drop: result.drop });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to retrieve encrypted image';
    res.status(500).json({ error: msg });
  }
});

// Record decrypt attempt (handles burn-after-reading and max attempts)
app.post('/api/drops/:id/attempt', dropWriteLimiter, optionalAuth, async (req: AuthRequest, res) => {
  try {
    const dropId = req.params['id'];
    const { success } = req.body as { success?: unknown };
    if (typeof success !== 'boolean') {
      res.status(400).json({ error: 'Attempt result boolean is required.' });
      return;
    }
    let requesterUserId: number | undefined;
    if (req.user) {
      const user = await getOrCreateUser({
        uid: req.user.uid,
        email: req.user.email ?? `${req.user.uid}@cipherpix.local`,
        emailVerified: Boolean(req.user.email_verified),
      });
      requesterUserId = user.id;
    }

    const updated = await recordDropAttempt(dropId, success, requesterUserId);
    if (!updated) {
      res.status(404).json({ error: 'Drop not found or unauthorized.' });
      return;
    }
    res.json({
      status: updated.status,
      attemptsUsed: updated.attemptsUsed,
      maxAttempts: updated.maxAttempts,
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to record attempt';
    res.status(500).json({ error: msg });
  }
});

app.delete('/api/drops/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser({
      uid: req.user!.uid,
      email: req.user!.email ?? `${req.user!.uid}@cipherpix.local`,
      emailVerified: Boolean(req.user!.email_verified),
    });
    const deleted = await deleteDropById(req.params['id'], user.id);
    if (!deleted) {
      res.status(404).json({ error: 'Drop not found or unauthorized.' });
      return;
    }
    res.json({ ok: true });
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed to delete drop';
    res.status(500).json({ error: msg });
  }
});

async function startServer() {
  await initializePersistentSecrets();
  const isProd = process.env['NODE_ENV'] === 'production';

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Not found');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CipherPix server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

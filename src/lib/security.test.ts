import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import {
  assertProductionSecretConfig,
  setSecretForTesting,
} from './secrets.ts';
import {
  isSafeWebhookUrl,
  isValidPngBuffer,
  isValidUsername,
  verifySpkiAndFingerprint,
} from './keyVerify.ts';
import {
  decryptTotpSecret,
  encryptTotpSecret,
  generateBase32Secret,
  verifyTotpCode,
} from './totp.ts';
import {
  csrfProtection,
  getClientIp,
  issueAttemptNonce,
  issueCsrfToken,
  issueTotpSessionToken,
  verifyAttemptNonce,
  verifyCsrfToken,
  verifyTotpSessionToken,
} from '../middleware/security.ts';

test('getClientIp ignores forged X-Forwarded-For headers and uses Express req.ip', () => {
  const req = {
    ip: '198.51.100.42',
    headers: { 'x-forwarded-for': '1.2.3.4, 198.51.100.42' },
    socket: { remoteAddress: '10.0.0.1' },
  } as unknown as Request;

  assert.equal(getClientIp(req), '198.51.100.42');
});

test('2FA session tokens & attempt nonces enforce binding and reject tampering', () => {
  setSecretForTesting('CSRF_SECRET', '2fa-session-and-nonce-hmac-test-secret-32-chars');

  const token = issueTotpSessionToken('uid-alice', 'ver1');
  assert.equal(verifyTotpSessionToken(token, 'uid-alice', 'ver1'), true);
  assert.equal(verifyTotpSessionToken(token, 'uid-mallory', 'ver1'), false);
  assert.equal(verifyTotpSessionToken(token, 'uid-alice', 'ver2'), false);

  const nonce = issueAttemptNonce('drop_abc12345', 7, 2);
  const ok = verifyAttemptNonce(nonce, 'drop_abc12345', 7);
  assert.deepEqual(ok, { valid: true, attemptsUsed: 2 });
  assert.deepEqual(verifyAttemptNonce(nonce, 'drop_other999', 7), { valid: false });
  assert.deepEqual(verifyAttemptNonce(nonce, 'drop_abc12345', 99), { valid: false });
});

test('Production config fails closed without persistent CSRF, TOTP secrets, or Redis URL', () => {
  assert.throws(
    () =>
      assertProductionSecretConfig({
        NODE_ENV: 'production',
        TOTP_ENCRYPTION_KEY: 'a'.repeat(32),
        REDIS_URL: 'redis://redis.internal:6379',
      }),
    /CSRF_SECRET/,
  );

  assert.throws(
    () =>
      assertProductionSecretConfig({
        NODE_ENV: 'production',
        CSRF_SECRET: 'a'.repeat(32),
        TOTP_ENCRYPTION_KEY: 'short-key',
        REDIS_URL: 'redis://redis.internal:6379',
      }),
    /TOTP_ENCRYPTION_KEY/,
  );

  assert.throws(
    () =>
      assertProductionSecretConfig({
        NODE_ENV: 'production',
        CSRF_SECRET: 'a'.repeat(32),
        TOTP_ENCRYPTION_KEY: 'b'.repeat(32),
      }),
    /REDIS_URL/,
  );

  // Explicit single-region PostgreSQL fallback flag is permitted when Redis URL is absent
  assert.doesNotThrow(() =>
    assertProductionSecretConfig({
      NODE_ENV: 'production',
      CSRF_SECRET: 'a'.repeat(32),
      TOTP_ENCRYPTION_KEY: 'b'.repeat(32),
      ALLOW_POSTGRES_RATE_LIMIT: 'true',
    }),
  );

  // Full production Redis + persistent secrets configuration passes
  assert.doesNotThrow(() =>
    assertProductionSecretConfig({
      NODE_ENV: 'production',
      CSRF_SECRET: 'a'.repeat(32),
      TOTP_ENCRYPTION_KEY: 'b'.repeat(32),
      REDIS_URL: 'rediss://cache.example.internal:6380',
    }),
  );
});

test('CSRF tokens remain valid across simulated server restart with same persistent secret', () => {
  const persistentSecret = 'persistent-csrf-hmac-secret-32-bytes-minimum';
  setSecretForTesting('CSRF_SECRET', persistentSecret);

  const token = issueCsrfToken();
  assert.equal(verifyCsrfToken(token), true);

  // Simulate another server instance / restart initialized with the same persistent secret
  setSecretForTesting('CSRF_SECRET', persistentSecret);
  assert.equal(verifyCsrfToken(token), true);

  // Tampering with signature or timestamp must be rejected
  const parts = token.split('.');
  const tamperedSig = `${parts[0]}.${parts[1]}.${'0'.repeat(64)}`;
  assert.equal(verifyCsrfToken(tamperedSig), false);

  // Different secret invalidates token
  setSecretForTesting('CSRF_SECRET', 'completely-different-secret-value-over-32-chars');
  assert.equal(verifyCsrfToken(token), false);
});

test('CSRF middleware blocks origin mismatches and missing tokens, allows valid token', () => {
  setSecretForTesting('CSRF_SECRET', 'csrf-test-secret-with-plenty-of-entropy-1234');
  const validToken = issueCsrfToken();

  const makeRes = () => {
    const out = { statusCode: 200, body: null as unknown };
    const res = {
      status(code: number) {
        out.statusCode = code;
        return res;
      },
      json(payload: unknown) {
        out.body = payload;
        return res;
      },
    } as unknown as Response;
    return { res, out };
  };

  // Origin mismatch -> 403
  {
    let nextCalled = false;
    const { res, out } = makeRes();
    const req = {
      method: 'POST',
      headers: {
        origin: 'https://evil.example.com',
        host: 'cipherpix.example.com',
        'x-csrf-token': validToken,
      },
    } as unknown as Request;
    csrfProtection(req, res, (() => {
      nextCalled = true;
    }) as NextFunction);
    assert.equal(nextCalled, false);
    assert.equal(out.statusCode, 403);
  }

  // Missing CSRF token -> 403
  {
    let nextCalled = false;
    const { res, out } = makeRes();
    const req = {
      method: 'POST',
      headers: {
        origin: 'https://cipherpix.example.com',
        host: 'cipherpix.example.com',
      },
    } as unknown as Request;
    csrfProtection(req, res, (() => {
      nextCalled = true;
    }) as NextFunction);
    assert.equal(nextCalled, false);
    assert.equal(out.statusCode, 403);
  }

  // Matching origin + valid CSRF token -> passes
  {
    let nextCalled = false;
    const { res } = makeRes();
    const req = {
      method: 'POST',
      headers: {
        origin: 'https://cipherpix.example.com',
        host: 'cipherpix.example.com',
        'x-csrf-token': validToken,
      },
    } as unknown as Request;
    csrfProtection(req, res, (() => {
      nextCalled = true;
    }) as NextFunction);
    assert.equal(nextCalled, true);
  }
});

test('TOTP secret AES-256-GCM encryption persists across restarts and rejects tampered auth tags', () => {
  const totpKey = 'persistent-totp-aes-256-gcm-master-secret-32b';
  setSecretForTesting('TOTP_ENCRYPTION_KEY', totpKey);

  const secret = generateBase32Secret();
  const encrypted = encryptTotpSecret(secret);

  // Simulate process restart with same persistent secret
  setSecretForTesting('TOTP_ENCRYPTION_KEY', totpKey);
  const decrypted = decryptTotpSecret(encrypted);
  assert.equal(decrypted, secret);

  // Tampered ciphertext/tag must throw
  const [iv, enc, tag] = encrypted.split('.');
  const flippedTag = Buffer.from(tag, 'base64');
  flippedTag[0] ^= 0xff;
  assert.throws(() => decryptTotpSecret(`${iv}.${enc}.${flippedTag.toString('base64')}`));

  // Non-6-digit code fails verification
  assert.equal(verifyTotpCode(secret, 'abcdef'), false);
});

test('SPKI verification validates genuine EC P-256 keys and rejects fingerprint spoofing', () => {
  const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const spkiB64 = spkiDer.toString('base64');
  const expectedHex = crypto.createHash('sha256').update(spkiDer).digest('hex').toUpperCase();
  const formattedFp = expectedHex.match(/.{1,4}/g)!.join(' ');

  const ok = verifySpkiAndFingerprint(spkiB64, formattedFp);
  assert.equal(ok.valid, true);
  if (ok.valid) {
    assert.equal(ok.canonicalFingerprint, formattedFp);
  }

  // Spoofed fingerprint mismatch must fail
  const spoofed = verifySpkiAndFingerprint(spkiB64, '0000 1111 2222 3333 '.repeat(4).trim());
  assert.equal(spoofed.valid, false);

  // Non-P-256 curve (e.g., secp384r1) must fail
  const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const p384B64 = p384.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  assert.equal(verifySpkiAndFingerprint(p384B64).valid, false);
});

test('PNG validation rejects HTML/text/JPEG spoofing and accepts real PNG headers', () => {
  const validPngStub = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    Buffer.alloc(64, 0),
  ]);
  assert.equal(isValidPngBuffer(validPngStub), true);

  assert.equal(isValidPngBuffer(Buffer.from('<script>alert(1)</script>'.repeat(4))), false);
  assert.equal(isValidPngBuffer(Buffer.from([0xff, 0xd8, 0xff, 0xe0, ...new Array(70).fill(0)])), false);
});

test('Webhook SSRF guard blocks loopback, metadata IP, and private LAN targets', () => {
  assert.equal(isSafeWebhookUrl('http://127.0.0.1:8080/hook', true), false);
  assert.equal(isSafeWebhookUrl('http://169.254.169.254/latest/meta-data/'), false);
  assert.equal(isSafeWebhookUrl('https://localhost/webhook'), false);
  assert.equal(isSafeWebhookUrl('https://10.0.0.5/webhook'), false);
  assert.equal(isSafeWebhookUrl('https://192.168.1.10/webhook'), false);
  assert.equal(isSafeWebhookUrl('https://internal.service.local/hook'), false);
  assert.equal(isSafeWebhookUrl('https://hooks.example.com/cipherpix-notify'), true);
});

test('Strict username format blocks injection or empty handles', () => {
  assert.equal(isValidUsername('alice_ops-1'), true);
  assert.equal(isValidUsername('ab'), false);
  assert.equal(isValidUsername('alice<script>'), false);
  assert.equal(isValidUsername('alice@bad'), false);
});

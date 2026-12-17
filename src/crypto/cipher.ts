import {
  AUTH_TAG_LENGTH,
  DecryptedEnvelope,
  DecryptionFailedError,
  EncryptionMode,
  IV_LENGTH,
  PACKET_VERSION,
  buildPacketAad,
  decodeEnvelope,
  encodeEnvelope,
  packPacket,
  parsePacket,
} from './packet';

export const PBKDF2_ITERATIONS = 600_000;
const ECDH_HKDF_INFO = new TextEncoder().encode('CipherPix-ECDH-AES256GCM-v1');

function getCrypto(): Crypto {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is unavailable in this environment.');
  }
  return globalThis.crypto;
}

export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  const cryptoApi = getCrypto();
  const MAX_CHUNK = 65536;
  for (let offset = 0; offset < length; offset += MAX_CHUNK) {
    const slice = buf.subarray(offset, Math.min(length, offset + MAX_CHUNK));
    cryptoApi.getRandomValues(slice);
  }
  return buf;
}

export async function generateReceiptProof(): Promise<{
  receiptToken: string;
  receiptSha256: string;
}> {
  const raw = randomBytes(32);
  const receiptToken = toBase64Url(raw);
  const tokenBytes = new TextEncoder().encode(receiptToken);
  const digest = await getCrypto().subtle.digest('SHA-256', toArrayBuffer(tokenBytes));
  const receiptSha256 = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return { receiptToken, receiptSha256 };
}

export function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64url.length + 3) % 4);
  return fromBase64(padded);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function deriveAesKeyFromPassphrase(
  passphrase: string,
  salt: Uint8Array,
  iterations = PBKDF2_ITERATIONS,
  usages: KeyUsage[] = ['encrypt', 'decrypt'],
): Promise<CryptoKey> {
  const subtle = getCrypto().subtle;
  const keyMaterial = await subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(salt),
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  );
}

function splitCiphertextAndTag(combined: ArrayBuffer): {
  ciphertext: Uint8Array;
  authTag: Uint8Array;
} {
  const full = new Uint8Array(combined);
  if (full.length < AUTH_TAG_LENGTH) {
    throw new Error('AES-GCM output shorter than auth tag.');
  }
  return {
    ciphertext: full.slice(0, full.length - AUTH_TAG_LENGTH),
    authTag: full.slice(full.length - AUTH_TAG_LENGTH),
  };
}

function combineCiphertextAndTag(ciphertext: Uint8Array, authTag: Uint8Array): ArrayBuffer {
  const combined = new Uint8Array(ciphertext.length + authTag.length);
  combined.set(ciphertext, 0);
  combined.set(authTag, ciphertext.length);
  return combined.buffer;
}

export async function computeKeyFingerprint(publicKeySpkiBase64: string): Promise<string> {
  const spkiBytes = fromBase64(publicKeySpkiBase64);
  const digest = await getCrypto().subtle.digest('SHA-256', toArrayBuffer(spkiBytes));
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join('');
  return hex.match(/.{1,4}/g)?.join(' ') ?? hex;
}

export interface EncryptedPrivateKeyBackup {
  version: 1;
  algorithm: 'ECDH-P256';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  salt: string;
  iv: string;
  wrappedKey: string;
  publicKeySpki: string;
  fingerprint: string;
  createdAt: string;
}

export async function generateIdentityKeyPair(): Promise<{
  publicKeySpki: string;
  fingerprint: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}> {
  const subtle = getCrypto().subtle;
  const pair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const spki = await subtle.exportKey('spki', pair.publicKey);
  const publicKeySpki = toBase64(new Uint8Array(spki));
  const fingerprint = await computeKeyFingerprint(publicKeySpki);
  return {
    publicKeySpki,
    fingerprint,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
  };
}

function buildBackupAad(params: {
  version: number;
  algorithm: string;
  kdf: string;
  iterations: number;
  publicKeySpki: string;
  fingerprint: string;
}): Uint8Array {
  return new TextEncoder().encode(
    `CipherPix-KeyBackup|${params.version}|${params.algorithm}|${params.kdf}|${params.iterations}|${params.publicKeySpki}|${params.fingerprint}`,
  );
}

export async function wrapPrivateKeyWithPassword(
  privateKey: CryptoKey,
  publicKeySpki: string,
  password: string,
  iterations = PBKDF2_ITERATIONS,
): Promise<EncryptedPrivateKeyBackup> {
  if (iterations < PBKDF2_ITERATIONS) {
    throw new Error(`PBKDF2 iterations must be at least ${PBKDF2_ITERATIONS}.`);
  }
  const subtle = getCrypto().subtle;
  const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', privateKey));
  const salt = randomBytes(16);
  const iv = randomBytes(IV_LENGTH);
  const fingerprint = await computeKeyFingerprint(publicKeySpki);
  const aad = buildBackupAad({
    version: 1,
    algorithm: 'ECDH-P256',
    kdf: 'PBKDF2-SHA256',
    iterations,
    publicKeySpki,
    fingerprint,
  });
  try {
    const aesKey = await deriveAesKeyFromPassphrase(password, salt, iterations, ['encrypt']);
    const encrypted = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      aesKey,
      toArrayBuffer(pkcs8),
    );
    return {
      version: 1,
      algorithm: 'ECDH-P256',
      kdf: 'PBKDF2-SHA256',
      iterations,
      salt: toBase64(salt),
      iv: toBase64(iv),
      wrappedKey: toBase64(new Uint8Array(encrypted)),
      publicKeySpki,
      fingerprint,
      createdAt: new Date().toISOString(),
    };
  } finally {
    pkcs8.fill(0);
  }
}

export async function unwrapPrivateKeyWithPassword(
  backup: EncryptedPrivateKeyBackup,
  password: string,
): Promise<{ privateKey: CryptoKey; publicKeySpki: string; fingerprint: string }> {
  if (
    backup.version !== 1 ||
    backup.algorithm !== 'ECDH-P256' ||
    backup.kdf !== 'PBKDF2-SHA256'
  ) {
    throw new DecryptionFailedError('Unsupported or tampered key backup format.');
  }
  if (!Number.isInteger(backup.iterations) || backup.iterations < PBKDF2_ITERATIONS) {
    throw new DecryptionFailedError(
      `Key backup iteration count below required ${PBKDF2_ITERATIONS} minimum.`,
    );
  }

  const canonicalFingerprint = await computeKeyFingerprint(backup.publicKeySpki);
  if (canonicalFingerprint !== backup.fingerprint) {
    throw new DecryptionFailedError('Key backup fingerprint does not match its public key.');
  }

  const subtle = getCrypto().subtle;
  const salt = fromBase64(backup.salt);
  const iv = fromBase64(backup.iv);
  const wrapped = fromBase64(backup.wrappedKey);
  const aad = buildBackupAad({
    version: backup.version,
    algorithm: backup.algorithm,
    kdf: backup.kdf,
    iterations: backup.iterations,
    publicKeySpki: backup.publicKeySpki,
    fingerprint: backup.fingerprint,
  });

  const aesKey = await deriveAesKeyFromPassphrase(
    password,
    salt,
    backup.iterations,
    ['decrypt'],
  );
  try {
    const pkcs8 = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      aesKey,
      toArrayBuffer(wrapped),
    );
    const privateKey = await subtle.importKey(
      'pkcs8',
      pkcs8,
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveBits'],
    );
    // Verify unwrapped private key public point (x, y) matches backup.publicKeySpki
    const privJwk = await subtle.exportKey('jwk', privateKey);
    const pubKey = await subtle.importKey(
      'spki',
      toArrayBuffer(fromBase64(backup.publicKeySpki)),
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      [],
    );
    const pubJwk = await subtle.exportKey('jwk', pubKey);
    if (
      privJwk.kty !== 'EC' ||
      privJwk.crv !== 'P-256' ||
      privJwk.x !== pubJwk.x ||
      privJwk.y !== pubJwk.y
    ) {
      throw new Error('Public/private key mismatch in backup.');
    }
    return {
      privateKey,
      publicKeySpki: backup.publicKeySpki,
      fingerprint: backup.fingerprint,
    };
  } catch (err) {
    if (err instanceof DecryptionFailedError) throw err;
    throw new DecryptionFailedError('Incorrect vault password — unable to unlock private key.');
  }
}

export async function encryptWithPassphrase(
  envelope: DecryptedEnvelope,
  passphrase: string,
  options?: { burnHint?: boolean; iterations?: number },
): Promise<Uint8Array> {
  if (!passphrase) {
    throw new Error('Passphrase is required.');
  }
  const subtle = getCrypto().subtle;
  const salt = randomBytes(16);
  const iv = randomBytes(IV_LENGTH);
  const flags =
    (envelope.attachment || envelope.largeAttachment ? 1 : 0) | (options?.burnHint ? 2 : 0);
  const aad = buildPacketAad({
    version: PACKET_VERSION,
    mode: EncryptionMode.Passphrase,
    flags,
    salt,
    iv,
  });
  const key = await deriveAesKeyFromPassphrase(
    passphrase,
    salt,
    options?.iterations ?? PBKDF2_ITERATIONS,
    ['encrypt'],
  );
  const plaintext = encodeEnvelope(envelope);
  const combined = await subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    },
    key,
    toArrayBuffer(plaintext),
  );
  const { ciphertext, authTag } = splitCiphertextAndTag(combined);
  return packPacket({
    mode: EncryptionMode.Passphrase,
    flags,
    salt,
    iv,
    ciphertext,
    authTag,
  });
}

export async function decryptWithPassphrase(
  packetBytes: Uint8Array,
  passphrase: string,
  iterations = PBKDF2_ITERATIONS,
): Promise<DecryptedEnvelope> {
  const parsed = parsePacket(packetBytes);
  if (parsed.mode !== EncryptionMode.Passphrase) {
    throw new DecryptionFailedError(
      'This image was not encrypted with a passphrase. Switch to Receiver Key or Link mode.',
    );
  }
  const aad = buildPacketAad({
    version: parsed.version,
    mode: parsed.mode,
    flags: parsed.flags,
    salt: parsed.salt,
    iv: parsed.iv,
  });
  const key = await deriveAesKeyFromPassphrase(passphrase, parsed.salt, iterations, ['decrypt']);
  try {
    const plaintext = await getCrypto().subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(parsed.iv),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      key,
      combineCiphertextAndTag(parsed.ciphertext, parsed.authTag),
    );
    return decodeEnvelope(new Uint8Array(plaintext));
  } catch {
    throw new DecryptionFailedError();
  }
}

async function deriveEcdhSharedAesKey(
  privateKey: CryptoKey,
  peerPublicKey: CryptoKey,
  hkdfSalt: Uint8Array,
  usage: 'encrypt' | 'decrypt',
): Promise<CryptoKey> {
  const subtle = getCrypto().subtle;
  const sharedBits = await subtle.deriveBits(
    { name: 'ECDH', public: peerPublicKey },
    privateKey,
    256,
  );
  const hkdfKey = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(hkdfSalt),
      info: toArrayBuffer(ECDH_HKDF_INFO),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

export async function encryptForReceiver(
  envelope: DecryptedEnvelope,
  recipientPublicKeySpkiBase64: string,
  options?: { burnHint?: boolean },
): Promise<Uint8Array> {
  const subtle = getCrypto().subtle;
  const recipientPub = await subtle.importKey(
    'spki',
    toArrayBuffer(fromBase64(recipientPublicKeySpkiBase64)),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );

  const ephemeral = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const ephemeralRaw = new Uint8Array(await subtle.exportKey('raw', ephemeral.publicKey));
  const aesKey = await deriveEcdhSharedAesKey(
    ephemeral.privateKey,
    recipientPub,
    ephemeralRaw,
    'encrypt',
  );

  const iv = randomBytes(IV_LENGTH);
  const flags =
    (envelope.attachment || envelope.largeAttachment ? 1 : 0) | (options?.burnHint ? 2 : 0);
  const aad = buildPacketAad({
    version: PACKET_VERSION,
    mode: EncryptionMode.ReceiverKey,
    flags,
    salt: ephemeralRaw,
    iv,
  });
  const plaintext = encodeEnvelope(envelope);
  const combined = await subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    },
    aesKey,
    toArrayBuffer(plaintext),
  );
  const { ciphertext, authTag } = splitCiphertextAndTag(combined);

  return packPacket({
    mode: EncryptionMode.ReceiverKey,
    flags,
    salt: ephemeralRaw,
    iv,
    ciphertext,
    authTag,
  });
}

export async function decryptWithReceiverKey(
  packetBytes: Uint8Array,
  recipientPrivateKey: CryptoKey,
): Promise<DecryptedEnvelope> {
  const parsed = parsePacket(packetBytes);
  if (parsed.mode !== EncryptionMode.ReceiverKey) {
    throw new DecryptionFailedError(
      'This image was not encrypted with Receiver Key (ECDH). Try Passphrase or Link Key mode.',
    );
  }
  if (parsed.salt.length !== 65 || parsed.salt[0] !== 0x04) {
    throw new DecryptionFailedError('Invalid sender ephemeral public key format in packet.');
  }
  const subtle = getCrypto().subtle;
  let ephemeralPub: CryptoKey;
  try {
    ephemeralPub = await subtle.importKey(
      'raw',
      toArrayBuffer(parsed.salt),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    );
  } catch {
    throw new DecryptionFailedError('Invalid sender ephemeral public key in packet.');
  }

  const aesKey = await deriveEcdhSharedAesKey(
    recipientPrivateKey,
    ephemeralPub,
    parsed.salt,
    'decrypt',
  );
  const aad = buildPacketAad({
    version: parsed.version,
    mode: parsed.mode,
    flags: parsed.flags,
    salt: parsed.salt,
    iv: parsed.iv,
  });

  try {
    const plaintext = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(parsed.iv),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      aesKey,
      combineCiphertextAndTag(parsed.ciphertext, parsed.authTag),
    );
    return decodeEnvelope(new Uint8Array(plaintext));
  } catch {
    throw new DecryptionFailedError(
      'Decryption failed: this private key cannot unlock the message.',
    );
  }
}

export async function encryptForLinkFragment(
  envelope: DecryptedEnvelope,
  options?: { burnHint?: boolean },
): Promise<{ packetBytes: Uint8Array; keyBase64Url: string }> {
  const subtle = getCrypto().subtle;
  const rawKey = randomBytes(32);
  const aesKey = await subtle.importKey('raw', toArrayBuffer(rawKey), 'AES-GCM', false, [
    'encrypt',
  ]);
  const keyBase64Url = toBase64Url(rawKey);
  rawKey.fill(0);
  const iv = randomBytes(IV_LENGTH);
  const flags =
    (envelope.attachment || envelope.largeAttachment ? 1 : 0) | (options?.burnHint ? 2 : 0);
  const salt = new Uint8Array(0);
  const aad = buildPacketAad({
    version: PACKET_VERSION,
    mode: EncryptionMode.LinkFragment,
    flags,
    salt,
    iv,
  });
  const plaintext = encodeEnvelope(envelope);
  const combined = await subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    },
    aesKey,
    toArrayBuffer(plaintext),
  );
  const { ciphertext, authTag } = splitCiphertextAndTag(combined);

  return {
    packetBytes: packPacket({
      mode: EncryptionMode.LinkFragment,
      flags,
      salt,
      iv,
      ciphertext,
      authTag,
    }),
    keyBase64Url,
  };
}

export async function decryptWithLinkFragment(
  packetBytes: Uint8Array,
  keyBase64Url: string,
): Promise<DecryptedEnvelope> {
  const parsed = parsePacket(packetBytes);
  if (parsed.mode !== EncryptionMode.LinkFragment) {
    throw new DecryptionFailedError('This image is not a fragment-key secure link.');
  }
  const rawKey = fromBase64Url(keyBase64Url.trim());
  if (rawKey.length !== 32) {
    rawKey.fill(0);
    throw new DecryptionFailedError('Invalid link decryption key length.');
  }
  const subtle = getCrypto().subtle;
  const aesKey = await subtle.importKey('raw', toArrayBuffer(rawKey), 'AES-GCM', false, [
    'decrypt',
  ]);
  rawKey.fill(0);
  const aad = buildPacketAad({
    version: parsed.version,
    mode: parsed.mode,
    flags: parsed.flags,
    salt: parsed.salt,
    iv: parsed.iv,
  });
  try {
    const plaintext = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(parsed.iv),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      aesKey,
      combineCiphertextAndTag(parsed.ciphertext, parsed.authTag),
    );
    return decodeEnvelope(new Uint8Array(plaintext));
  } catch {
    throw new DecryptionFailedError('Link decryption failed: invalid or tampered fragment key.');
  }
}

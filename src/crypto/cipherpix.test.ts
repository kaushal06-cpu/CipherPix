import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PBKDF2_ITERATIONS,
  decryptWithLinkFragment,
  decryptWithPassphrase,
  decryptWithReceiverKey,
  encryptForLinkFragment,
  encryptForReceiver,
  encryptWithPassphrase,
  generateIdentityKeyPair,
  generateReceiptProof,
  unwrapPrivateKeyWithPassword,
  wrapPrivateKeyWithPassword,
} from './cipher';
import { DecryptionFailedError, ImageCorruptedError, crc32 } from './packet';
import {
  calculateLsbCapacityBytes,
  encodeLsbPixels,
  encodeNoisePixels,
  extractPacketFromRgbaAuto,
} from './stego';

test('PBKDF2 iteration count meets 600k+ security requirement', () => {
  assert.ok(PBKDF2_ITERATIONS >= 600_000);
});

test('Passphrase round-trip: encrypt -> noise PNG pixels -> extract -> decrypt', async () => {
  const receipt = await generateReceiptProof();
  assert.match(receipt.receiptSha256, /^[a-f0-9]{64}$/);
  const envelope = {
    message: 'Meet at Pier 14 at 19:30 UTC. Bring the hardware token.',
    createdAt: 1765800000000,
    receiptToken: receipt.receiptToken,
  };
  const passphrase = 'correct-horse-battery-staple-99';

  const packet = await encryptWithPassphrase(envelope, passphrase);
  const pixelImg = encodeNoisePixels(packet);
  assert.ok(pixelImg.width >= 64 && pixelImg.height >= 64);

  const extracted = extractPacketFromRgbaAuto(pixelImg.rgba);
  assert.equal(extracted.carrier, 'noise');

  const decrypted = await decryptWithPassphrase(extracted.packetBytes, passphrase);
  assert.equal(decrypted.message, envelope.message);
  assert.equal(decrypted.createdAt, envelope.createdAt);
  assert.equal(decrypted.receiptToken, receipt.receiptToken);
});

test('Wrong passphrase fails AES-GCM authentication tag verification cleanly', async () => {
  const packet = await encryptWithPassphrase(
    { message: 'Top secret payload', createdAt: 1765800000000 },
    'right-passphrase-!23',
  );
  const pixelImg = encodeNoisePixels(packet);
  const extracted = extractPacketFromRgbaAuto(pixelImg.rgba);

  await assert.rejects(
    () => decryptWithPassphrase(extracted.packetBytes, 'wrong-passphrase-!23'),
    (err: unknown) => err instanceof DecryptionFailedError,
  );
});

test('Tampering with packet header flags with recomputed CRC32 still fails AES-GCM AAD verification', async () => {
  const { packetBytes, keyBase64Url } = await encryptForLinkFragment({
    message: 'Header AAD integrity test',
    createdAt: 1765800000000,
  });

  // Flip a header flag bit (offset 6) and recompute CRC32 to simulate a header-tampering attacker
  const tampered = new Uint8Array(packetBytes);
  tampered[6] ^= 0x02;
  const bodyEnd = tampered.length - 4;
  const newCrc = crc32(tampered.subarray(0, bodyEnd));
  new DataView(tampered.buffer).setUint32(bodyEnd, newCrc, false);

  await assert.rejects(
    () => decryptWithLinkFragment(tampered, keyBase64Url),
    (err: unknown) => err instanceof DecryptionFailedError,
  );
});

test('Noise PNG whitens CPIX magic bytes so no deterministic header appears in leading RGB pixels', async () => {
  const { packetBytes } = await encryptForLinkFragment({
    message: 'Same plaintext check',
    createdAt: 1765800000000,
  });

  const img1 = encodeNoisePixels(packetBytes);
  const img2 = encodeNoisePixels(packetBytes);

  const rgbHead1: number[] = [];
  const rgbHead2: number[] = [];
  for (let p = 0; p < 12; p++) {
    rgbHead1.push(img1.rgba[p * 4], img1.rgba[p * 4 + 1], img1.rgba[p * 4 + 2]);
    rgbHead2.push(img2.rgba[p * 4], img2.rgba[p * 4 + 1], img2.rgba[p * 4 + 2]);
  }

  // Raw CPIX magic bytes (0x43, 0x50, 0x49, 0x58) must not appear unmasked in the leading pixels
  const hasVisibleMagic = (bytes: number[]) =>
    bytes.some(
      (b, idx) =>
        b === 0x43 &&
        bytes[idx + 1] === 0x50 &&
        bytes[idx + 2] === 0x49 &&
        bytes[idx + 3] === 0x58,
    );
  assert.equal(hasVisibleMagic(rgbHead1), false);
  assert.equal(hasVisibleMagic(rgbHead2), false);

  // Different carrier nonces ensure identical packets render different leading pixels
  assert.notDeepEqual(rgbHead1, rgbHead2);
});

test('Receiver-key ECDH P-256 round-trip with encrypted private key backup/restore & wrong-key rejection', async () => {
  const alice = await generateIdentityKeyPair();
  const mallory = await generateIdentityKeyPair();

  const backup = await wrapPrivateKeyWithPassword(
    alice.privateKey,
    alice.publicKeySpki,
    'alice-vault-password',
  );
  const restored = await unwrapPrivateKeyWithPassword(backup, 'alice-vault-password');
  assert.equal(restored.fingerprint, alice.fingerprint);

  await assert.rejects(
    () => unwrapPrivateKeyWithPassword(backup, 'bad-vault-password'),
    (err: unknown) => err instanceof DecryptionFailedError,
  );

  const attachmentBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
  const packet = await encryptForReceiver(
    {
      message: 'Blueprint attached.',
      createdAt: 1765800000000,
      attachment: {
        name: 'blueprint.pdf',
        mimeType: 'application/pdf',
        size: attachmentBytes.length,
        data: attachmentBytes,
      },
    },
    alice.publicKeySpki,
  );

  const pixelImg = encodeNoisePixels(packet);
  const extracted = extractPacketFromRgbaAuto(pixelImg.rgba);

  const decrypted = await decryptWithReceiverKey(extracted.packetBytes, restored.privateKey);
  assert.equal(decrypted.message, 'Blueprint attached.');
  assert.equal(decrypted.attachment?.name, 'blueprint.pdf');
  assert.deepEqual(decrypted.attachment?.data, attachmentBytes);

  await assert.rejects(
    () => decryptWithReceiverKey(extracted.packetBytes, mallory.privateKey),
    (err: unknown) => err instanceof DecryptionFailedError,
  );
});

test('LSB steganography disguise round-trip & capacity check', async () => {
  const width = 128;
  const height = 128;
  const coverRgba = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < coverRgba.length; i += 4) {
    coverRgba[i] = 120;
    coverRgba[i + 1] = 150;
    coverRgba[i + 2] = 190;
    coverRgba[i + 3] = 255;
  }

  const capacity1Bit = calculateLsbCapacityBytes(width, height, 1);
  assert.equal(capacity1Bit, Math.floor((128 * 128 * 3) / 8) - 20);

  const { packetBytes, keyBase64Url } = await encryptForLinkFragment({
    message: 'Hidden inside a harmless landscape cover photo.',
    createdAt: 1765800000000,
  });

  const disguised = encodeLsbPixels(coverRgba, width, height, packetBytes, 1);
  assert.equal(disguised.carrier, 'lsb-1');

  for (let i = 0; i < coverRgba.length; i += 4) {
    assert.ok(Math.abs(disguised.rgba[i] - coverRgba[i]) <= 1);
    assert.ok(Math.abs(disguised.rgba[i + 1] - coverRgba[i + 1]) <= 1);
    assert.ok(Math.abs(disguised.rgba[i + 2] - coverRgba[i + 2]) <= 1);
  }

  const extracted = extractPacketFromRgbaAuto(disguised.rgba);
  assert.equal(extracted.carrier, 'lsb-1');

  const decrypted = await decryptWithLinkFragment(extracted.packetBytes, keyBase64Url);
  assert.equal(decrypted.message, 'Hidden inside a harmless landscape cover photo.');
});

test('Simulated social media image compression triggers ImageCorruptedError', async () => {
  const packet = await encryptWithPassphrase(
    { message: 'Do not compress me via WhatsApp', createdAt: 1765800000000 },
    'test-passphrase',
  );
  const pixelImg = encodeNoisePixels(packet);

  const corrupted = new Uint8ClampedArray(pixelImg.rgba);
  corrupted[12] = (corrupted[12] + 7) & 0xff;
  corrupted[13] = (corrupted[13] ^ 0x15) & 0xff;

  assert.throws(
    () => extractPacketFromRgbaAuto(corrupted),
    (err: unknown) => err instanceof ImageCorruptedError,
  );
});

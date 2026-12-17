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
  analyzeStegoResistance,
  calculateLsbCapacityBytes,
  decodeAdaptiveLsbPixels,
  encodeAdaptiveLsbPixels,
  encodeLsbPixels,
  encodeNoisePixels,
  extractPacketFromRgbaAuto,
} from './stego';
import {
  createSampleCoverWavBytes,
  decodeWavBytesToPacket,
  encodePacketToLsbWavBytes,
  encodePacketToPcmWavBytes,
  parseWavBytes,
} from './audioCodec';
import {
  encodePacketIntoMp4Bytes,
  encodePacketIntoWebmBytes,
  extractPacketFromVideoBytesAuto,
} from './videoCodec';
import {
  extractFragmentKeyFromHash,
  normalizeFragmentKeyInput,
  validateLinkFragmentKey,
} from '../lib/fragmentKey';
import {
  INLINE_ATTACHMENT_MAX_BYTES,
  MAX_ATTACHMENT_BYTES,
  decryptLargeFile,
  encryptLargeFile,
  formatByteSize,
  inferAttachmentMedia,
} from './largeFileCodec';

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
  assert.notDeepEqual(rgbHead1, rgbHead2);
});

test('Receiver-key ECDH P-256 round-trip, backup AAD & downgrade protection, and wrong-key rejection', async () => {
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

  // Tampering with iteration count (downgrade attack) must be rejected
  await assert.rejects(
    () =>
      unwrapPrivateKeyWithPassword(
        { ...backup, iterations: 10 },
        'alice-vault-password',
      ),
    (err: unknown) => err instanceof DecryptionFailedError,
  );

  // Substituting publicKeySpki + matching fingerprint must fail backup AAD / point verification
  await assert.rejects(
    () =>
      unwrapPrivateKeyWithPassword(
        {
          ...backup,
          publicKeySpki: mallory.publicKeySpki,
          fingerprint: mallory.fingerprint,
        },
        'alice-vault-password',
      ),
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

  const extracted = extractPacketFromRgbaAuto(disguised.rgba, width, height);
  assert.equal(extracted.carrier, 'lsb-1');

  const decrypted = await decryptWithLinkFragment(extracted.packetBytes, keyBase64Url);
  assert.equal(decrypted.message, 'Hidden inside a harmless landscape cover photo.');
});

test('Adaptive edge-aware LSB round-trips cleanly and keeps smooth cover regions undisturbed', async () => {
  const width = 160;
  const height = 120;
  const coverRgba = new Uint8ClampedArray(width * height * 4);

  // Top half: smooth sky gradient; bottom half: high-contrast textured ridge pattern
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const base = (y * width + x) * 4;
      if (y < 60) {
        coverRgba[base] = 30;
        coverRgba[base + 1] = 80;
        coverRgba[base + 2] = 160;
      } else {
        const edge = ((x + y) & 1) === 0 ? 40 : 210;
        coverRgba[base] = edge;
        coverRgba[base + 1] = (edge + 30) & 0xff;
        coverRgba[base + 2] = 255 - edge;
      }
      coverRgba[base + 3] = 255;
    }
  }

  const { packetBytes, keyBase64Url } = await encryptForLinkFragment({
    message: 'Edge-targeted adaptive payload.',
    createdAt: 1765800000000,
  });

  const adaptive = encodeAdaptiveLsbPixels(coverRgba, width, height, packetBytes);
  assert.equal(adaptive.carrier, 'lsb-adaptive');

  const directExtracted = decodeAdaptiveLsbPixels(adaptive.rgba, width, height);
  const autoExtracted = extractPacketFromRgbaAuto(adaptive.rgba, width, height);
  assert.equal(autoExtracted.carrier, 'lsb-adaptive');

  const decrypted = await decryptWithLinkFragment(directExtracted, keyBase64Url);
  assert.equal(decrypted.message, 'Edge-targeted adaptive payload.');

  const adaptiveAnalysis = analyzeStegoResistance(adaptive.rgba, width, height, coverRgba);
  const seq = encodeLsbPixels(coverRgba, width, height, packetBytes, 1);
  const seqAnalysis = analyzeStegoResistance(seq.rgba, width, height, coverRgba);

  assert.equal(adaptiveAnalysis.smoothRegionModifiedPct, 0);
  assert.ok((seqAnalysis.smoothRegionModifiedPct ?? 0) > 0);
  assert.equal(adaptiveAnalysis.edgePixelCoveragePct, 100);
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

test('Audio WAV PCM & Cover LSB round-trip, SNR quality, and corruption rejection', async () => {
  const { packetBytes, keyBase64Url } = await encryptForLinkFragment({
    message: 'Audio carrier secret payload via WAV PCM and LSB!',
    createdAt: 1765800000000,
  });

  // 1. Direct 16-bit PCM WAV carrier
  const pcmEncoded = encodePacketToPcmWavBytes(packetBytes, 44100);
  assert.equal(pcmEncoded.carrier, 'audio-pcm');
  // Must not expose raw CPIX magic in WAV data bytes
  const dataSlice = pcmEncoded.wavBytes.subarray(44, 120);
  let foundRawMagic = false;
  for (let i = 0; i + 4 <= dataSlice.length; i++) {
    if (
      dataSlice[i] === 0x43 &&
      dataSlice[i + 1] === 0x50 &&
      dataSlice[i + 2] === 0x49 &&
      dataSlice[i + 3] === 0x58
    ) {
      foundRawMagic = true;
    }
  }
  assert.equal(foundRawMagic, false);

  const decodedPcm = decodeWavBytesToPacket(pcmEncoded.wavBytes);
  assert.equal(decodedPcm.carrier, 'audio-pcm');
  const plainPcm = await decryptWithLinkFragment(decodedPcm.packetBytes, keyBase64Url);
  assert.equal(plainPcm.message, 'Audio carrier secret payload via WAV PCM and LSB!');

  // 2. Cover Audio 1-bit & 2-bit LSB steganography
  const coverWav = createSampleCoverWavBytes(2, 44100);
  const parsedCover = parseWavBytes(coverWav);
  const lsbEncoded = encodePacketToLsbWavBytes(
    parsedCover.samples,
    parsedCover.sampleRate,
    parsedCover.channels,
    packetBytes,
    1,
  );
  assert.equal(lsbEncoded.carrier, 'audio-lsb-1');
  assert.ok((lsbEncoded.analysis.snrDb ?? 0) >= 80);

  const parsedStego = parseWavBytes(lsbEncoded.wavBytes);
  for (let i = 0; i < parsedCover.samples.length; i++) {
    assert.ok(Math.abs(parsedStego.samples[i] - parsedCover.samples[i]) <= 1);
  }

  const decodedLsb = decodeWavBytesToPacket(lsbEncoded.wavBytes);
  assert.equal(decodedLsb.carrier, 'audio-lsb-1');
  const plainLsb = await decryptWithLinkFragment(decodedLsb.packetBytes, keyBase64Url);
  assert.equal(plainLsb.message, 'Audio carrier secret payload via WAV PCM and LSB!');

  // Simulated lossy audio corruption rejects cleanly
  const corruptedWav = new Uint8Array(lsbEncoded.wavBytes);
  corruptedWav[44] ^= 0xff;
  corruptedWav[45] ^= 0xff;
  assert.throws(
    () => decodeWavBytesToPacket(corruptedWav),
    (err: unknown) => err instanceof ImageCorruptedError,
  );
});

test('Video MP4 uuid box and WebM EBML Void (unknown & fixed Segment size) round-trip cleanly', async () => {
  const packet = await encryptWithPassphrase(
    { message: 'Video container encrypted dispatch #99', createdAt: 1765800000000 },
    'video-passphrase-2026',
  );

  // Minimal valid ISO BMFF MP4 (ftyp + moov + mdat)
  const makeBox = (type: string, body: Uint8Array) => {
    const out = new Uint8Array(8 + body.length);
    new DataView(out.buffer).setUint32(0, out.length, false);
    out.set([type.charCodeAt(0), type.charCodeAt(1), type.charCodeAt(2), type.charCodeAt(3)], 4);
    out.set(body, 8);
    return out;
  };
  const ftyp = makeBox('ftyp', new Uint8Array([0x69, 0x73, 0x6f, 0x6d, 0, 0, 0, 1]));
  const moov = makeBox('moov', new Uint8Array(16));
  const mdat = makeBox('mdat', new Uint8Array(32));
  const sampleMp4 = new Uint8Array(ftyp.length + moov.length + mdat.length);
  sampleMp4.set(ftyp, 0);
  sampleMp4.set(moov, ftyp.length);
  sampleMp4.set(mdat, ftyp.length + moov.length);

  const mp4Encoded = encodePacketIntoMp4Bytes(sampleMp4, packet);
  assert.equal(mp4Encoded.carrier, 'video-mp4');
  // Original MP4 bytes remain untouched at head
  assert.deepEqual(mp4Encoded.videoBytes.subarray(0, sampleMp4.length), sampleMp4);

  const mp4Extracted = extractPacketFromVideoBytesAuto(mp4Encoded.videoBytes);
  assert.equal(mp4Extracted.carrier, 'video-mp4');
  const mp4Plain = await decryptWithPassphrase(mp4Extracted.packetBytes, 'video-passphrase-2026');
  assert.equal(mp4Plain.message, 'Video container encrypted dispatch #99');

  // Minimal WebM with unknown-size Segment (MediaRecorder style: 0x01FFFFFFFFFFFFFF)
  const webmUnknownSeg = new Uint8Array([
    0x1a, 0x45, 0xdf, 0xa3, 0x8b, // EBML header (11 bytes payload)
    0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d, // DocType = "webm"
    0x42, 0x87, 0x81, 0x02, // DocTypeVersion = 2
    0x18, 0x53, 0x80, 0x67, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Segment (unknown size)
    0xec, 0x82, 0x00, 0x00, // dummy 2-byte Void
  ]);
  const webmEncoded1 = encodePacketIntoWebmBytes(webmUnknownSeg, packet);
  assert.equal(webmEncoded1.carrier, 'video-webm');
  const webmExt1 = extractPacketFromVideoBytesAuto(webmEncoded1.videoBytes);
  assert.equal(webmExt1.carrier, 'video-webm');
  const webmPlain1 = await decryptWithPassphrase(webmExt1.packetBytes, 'video-passphrase-2026');
  assert.equal(webmPlain1.message, 'Video container encrypted dispatch #99');

  // Minimal WebM with explicit finite Segment VINT size
  const webmFixedSeg = new Uint8Array([
    0x1a, 0x45, 0xdf, 0xa3, 0x8b,
    0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d,
    0x42, 0x87, 0x81, 0x02,
    0x18, 0x53, 0x80, 0x67, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, // Segment size = 4
    0xec, 0x82, 0x00, 0x00,
  ]);
  const webmEncoded2 = encodePacketIntoWebmBytes(webmFixedSeg, packet);
  const webmExt2 = extractPacketFromVideoBytesAuto(webmEncoded2.videoBytes);
  assert.equal(webmExt2.carrier, 'video-webm');
  const webmPlain2 = await decryptWithPassphrase(webmExt2.packetBytes, 'video-passphrase-2026');
  assert.equal(webmPlain2.message, 'Video container encrypted dispatch #99');
});

test('URL #k fragment extraction, normalization, validation, and decryption preserve exact key bytes', async () => {
  const sampleKey = 'j7z1oNuSQjzvLU0XNbzabzbD9vNK5RuZnqUPvzzmPSA';
  assert.equal(extractFragmentKeyFromHash(`#k=${sampleKey}`), sampleKey);
  assert.equal(extractFragmentKeyFromHash(`#foo=bar&k=${sampleKey}&baz=1`), sampleKey);
  assert.equal(extractFragmentKeyFromHash('#other=value'), null);
  assert.equal(extractFragmentKeyFromHash(''), null);

  assert.equal(normalizeFragmentKeyInput(`  ${sampleKey}  `), sampleKey);
  assert.equal(normalizeFragmentKeyInput(`#k=${sampleKey}`), sampleKey);
  assert.equal(normalizeFragmentKeyInput(`k=${sampleKey}`), sampleKey);
  assert.equal(
    normalizeFragmentKeyInput(`https://example.com/decrypt/JgAakcFfKGSqpLqcVE63EA#k=${sampleKey}`),
    sampleKey,
  );

  const validCheck = validateLinkFragmentKey(sampleKey);
  assert.equal(validCheck.valid, true);
  if (validCheck.valid) {
    assert.equal(validCheck.normalizedKey, sampleKey);
  }

  const missingCheck = validateLinkFragmentKey('   ');
  assert.equal(missingCheck.valid, false);
  if (!missingCheck.valid) {
    assert.match(missingCheck.error, /Missing #k fragment/);
  }

  const shortCheck = validateLinkFragmentKey('abc123');
  assert.equal(shortCheck.valid, false);

  const badCharCheck = validateLinkFragmentKey('invalid!key*with@symbols');
  assert.equal(badCharCheck.valid, false);

  // Full crypto round-trip using extracted/normalized key from simulated URL hash
  const { packetBytes, keyBase64Url } = await encryptForLinkFragment({
    message: 'Shared link #k decryption round-trip payload.',
    createdAt: 1765800000000,
  });
  const simulatedUrl = `https://example.com/decrypt/JgAakcFfKGSqpLqcVE63EA#k=${keyBase64Url}`;
  const hashPart = new URL(simulatedUrl).hash;
  const extracted = extractFragmentKeyFromHash(hashPart);
  assert.ok(extracted);
  const validated = validateLinkFragmentKey(extracted);
  assert.equal(validated.valid, true);
  if (validated.valid) {
    const decrypted = await decryptWithLinkFragment(packetBytes, validated.normalizedKey);
    assert.equal(decrypted.message, 'Shared link #k decryption round-trip payload.');
  }
});

test('Large attachment codec supports 10 GB capacity, multi-chunk AES-GCM round-trip, streaming sink, and tamper rejection', async () => {
  assert.equal(MAX_ATTACHMENT_BYTES, 10 * 1024 * 1024 * 1024);
  assert.equal(formatByteSize(10 * 1024 * 1024 * 1024), '10.00 GB');
  assert.equal(formatByteSize(2_600_000), '2.48 MB');

  const rawPayload = new Uint8Array(3500);
  for (let i = 0; i < rawPayload.length; i++) {
    rawPayload[i] = (i * 31 + 7) & 0xff;
  }
  const sourceBlob = new Blob([rawPayload], { type: 'application/octet-stream' });

  // Multi-chunk Blob encryption (4 chunks at 1024 bytes)
  const encrypted = await encryptLargeFile({
    file: sourceBlob,
    name: 'dataset-archive.tar.zst',
    mimeType: 'application/octet-stream',
    chunkSize: 1024,
  });

  assert.equal(encrypted.manifest.totalChunks, 4);
  assert.equal(encrypted.manifest.size, 3500);
  assert.ok(encrypted.encryptedBlob);

  // Wrap manifest inside an encrypted CipherPix PNG packet
  const packet = await encryptWithPassphrase(
    {
      message: 'See companion .cpix file',
      createdAt: 1765800000000,
      largeAttachment: encrypted.manifest,
    },
    'large-attachment-passphrase',
  );
  const img = encodeNoisePixels(packet);
  const extracted = extractPacketFromRgbaAuto(img.rgba);
  const envelope = await decryptWithPassphrase(
    extracted.packetBytes,
    'large-attachment-passphrase',
  );
  assert.equal(envelope.largeAttachment?.name, 'dataset-archive.tar.zst');

  // Decrypt multi-chunk .cpix companion file back to exact original bytes
  const decrypted = await decryptLargeFile({
    encryptedFile: encrypted.encryptedBlob!,
    manifest: envelope.largeAttachment!,
  });
  assert.ok(decrypted.decryptedBlob);
  const roundTripBytes = new Uint8Array(await decrypted.decryptedBlob!.arrayBuffer());
  assert.deepEqual(roundTripBytes, rawPayload);

  // Streaming writable sink mode produces identical decrypted bytes
  const streamedChunks: Uint8Array[] = [];
  let closed = false;
  await decryptLargeFile({
    encryptedFile: encrypted.encryptedBlob!,
    manifest: envelope.largeAttachment!,
    writable: {
      async write(data) {
        streamedChunks.push(new Uint8Array(data));
      },
      async close() {
        closed = true;
      },
    },
  });
  assert.equal(closed, true);
  assert.equal(streamedChunks.reduce((acc, c) => acc + c.length, 0), rawPayload.length);

  // Tampering with encrypted chunk bytes must fail AES-GCM verification
  const encBytes = new Uint8Array(await encrypted.encryptedBlob!.arrayBuffer());
  const tampered = new Uint8Array(encBytes);
  tampered[60] ^= 0xff;
  await assert.rejects(
    () =>
      decryptLargeFile({
        encryptedFile: new Blob([tampered]),
        manifest: envelope.largeAttachment!,
      }),
    (err: unknown) => err instanceof DecryptionFailedError,
  );

  // Truncated .cpix file must fail cleanly
  await assert.rejects(
    () =>
      decryptLargeFile({
        encryptedFile: new Blob([encBytes.subarray(0, encBytes.length - 20)]),
        manifest: envelope.largeAttachment!,
      }),
    (err: unknown) => err instanceof DecryptionFailedError,
  );
});

test('Attachment-only (empty message) video & audio files infer MIME types and round-trip cleanly', async () => {
  assert.equal(INLINE_ATTACHMENT_MAX_BYTES, 3_000_000);

  // Extension-based media inference even when browser supplies empty or octet-stream MIME
  assert.deepEqual(inferAttachmentMedia('clip.mp4', ''), {
    kind: 'video',
    mimeType: 'video/mp4',
  });
  assert.deepEqual(inferAttachmentMedia('recording.m4a', 'application/octet-stream'), {
    kind: 'audio',
    mimeType: 'audio/mp4',
  });
  assert.deepEqual(inferAttachmentMedia('voice.wav', 'audio/wav'), {
    kind: 'audio',
    mimeType: 'audio/wav',
  });
  assert.deepEqual(inferAttachmentMedia('photo.webp', ''), {
    kind: 'image',
    mimeType: 'image/webp',
  });

  // Video attachment with zero message text
  const fakeMp4 = new Uint8Array([
    0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x6d, 0x70, 0x34, 0x32,
  ]);
  const packet = await encryptWithPassphrase(
    {
      message: '',
      createdAt: 1765800000000,
      attachment: {
        name: 'only-video.mp4',
        mimeType: inferAttachmentMedia('only-video.mp4', '').mimeType,
        size: fakeMp4.length,
        data: fakeMp4,
      },
    },
    'attachment-only-passphrase',
  );
  const pixelImg = encodeNoisePixels(packet);
  const extracted = extractPacketFromRgbaAuto(pixelImg.rgba);
  const decrypted = await decryptWithPassphrase(
    extracted.packetBytes,
    'attachment-only-passphrase',
  );
  assert.equal(decrypted.message, '');
  assert.equal(decrypted.attachment?.name, 'only-video.mp4');
  assert.equal(decrypted.attachment?.mimeType, 'video/mp4');
  assert.deepEqual(decrypted.attachment?.data, fakeMp4);
});



import { randomBytes } from './cipher';
import { ImageCorruptedError, ParsedPacket, parsePacket } from './packet';

export interface EncodedPixelImage {
  width: number;
  height: number;
  rgba: Uint8ClampedArray;
  carrier: 'noise' | 'lsb-1' | 'lsb-2';
}

const CARRIER_NONCE_LEN = 16;
const CARRIER_HEADER_OVERHEAD = CARRIER_NONCE_LEN + 4; // 16-byte random nonce + 4-byte length

// Pure-TS ChaCha20 block PRF for synchronous, dependency-free pixel whitening.
// Eliminates deterministic CPIX magic bytes & length patterns from raw container pixels.
const WHITENING_KEY_WORDS = new Uint32Array([
  0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
  0x43697068, 0x65725069, 0x78436172, 0x72696572,
  0x57686974, 0x656e696e, 0x674d6173, 0x6b563121,
]);

function rotl32(v: number, c: number): number {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl32(s[b] ^ s[c], 7);
}

function chacha20Block(nonce16: Uint8Array, counter: number, outBytes: Uint8Array): void {
  const state = new Uint32Array(16);
  // 4 constant words + 8 key words + 1 counter + 3 nonce words (first 12 bytes of nonce16) + mix last 4 bytes into key
  const nv = new DataView(nonce16.buffer, nonce16.byteOffset, nonce16.byteLength);
  for (let i = 0; i < 12; i++) {
    state[i] = WHITENING_KEY_WORDS[i];
  }
  state[11] = (state[11] ^ nv.getUint32(12, true)) >>> 0;
  state[12] = counter >>> 0;
  state[13] = nv.getUint32(0, true);
  state[14] = nv.getUint32(4, true);
  state[15] = nv.getUint32(8, true);

  const working = new Uint32Array(state);
  for (let r = 0; r < 10; r++) {
    quarterRound(working, 0, 4, 8, 12);
    quarterRound(working, 1, 5, 9, 13);
    quarterRound(working, 2, 6, 10, 14);
    quarterRound(working, 3, 7, 11, 15);
    quarterRound(working, 0, 5, 10, 15);
    quarterRound(working, 1, 6, 11, 12);
    quarterRound(working, 2, 7, 8, 13);
    quarterRound(working, 3, 4, 9, 14);
  }

  const outView = new DataView(outBytes.buffer, outBytes.byteOffset, outBytes.byteLength);
  for (let i = 0; i < 16; i++) {
    outView.setUint32(i * 4, (working[i] + state[i]) >>> 0, true);
  }
}

function xorWithKeystream(nonce16: Uint8Array, input: Uint8Array): Uint8Array {
  const out = new Uint8Array(input.length);
  const block = new Uint8Array(64);
  let counter = 0;
  for (let offset = 0; offset < input.length; offset += 64) {
    chacha20Block(nonce16, counter++, block);
    const limit = Math.min(64, input.length - offset);
    for (let i = 0; i < limit; i++) {
      out[offset + i] = input[offset + i] ^ block[i];
    }
  }
  return out;
}

function buildWhitenedContainerPayload(packetBytes: Uint8Array): Uint8Array {
  const framed = new Uint8Array(4 + packetBytes.length);
  new DataView(framed.buffer).setUint32(0, packetBytes.length, false);
  framed.set(packetBytes, 4);

  const carrierNonce = randomBytes(CARRIER_NONCE_LEN);
  const masked = xorWithKeystream(carrierNonce, framed);

  const container = new Uint8Array(CARRIER_NONCE_LEN + masked.length);
  container.set(carrierNonce, 0);
  container.set(masked, CARRIER_NONCE_LEN);
  return container;
}

function unwhitenPacketLength(nonce16: Uint8Array, maskedLenBytes: Uint8Array): number {
  const lenPlain = xorWithKeystream(nonce16, maskedLenBytes);
  return new DataView(lenPlain.buffer, lenPlain.byteOffset, lenPlain.byteLength).getUint32(0, false);
}

export function encodeNoisePixels(packetBytes: Uint8Array): EncodedPixelImage {
  const container = buildWhitenedContainerPayload(packetBytes);
  const totalBytes = container.length;

  const pixelsNeeded = Math.ceil(totalBytes / 3);
  const width = Math.max(64, Math.ceil(Math.sqrt(pixelsNeeded)));
  const height = Math.max(64, Math.ceil(pixelsNeeded / width));
  const pixelCount = width * height;
  const rgba = new Uint8ClampedArray(pixelCount * 4);

  const totalRgbSlots = pixelCount * 3;
  const noisePad = randomBytes(Math.max(0, totalRgbSlots - totalBytes));

  let srcIdx = 0;
  let padIdx = 0;
  for (let p = 0; p < pixelCount; p++) {
    const base = p * 4;
    for (let c = 0; c < 3; c++) {
      if (srcIdx < totalBytes) {
        rgba[base + c] = container[srcIdx++];
      } else {
        rgba[base + c] = noisePad[padIdx++] ?? 0;
      }
    }
    rgba[base + 3] = 255; // Fully opaque prevents premultiplied-alpha rounding
  }

  return { width, height, rgba, carrier: 'noise' };
}

export function decodeNoisePixels(rgba: Uint8ClampedArray): Uint8Array {
  const pixelCount = Math.floor(rgba.length / 4);
  if (pixelCount < 16) {
    throw new ImageCorruptedError();
  }

  const readRgbByte = (rgbIndex: number): number => {
    const pixelIdx = Math.floor(rgbIndex / 3);
    const channelIdx = rgbIndex % 3;
    return rgba[pixelIdx * 4 + channelIdx];
  };

  const nonce16 = new Uint8Array(CARRIER_NONCE_LEN);
  for (let i = 0; i < CARRIER_NONCE_LEN; i++) {
    nonce16[i] = readRgbByte(i);
  }

  const maskedLen = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    maskedLen[i] = readRgbByte(CARRIER_NONCE_LEN + i);
  }

  const packetLen = unwhitenPacketLength(nonce16, maskedLen);
  const maxRgbCapacity = pixelCount * 3 - CARRIER_HEADER_OVERHEAD;
  if (packetLen < 44 || packetLen > maxRgbCapacity) {
    throw new ImageCorruptedError();
  }

  const maskedFramed = new Uint8Array(4 + packetLen);
  maskedFramed.set(maskedLen, 0);
  for (let i = 0; i < packetLen; i++) {
    maskedFramed[4 + i] = readRgbByte(CARRIER_HEADER_OVERHEAD + i);
  }

  const unmaskedFramed = xorWithKeystream(nonce16, maskedFramed);
  return unmaskedFramed.slice(4);
}

export function calculateLsbCapacityBytes(
  width: number,
  height: number,
  bitsPerChannel: 1 | 2 = 1,
): number {
  const totalBits = width * height * 3 * bitsPerChannel;
  return Math.max(0, Math.floor(totalBits / 8) - CARRIER_HEADER_OVERHEAD);
}

export function encodeLsbPixels(
  coverRgba: Uint8ClampedArray,
  width: number,
  height: number,
  packetBytes: Uint8Array,
  bitsPerChannel: 1 | 2 = 1,
): EncodedPixelImage {
  const capacity = calculateLsbCapacityBytes(width, height, bitsPerChannel);
  if (packetBytes.length > capacity) {
    throw new Error(
      `Cover photo capacity exceeded (${packetBytes.length} bytes needed, ${capacity} bytes available at ${bitsPerChannel}-bit LSB). Use a larger cover image or switch to 2-bit LSB / standard noise PNG.`,
    );
  }

  const container = buildWhitenedContainerPayload(packetBytes);
  const totalBytes = container.length;

  const rgba = new Uint8ClampedArray(coverRgba);
  const pixelCount = width * height;
  for (let p = 0; p < pixelCount; p++) {
    rgba[p * 4 + 3] = 255;
  }

  const mask = bitsPerChannel === 1 ? 0xfe : 0xfc;
  const chunkMask = bitsPerChannel === 1 ? 0x01 : 0x03;

  let byteIdx = 0;
  let bitOffset = 8 - bitsPerChannel;

  outer: for (let p = 0; p < pixelCount; p++) {
    const base = p * 4;
    for (let c = 0; c < 3; c++) {
      if (byteIdx >= totalBytes) break outer;
      const bits = (container[byteIdx] >> bitOffset) & chunkMask;
      rgba[base + c] = (rgba[base + c] & mask) | bits;
      bitOffset -= bitsPerChannel;
      if (bitOffset < 0) {
        bitOffset = 8 - bitsPerChannel;
        byteIdx++;
      }
    }
  }

  return {
    width,
    height,
    rgba,
    carrier: bitsPerChannel === 1 ? 'lsb-1' : 'lsb-2',
  };
}

export function decodeLsbPixels(
  rgba: Uint8ClampedArray,
  bitsPerChannel: 1 | 2 = 1,
): Uint8Array {
  const pixelCount = Math.floor(rgba.length / 4);
  const capacity = Math.floor((pixelCount * 3 * bitsPerChannel) / 8) - CARRIER_HEADER_OVERHEAD;
  if (capacity < 44) {
    throw new ImageCorruptedError();
  }

  const chunkMask = bitsPerChannel === 1 ? 0x01 : 0x03;
  const chunksPerByte = 8 / bitsPerChannel;

  let channelIndex = 0;
  const readByte = (): number => {
    let val = 0;
    for (let k = 0; k < chunksPerByte; k++) {
      const pixelIdx = Math.floor(channelIndex / 3);
      const rgbChannel = channelIndex % 3;
      const sample = rgba[pixelIdx * 4 + rgbChannel] & chunkMask;
      val = (val << bitsPerChannel) | sample;
      channelIndex++;
    }
    return val;
  };

  const nonce16 = new Uint8Array(CARRIER_NONCE_LEN);
  for (let i = 0; i < CARRIER_NONCE_LEN; i++) {
    nonce16[i] = readByte();
  }

  const maskedLen = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    maskedLen[i] = readByte();
  }

  const packetLen = unwhitenPacketLength(nonce16, maskedLen);
  if (packetLen < 44 || packetLen > capacity) {
    throw new ImageCorruptedError();
  }

  const maskedFramed = new Uint8Array(4 + packetLen);
  maskedFramed.set(maskedLen, 0);
  for (let i = 0; i < packetLen; i++) {
    maskedFramed[4 + i] = readByte();
  }

  const unmaskedFramed = xorWithKeystream(nonce16, maskedFramed);
  return unmaskedFramed.slice(4);
}

export function extractPacketFromRgbaAuto(rgba: Uint8ClampedArray): {
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: 'noise' | 'lsb-1' | 'lsb-2';
} {
  const attempts: Array<{
    carrier: 'noise' | 'lsb-1' | 'lsb-2';
    extract: () => Uint8Array;
  }> = [
    { carrier: 'noise', extract: () => decodeNoisePixels(rgba) },
    { carrier: 'lsb-1', extract: () => decodeLsbPixels(rgba, 1) },
    { carrier: 'lsb-2', extract: () => decodeLsbPixels(rgba, 2) },
  ];

  for (const attempt of attempts) {
    try {
      const packetBytes = attempt.extract();
      const parsed = parsePacket(packetBytes);
      return { packetBytes, parsed, carrier: attempt.carrier };
    } catch {
      // Try next carrier format
    }
  }

  throw new ImageCorruptedError();
}

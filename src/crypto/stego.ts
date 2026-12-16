import { randomBytes } from './cipher';
import { ImageCorruptedError, ParsedPacket, parsePacket } from './packet';

export interface EncodedPixelImage {
  width: number;
  height: number;
  rgba: Uint8ClampedArray;
  carrier: 'noise' | 'lsb-1' | 'lsb-2' | 'lsb-adaptive';
}

export interface StegoAnalysisResult {
  rating: 'High Resistance' | 'Moderate' | 'Detectable Risk';
  psnrDb: number | null;
  smoothRegionModifiedPct: number | null;
  edgePixelCoveragePct: number;
  smoothPovImbalance: number;
  summary: string;
}

export const CARRIER_NONCE_LEN = 16;
export const CARRIER_HEADER_OVERHEAD = CARRIER_NONCE_LEN + 4; // 16-byte random nonce + 4-byte length

/**
 * NON-SECURITY-CRITICAL CONTAINER FORMATTING (Carrier Whitening)
 *
 * Purpose: Statistical de-biasing and format masking only. Mixing the framed
 * container (`4-byte length || packetBytes`) with a per-container random 16-byte
 * carrier nonce prevents naive plaintext scanning for static `"CPIX"` magic bytes
 * or big-endian length prefixes inside raw PNG RGB pixels, PCM WAV samples, or
 * MP4/WebM container boxes.
 *
 * Security boundary: This step is NOT cryptographic encryption and provides NO
 * confidentiality or integrity because `PUBLIC_WHITENING_SEED_WORDS` is a fixed,
 * publicly visible constant in client code. All real cryptographic confidentiality,
 * authenticity, and header AAD integrity are enforced exclusively by Web Crypto
 * `AES-256-GCM` inside `src/crypto/cipher.ts`.
 *
 * Construction: Standard HChaCha20 (keyed with the public whitening seed +
 * 16-byte random carrier nonce) followed by standard RFC 8439 ChaCha20.
 */
const CHACHA20_CONSTANTS = new Uint32Array([
  0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, // "expand 32-byte k"
]);

// Public, non-secret formatting seed ("CipherPixCarrierWhiteningMaskV1!")
const PUBLIC_WHITENING_SEED_WORDS = new Uint32Array([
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

function chacha20Rounds(working: Uint32Array): void {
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
}

function hchacha20DeriveSubkey(nonce16: Uint8Array): Uint32Array {
  const state = new Uint32Array(16);
  const nv = new DataView(nonce16.buffer, nonce16.byteOffset, nonce16.byteLength);
  state.set(CHACHA20_CONSTANTS, 0);
  state.set(PUBLIC_WHITENING_SEED_WORDS, 4);
  state[12] = nv.getUint32(0, true);
  state[13] = nv.getUint32(4, true);
  state[14] = nv.getUint32(8, true);
  state[15] = nv.getUint32(12, true);

  chacha20Rounds(state);
  return new Uint32Array([
    state[0], state[1], state[2], state[3],
    state[12], state[13], state[14], state[15],
  ]);
}

function rfc8439Chacha20Block(
  subkeyWords: Uint32Array,
  counter: number,
  outBytes: Uint8Array,
): void {
  const state = new Uint32Array(16);
  state.set(CHACHA20_CONSTANTS, 0);
  state.set(subkeyWords, 4);
  state[12] = counter >>> 0;
  state[13] = 0;
  state[14] = 0;
  state[15] = 0;

  const working = new Uint32Array(state);
  chacha20Rounds(working);

  const outView = new DataView(outBytes.buffer, outBytes.byteOffset, outBytes.byteLength);
  for (let i = 0; i < 16; i++) {
    outView.setUint32(i * 4, (working[i] + state[i]) >>> 0, true);
  }
}

/**
 * Non-security-critical formatting mask: XORs `input` with a deterministic mask stream
 * derived from `nonce16` and the public whitening seed so carrier pixels/samples look
 * uniformly distributed. Not an encryption primitive.
 */
export function xorWithKeystream(nonce16: Uint8Array, input: Uint8Array): Uint8Array {
  const out = new Uint8Array(input.length);
  const block = new Uint8Array(64);
  const subkey = hchacha20DeriveSubkey(nonce16);
  let counter = 0;
  for (let offset = 0; offset < input.length; offset += 64) {
    rfc8439Chacha20Block(subkey, counter++, block);
    const limit = Math.min(64, input.length - offset);
    for (let i = 0; i < limit; i++) {
      out[offset + i] = input[offset + i] ^ block[i];
    }
  }
  return out;
}

export function buildWhitenedContainerPayload(packetBytes: Uint8Array): Uint8Array {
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

export function unwhitenPacketLength(nonce16: Uint8Array, maskedLenBytes: Uint8Array): number {
  const lenPlain = xorWithKeystream(nonce16, maskedLenBytes);
  return new DataView(lenPlain.buffer, lenPlain.byteOffset, lenPlain.byteLength).getUint32(0, false);
}

/**
 * Computes a 6-MSB invariant texture complexity bucket (0..15) per pixel.
 * Because LSB-1 and LSB-2 only touch the lowest 1-2 bits, masking with 0xFC ensures
 * encoder and decoder derive the exact same edge-first traversal order.
 */
function computeTextureBuckets(
  rgba: Uint8ClampedArray,
  width: number,
  height: number,
): Uint8Array {
  const pixelCount = width * height;
  const buckets = new Uint8Array(pixelCount);

  for (let y = 0; y < height; y++) {
    const rowOff = y * width;
    for (let x = 0; x < width; x++) {
      const p = rowOff + x;
      const base = p * 4;
      const r = rgba[base] & 0xfc;
      const g = rgba[base + 1] & 0xfc;
      const b = rgba[base + 2] & 0xfc;

      let grad = 0;
      if (x > 0) {
        const nb = (p - 1) * 4;
        grad +=
          Math.abs(r - (rgba[nb] & 0xfc)) +
          Math.abs(g - (rgba[nb + 1] & 0xfc)) +
          Math.abs(b - (rgba[nb + 2] & 0xfc));
      }
      if (x + 1 < width) {
        const nb = (p + 1) * 4;
        grad +=
          Math.abs(r - (rgba[nb] & 0xfc)) +
          Math.abs(g - (rgba[nb + 1] & 0xfc)) +
          Math.abs(b - (rgba[nb + 2] & 0xfc));
      }
      if (y > 0) {
        const nb = (p - width) * 4;
        grad +=
          Math.abs(r - (rgba[nb] & 0xfc)) +
          Math.abs(g - (rgba[nb + 1] & 0xfc)) +
          Math.abs(b - (rgba[nb + 2] & 0xfc));
      }
      if (y + 1 < height) {
        const nb = (p + width) * 4;
        grad +=
          Math.abs(r - (rgba[nb] & 0xfc)) +
          Math.abs(g - (rgba[nb + 1] & 0xfc)) +
          Math.abs(b - (rgba[nb + 2] & 0xfc));
      }

      buckets[p] = Math.min(15, Math.floor(grad / 24));
    }
  }
  return buckets;
}

function buildAdaptivePixelOrder(
  rgba: Uint8ClampedArray,
  width: number,
  height: number,
): Uint32Array {
  const pixelCount = width * height;
  const buckets = computeTextureBuckets(rgba, width, height);

  const counts = new Uint32Array(16);
  for (let p = 0; p < pixelCount; p++) {
    counts[buckets[p]] += 1;
  }

  const bucketArrays: Uint32Array[] = Array.from({ length: 16 }, (_, b) => new Uint32Array(counts[b]));
  const cursors = new Uint32Array(16);
  for (let p = 0; p < pixelCount; p++) {
    const b = buckets[p];
    bucketArrays[b][cursors[b]++] = p;
  }

  // Deterministic Xorshift32 shuffle within each texture bucket so bits scatter across edge regions
  let seed = ((width * 73856093) ^ (height * 19349663) ^ 0x43504958) >>> 0 || 0x13572468;
  const nextRand = () => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return seed >>> 0;
  };

  const order = new Uint32Array(pixelCount);
  let outIdx = 0;
  for (let b = 15; b >= 0; b--) {
    const arr = bucketArrays[b];
    for (let i = arr.length - 1; i > 0; i--) {
      const j = nextRand() % (i + 1);
      const tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
    }
    order.set(arr, outIdx);
    outIdx += arr.length;
  }

  return order;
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

export function encodeAdaptiveLsbPixels(
  coverRgba: Uint8ClampedArray,
  width: number,
  height: number,
  packetBytes: Uint8Array,
): EncodedPixelImage {
  const capacity = calculateLsbCapacityBytes(width, height, 1);
  if (packetBytes.length > capacity) {
    throw new Error(
      `Cover photo adaptive 1-bit capacity exceeded (${packetBytes.length} bytes needed, ${capacity} bytes available). Use a larger cover image or switch to 2-bit LSB / standard noise PNG.`,
    );
  }

  const container = buildWhitenedContainerPayload(packetBytes);
  const totalBytes = container.length;

  const rgba = new Uint8ClampedArray(coverRgba);
  const pixelCount = width * height;
  for (let p = 0; p < pixelCount; p++) {
    rgba[p * 4 + 3] = 255;
  }

  const pixelOrder = buildAdaptivePixelOrder(rgba, width, height);

  let byteIdx = 0;
  let bitOffset = 7;

  outer: for (let idx = 0; idx < pixelOrder.length; idx++) {
    const p = pixelOrder[idx];
    const base = p * 4;
    for (let c = 0; c < 3; c++) {
      if (byteIdx >= totalBytes) break outer;
      const bit = (container[byteIdx] >> bitOffset) & 0x01;
      rgba[base + c] = (rgba[base + c] & 0xfe) | bit;
      bitOffset -= 1;
      if (bitOffset < 0) {
        bitOffset = 7;
        byteIdx++;
      }
    }
  }

  return {
    width,
    height,
    rgba,
    carrier: 'lsb-adaptive',
  };
}

export function decodeAdaptiveLsbPixels(
  rgba: Uint8ClampedArray,
  width: number,
  height: number,
): Uint8Array {
  const pixelCount = width * height;
  if (pixelCount * 4 > rgba.length) {
    throw new ImageCorruptedError();
  }
  const capacity = Math.floor((pixelCount * 3) / 8) - CARRIER_HEADER_OVERHEAD;
  if (capacity < 44) {
    throw new ImageCorruptedError();
  }

  const pixelOrder = buildAdaptivePixelOrder(rgba, width, height);
  let channelIndex = 0;
  const readByte = (): number => {
    let val = 0;
    for (let k = 0; k < 8; k++) {
      const orderPos = Math.floor(channelIndex / 3);
      const pixelIdx = pixelOrder[orderPos];
      const rgbChannel = channelIndex % 3;
      const sample = rgba[pixelIdx * 4 + rgbChannel] & 0x01;
      val = (val << 1) | sample;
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

/**
 * Evaluates resistance against basic statistical steganalysis:
 * - Smooth-region Pairs-of-Values (PoV) histogram imbalance
 * - Smooth-region modified pixel percentage (when cover reference is supplied)
 * - PSNR distortion budget
 */
export function analyzeStegoResistance(
  stegoRgba: Uint8ClampedArray,
  width: number,
  height: number,
  coverRgba?: Uint8ClampedArray,
): StegoAnalysisResult {
  const pixelCount = width * height;
  const buckets = computeTextureBuckets(stegoRgba, width, height);

  // Measure PoV imbalance across smooth pixels (bucket <= 1), where LSB flattening is easiest to spot
  const evenCounts = new Uint32Array(128);
  const oddCounts = new Uint32Array(128);
  let smoothTotal = 0;
  let smoothModified = 0;
  let totalModified = 0;
  let edgeModified = 0;
  let squaredError = 0;

  for (let p = 0; p < pixelCount; p++) {
    const base = p * 4;
    const isSmooth = buckets[p] <= 1;
    if (isSmooth) smoothTotal += 1;

    let pixelChanged = false;
    for (let c = 0; c < 3; c++) {
      const val = stegoRgba[base + c];
      if (isSmooth) {
        const pairIdx = val >> 1;
        if ((val & 1) === 0) evenCounts[pairIdx] += 1;
        else oddCounts[pairIdx] += 1;
      }
      if (coverRgba) {
        const diff = val - coverRgba[base + c];
        if (diff !== 0) {
          pixelChanged = true;
          squaredError += diff * diff;
        }
      }
    }

    if (pixelChanged) {
      totalModified += 1;
      if (isSmooth) smoothModified += 1;
      else edgeModified += 1;
    }
  }

  let weightedImbalanceSum = 0;
  let smoothSampleCount = 0;
  for (let k = 0; k < 128; k++) {
    const sum = evenCounts[k] + oddCounts[k];
    if (sum >= 16) {
      weightedImbalanceSum += Math.abs(evenCounts[k] - oddCounts[k]);
      smoothSampleCount += sum;
    }
  }
  const smoothPovImbalance =
    smoothSampleCount > 0 ? Math.round((weightedImbalanceSum / smoothSampleCount) * 1000) / 1000 : 1;

  const smoothRegionModifiedPct =
    coverRgba && smoothTotal > 0
      ? Math.round((smoothModified / smoothTotal) * 1000) / 10
      : null;

  const edgePixelCoveragePct =
    totalModified > 0 ? Math.round((edgeModified / totalModified) * 1000) / 10 : 100;

  const psnrDb =
    coverRgba && pixelCount > 0
      ? squaredError === 0
        ? 99
        : Math.round(10 * Math.log10((255 * 255 * pixelCount * 3) / squaredError) * 10) / 10
      : null;

  let rating: StegoAnalysisResult['rating'] = 'Moderate';
  if (
    (smoothRegionModifiedPct !== null && smoothRegionModifiedPct <= 2 && smoothPovImbalance >= 0.08) ||
    (smoothRegionModifiedPct === null && smoothPovImbalance >= 0.12)
  ) {
    rating = 'High Resistance';
  } else if (
    (smoothRegionModifiedPct !== null && smoothRegionModifiedPct > 25) ||
    smoothPovImbalance < 0.03
  ) {
    rating = 'Detectable Risk';
  }

  const summary =
    rating === 'High Resistance'
      ? `Smooth regions remain largely untouched (${smoothRegionModifiedPct ?? 0}% smooth modified, ${edgePixelCoveragePct}% placed in edges), preserving natural Pairs-of-Values variance.`
      : rating === 'Moderate'
        ? `Low visual distortion${psnrDb ? ` (${psnrDb} dB PSNR)` : ''}; smooth-region modification is ${smoothRegionModifiedPct ?? 'partial'}%. Keep payloads compact or use adaptive edge mode.`
        : `High smooth-region modification (${smoothRegionModifiedPct ?? 'significant'}%) flattens Pairs-of-Values histograms and can be flagged by chi-square steganalysis.`;

  return {
    rating,
    psnrDb,
    smoothRegionModifiedPct,
    edgePixelCoveragePct,
    smoothPovImbalance,
    summary,
  };
}

export function extractPacketFromRgbaAuto(
  rgba: Uint8ClampedArray,
  width?: number,
  height?: number,
): {
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: 'noise' | 'lsb-1' | 'lsb-2' | 'lsb-adaptive';
} {
  const attempts: Array<{
    carrier: 'noise' | 'lsb-1' | 'lsb-2' | 'lsb-adaptive';
    extract: () => Uint8Array;
  }> = [
    { carrier: 'noise', extract: () => decodeNoisePixels(rgba) },
    ...(width && height
      ? [
          {
            carrier: 'lsb-adaptive' as const,
            extract: () => decodeAdaptiveLsbPixels(rgba, width, height),
          },
        ]
      : []),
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

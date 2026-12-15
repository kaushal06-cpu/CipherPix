import { randomBytes } from './cipher';
import { ImageCorruptedError, ParsedPacket, parsePacket } from './packet';

export interface EncodedPixelImage {
  width: number;
  height: number;
  rgba: Uint8ClampedArray;
  carrier: 'noise' | 'lsb-1' | 'lsb-2';
}

export function encodeNoisePixels(packetBytes: Uint8Array): EncodedPixelImage {
  const totalBytes = 4 + packetBytes.length;
  const framed = new Uint8Array(totalBytes);
  new DataView(framed.buffer).setUint32(0, packetBytes.length, false);
  framed.set(packetBytes, 4);

  const pixelsNeeded = Math.ceil(totalBytes / 3);
  const width = Math.max(64, Math.ceil(Math.sqrt(pixelsNeeded)));
  const height = Math.max(64, Math.ceil(pixelsNeeded / width));
  const pixelCount = width * height;
  const rgba = new Uint8ClampedArray(pixelCount * 4);

  // Fill padding bytes with cryptographically random noise so image looks uniform
  const totalRgbSlots = pixelCount * 3;
  const noisePad = randomBytes(Math.max(0, totalRgbSlots - totalBytes));

  let srcIdx = 0;
  let padIdx = 0;
  for (let p = 0; p < pixelCount; p++) {
    const base = p * 4;
    for (let c = 0; c < 3; c++) {
      if (srcIdx < totalBytes) {
        rgba[base + c] = framed[srcIdx++];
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
  const lenBytes = new Uint8Array(4);
  // First 4 RGB bytes are pixel 0 (R,G,B) + pixel 1 (R)
  lenBytes[0] = rgba[0];
  lenBytes[1] = rgba[1];
  lenBytes[2] = rgba[2];
  lenBytes[3] = rgba[4];

  const packetLen = new DataView(lenBytes.buffer).getUint32(0, false);
  const maxRgbCapacity = pixelCount * 3 - 4;
  if (packetLen < 44 || packetLen > maxRgbCapacity) {
    throw new ImageCorruptedError();
  }

  const out = new Uint8Array(packetLen);
  let rgbIndex = 4;
  for (let i = 0; i < packetLen; i++) {
    const pixelIdx = Math.floor(rgbIndex / 3);
    const channelIdx = rgbIndex % 3;
    out[i] = rgba[pixelIdx * 4 + channelIdx];
    rgbIndex++;
  }
  return out;
}

export function calculateLsbCapacityBytes(
  width: number,
  height: number,
  bitsPerChannel: 1 | 2 = 1,
): number {
  const totalBits = width * height * 3 * bitsPerChannel;
  return Math.max(0, Math.floor(totalBits / 8) - 4);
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

  const totalBytes = 4 + packetBytes.length;
  const framed = new Uint8Array(totalBytes);
  new DataView(framed.buffer).setUint32(0, packetBytes.length, false);
  framed.set(packetBytes, 4);

  const rgba = new Uint8ClampedArray(coverRgba);
  const pixelCount = width * height;
  for (let p = 0; p < pixelCount; p++) {
    rgba[p * 4 + 3] = 255;
  }

  const mask = bitsPerChannel === 1 ? 0xfe : 0xfc;
  const chunkMask = bitsPerChannel === 1 ? 0x01 : 0x03;

  let byteIdx = 0;
  let bitOffset = 8 - bitsPerChannel; // MSB-first packing per byte

  outer: for (let p = 0; p < pixelCount; p++) {
    const base = p * 4;
    for (let c = 0; c < 3; c++) {
      if (byteIdx >= totalBytes) break outer;
      const bits = (framed[byteIdx] >> bitOffset) & chunkMask;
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
  const capacity = Math.floor((pixelCount * 3 * bitsPerChannel) / 8) - 4;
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

  const lenBytes = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    lenBytes[i] = readByte();
  }
  const packetLen = new DataView(lenBytes.buffer).getUint32(0, false);
  if (packetLen < 44 || packetLen > capacity) {
    throw new ImageCorruptedError();
  }

  const out = new Uint8Array(packetLen);
  for (let i = 0; i < packetLen; i++) {
    out[i] = readByte();
  }
  return out;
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

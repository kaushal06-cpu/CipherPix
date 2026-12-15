import crypto from 'node:crypto';
import net from 'node:net';
import zlib from 'node:zlib';

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MAX_PNG_DIMENSION = 8192;
const MAX_PNG_PIXELS = 16_777_216;
const MAX_PNG_IDAT_BYTES = 5 * 1024 * 1024;
const MAX_PNG_UNCOMPRESSED_BYTES = 64 * 1024 * 1024;

// Precomputed IEEE CRC-32 table (matches PNG specification section 5.3)
const PNG_CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function computeCrc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = PNG_CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

const VALID_PNG_BIT_DEPTHS: Record<number, number[]> = {
  0: [1, 2, 4, 8, 16], // Grayscale
  2: [8, 16], // Truecolor RGB
  3: [1, 2, 4, 8], // Indexed palette
  4: [8, 16], // Grayscale + Alpha
  6: [8, 16], // Truecolor RGBA
};

const PNG_CHANNELS: Record<number, number> = {
  0: 1,
  2: 3,
  3: 1,
  4: 2,
  6: 4,
};

export type PngValidationResult =
  | {
      valid: true;
      width: number;
      height: number;
      bitDepth: number;
      colorType: number;
      chunkCount: number;
    }
  | {
      valid: false;
      reason: string;
    };

export function inspectPngBuffer(buf: Buffer): PngValidationResult {
  if (!Buffer.isBuffer(buf) || buf.length < 67) {
    return { valid: false, reason: 'Buffer smaller than minimum valid PNG length.' };
  }
  if (!buf.subarray(0, 8).equals(PNG_MAGIC)) {
    return { valid: false, reason: 'Invalid PNG signature.' };
  }

  let offset = 8;
  let chunkCount = 0;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  let sawIhdr = false;
  let sawIend = false;
  const idatChunks: Buffer[] = [];
  let totalIdatBytes = 0;

  while (offset < buf.length) {
    if (sawIend) {
      return { valid: false, reason: 'Unexpected trailing data after IEND chunk.' };
    }
    if (offset + 12 > buf.length) {
      return { valid: false, reason: 'Truncated PNG chunk header.' };
    }

    const length = buf.readUInt32BE(offset);
    const typeBuf = buf.subarray(offset + 4, offset + 8);
    const type = typeBuf.toString('ascii');
    if (!/^[A-Za-z]{4}$/.test(type)) {
      return { valid: false, reason: 'Invalid non-ASCII PNG chunk type.' };
    }

    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const crcOffset = dataEnd;
    if (dataEnd + 4 > buf.length) {
      return { valid: false, reason: `Truncated PNG chunk payload for ${type}.` };
    }

    const expectedCrc = buf.readUInt32BE(crcOffset);
    const actualCrc = computeCrc32(buf.subarray(offset + 4, dataEnd));
    if (expectedCrc !== actualCrc) {
      return { valid: false, reason: `CRC-32 mismatch in PNG ${type} chunk.` };
    }

    const chunkData = buf.subarray(dataStart, dataEnd);
    chunkCount += 1;

    if (chunkCount === 1) {
      if (type !== 'IHDR' || length !== 13) {
        return { valid: false, reason: 'First PNG chunk must be a 13-byte IHDR.' };
      }
      sawIhdr = true;
      width = chunkData.readUInt32BE(0);
      height = chunkData.readUInt32BE(4);
      bitDepth = chunkData[8];
      colorType = chunkData[9];
      const compression = chunkData[10];
      const filter = chunkData[11];
      interlace = chunkData[12];

      if (
        width === 0 ||
        height === 0 ||
        width > MAX_PNG_DIMENSION ||
        height > MAX_PNG_DIMENSION ||
        width * height > MAX_PNG_PIXELS
      ) {
        return { valid: false, reason: 'PNG image dimensions out of safe bounds.' };
      }

      const allowedDepths = VALID_PNG_BIT_DEPTHS[colorType];
      if (!allowedDepths || !allowedDepths.includes(bitDepth)) {
        return { valid: false, reason: 'Invalid PNG colorType/bitDepth combination.' };
      }
      if (compression !== 0 || filter !== 0 || (interlace !== 0 && interlace !== 1)) {
        return { valid: false, reason: 'Unsupported PNG compression, filter, or interlace method.' };
      }
    } else if (type === 'IHDR') {
      return { valid: false, reason: 'Duplicate IHDR chunk in PNG.' };
    } else if (type === 'IDAT') {
      totalIdatBytes += chunkData.length;
      if (totalIdatBytes > MAX_PNG_IDAT_BYTES) {
        return { valid: false, reason: 'PNG IDAT stream exceeds allowed compressed byte limit.' };
      }
      idatChunks.push(chunkData);
    } else if (type === 'IEND') {
      if (length !== 0) {
        return { valid: false, reason: 'Invalid non-empty IEND chunk.' };
      }
      sawIend = true;
    }

    offset = crcOffset + 4;
  }

  if (!sawIhdr || !sawIend || idatChunks.length === 0) {
    return { valid: false, reason: 'PNG is missing required IHDR, IDAT, or IEND chunks.' };
  }

  const channels = PNG_CHANNELS[colorType];
  const bytesPerScanline = 1 + Math.ceil((width * channels * bitDepth) / 8);
  const expectedRawSize = height * bytesPerScanline + (interlace === 1 ? height * 8 : 0);
  const maxOutputLength = Math.min(MAX_PNG_UNCOMPRESSED_BYTES, Math.max(expectedRawSize + 64, 1024));

  try {
    const idatCombined = Buffer.concat(idatChunks);
    const inflated = zlib.inflateSync(idatCombined, { maxOutputLength });
    if (interlace === 0 && inflated.length < expectedRawSize) {
      return { valid: false, reason: 'Decompressed PNG scanline stream is truncated.' };
    }
  } catch {
    return { valid: false, reason: 'Corrupted or oversized zlib IDAT pixel stream.' };
  }

  return { valid: true, width, height, bitDepth, colorType, chunkCount };
}

export function isValidPngBuffer(buf: Buffer): boolean {
  return inspectPngBuffer(buf).valid;
}

export type WavValidationResult =
  | {
      valid: true;
      sampleRate: number;
      channels: number;
      bitsPerSample: number;
      dataBytes: number;
    }
  | { valid: false; reason: string };

export function inspectWavBuffer(buf: Buffer): WavValidationResult {
  if (!Buffer.isBuffer(buf) || buf.length < 44) {
    return { valid: false, reason: 'Buffer smaller than minimum valid WAV length.' };
  }
  if (buf.subarray(0, 4).toString('ascii') !== 'RIFF' || buf.subarray(8, 12).toString('ascii') !== 'WAVE') {
    return { valid: false, reason: 'Invalid RIFF/WAVE signature.' };
  }
  const declaredRiffSize = buf.readUInt32LE(4);
  if (8 + declaredRiffSize !== buf.length) {
    return { valid: false, reason: 'RIFF container length mismatch or trailing bytes detected.' };
  }

  let offset = 12;
  let audioFormat = 0;
  let channels = 0;
  let sampleRate = 0;
  let bitsPerSample = 0;
  let sawFmt = false;
  let sawData = false;
  let dataBytes = 0;

  while (offset + 8 <= buf.length) {
    const chunkId = buf.subarray(offset, offset + 4).toString('ascii');
    if (!/^[\x20-\x7E]{4}$/.test(chunkId)) {
      return { valid: false, reason: 'Invalid non-ASCII WAV chunk ID.' };
    }
    const chunkSize = buf.readUInt32LE(offset + 4);
    const payloadStart = offset + 8;
    const payloadEnd = payloadStart + chunkSize;
    if (payloadEnd > buf.length) {
      return { valid: false, reason: `Truncated WAV chunk "${chunkId}".` };
    }

    if (chunkId === 'fmt ') {
      if (chunkSize < 16) {
        return { valid: false, reason: 'WAV fmt chunk smaller than 16 bytes.' };
      }
      sawFmt = true;
      audioFormat = buf.readUInt16LE(payloadStart);
      channels = buf.readUInt16LE(payloadStart + 2);
      sampleRate = buf.readUInt32LE(payloadStart + 4);
      bitsPerSample = buf.readUInt16LE(payloadStart + 14);
    } else if (chunkId === 'data') {
      sawData = true;
      dataBytes = chunkSize;
    }

    offset = payloadEnd + (chunkSize & 1);
  }

  if (offset !== buf.length) {
    return { valid: false, reason: 'Unexpected trailing bytes in WAV container.' };
  }
  if (!sawFmt || !sawData || dataBytes < 2) {
    return { valid: false, reason: 'WAV is missing required fmt or data chunks.' };
  }
  if (
    (audioFormat !== 1 && audioFormat !== 0xfffe) ||
    channels < 1 ||
    channels > 8 ||
    sampleRate < 8000 ||
    sampleRate > 192000 ||
    bitsPerSample !== 16
  ) {
    return { valid: false, reason: 'Audio must be uncompressed 16-bit PCM WAV.' };
  }

  return { valid: true, sampleRate, channels, bitsPerSample, dataBytes };
}

export function isValidWavBuffer(buf: Buffer): boolean {
  return inspectWavBuffer(buf).valid;
}

function readEbmlVintServer(buf: Buffer, offset: number): { value: number; width: number; isUnknown: boolean } | null {
  if (offset >= buf.length) return null;
  const first = buf[offset];
  if (first === 0) return null;
  let width = 1;
  let mask = 0x80;
  while (width <= 8 && (first & mask) === 0) {
    width++;
    mask >>= 1;
  }
  if (width > 8 || offset + width > buf.length) return null;

  let value = first & (mask - 1);
  let allOnes = (first & (mask - 1)) === mask - 1;
  for (let i = 1; i < width; i++) {
    const b = buf[offset + i];
    if (b !== 0xff) allOnes = false;
    value = value * 256 + b;
  }
  return { value, width, isUnknown: allOnes };
}

export type VideoValidationResult =
  | { valid: true; format: 'mp4' | 'webm'; sizeBytes: number }
  | { valid: false; reason: string };

export function inspectVideoContainerBuffer(buf: Buffer): VideoValidationResult {
  if (!Buffer.isBuffer(buf) || buf.length < 32) {
    return { valid: false, reason: 'Buffer smaller than minimum valid video container size.' };
  }

  // Case 1: ISO BMFF MP4 / QuickTime (.mp4)
  if (buf.subarray(4, 8).toString('ascii') === 'ftyp') {
    let offset = 0;
    let sawMoovOrMdat = false;
    let boxCount = 0;
    while (offset + 8 <= buf.length) {
      const size32 = buf.readUInt32BE(offset);
      const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
      if (!/^[\x20-\x7E]{4}$/.test(type)) {
        return { valid: false, reason: 'Invalid MP4 box type.' };
      }
      let headerSize = 8;
      let totalSize = size32;
      if (size32 === 1) {
        if (offset + 16 > buf.length) {
          return { valid: false, reason: 'Truncated 64-bit MP4 box header.' };
        }
        totalSize = buf.readUInt32BE(offset + 8) * 0x100000000 + buf.readUInt32BE(offset + 12);
        headerSize = 16;
      } else if (size32 === 0) {
        totalSize = buf.length - offset;
      }
      if (totalSize < headerSize || offset + totalSize > buf.length) {
        return { valid: false, reason: `Malformed MP4 box "${type}" length.` };
      }
      if (type === 'moov' || type === 'mdat' || type === 'moof') {
        sawMoovOrMdat = true;
      }
      boxCount += 1;
      offset += totalSize;
    }

    if (offset !== buf.length || boxCount < 2 || !sawMoovOrMdat) {
      return { valid: false, reason: 'Incomplete MP4 box chain or missing movie/media atoms.' };
    }
    return { valid: true, format: 'mp4', sizeBytes: buf.length };
  }

  // Case 2: EBML WebM / Matroska (.webm)
  if (buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3) {
    const ebmlSize = readEbmlVintServer(buf, 4);
    if (!ebmlSize || ebmlSize.isUnknown) {
      return { valid: false, reason: 'Malformed EBML header in WebM file.' };
    }
    const headerStart = 4 + ebmlSize.width;
    const segOffset = headerStart + ebmlSize.value;
    if (segOffset + 6 > buf.length) {
      return { valid: false, reason: 'Truncated WebM EBML header.' };
    }
    const headerSlice = buf.subarray(headerStart, segOffset).toString('latin1');
    if (!headerSlice.includes('webm') && !headerSlice.includes('matroska')) {
      return { valid: false, reason: 'EBML container DocType must be webm or matroska.' };
    }
    if (
      buf[segOffset] !== 0x18 ||
      buf[segOffset + 1] !== 0x53 ||
      buf[segOffset + 2] !== 0x80 ||
      buf[segOffset + 3] !== 0x67
    ) {
      return { valid: false, reason: 'Missing WebM Segment element.' };
    }
    const segSize = readEbmlVintServer(buf, segOffset + 4);
    if (!segSize) {
      return { valid: false, reason: 'Invalid WebM Segment size.' };
    }
    const segDataStart = segOffset + 4 + segSize.width;
    if (!segSize.isUnknown && segDataStart + segSize.value !== buf.length) {
      return { valid: false, reason: 'WebM Segment size does not match buffer bounds.' };
    }
    return { valid: true, format: 'webm', sizeBytes: buf.length };
  }

  return { valid: false, reason: 'Uploaded video must be a valid MP4 or WebM container.' };
}

export function isValidVideoContainerBuffer(buf: Buffer): boolean {
  return inspectVideoContainerBuffer(buf).valid;
}

export function verifySpkiAndFingerprint(
  publicKeySpkiBase64: string,
  claimedFingerprint?: string,
): { valid: true; canonicalFingerprint: string } | { valid: false; error: string } {
  if (
    typeof publicKeySpkiBase64 !== 'string' ||
    publicKeySpkiBase64.length < 40 ||
    publicKeySpkiBase64.length > 2048
  ) {
    return { valid: false, error: 'Public key SPKI payload has invalid length.' };
  }

  const cleanB64 = publicKeySpkiBase64.trim();
  if (!/^[A-Za-z0-9+/=]+$/.test(cleanB64)) {
    return { valid: false, error: 'Public key SPKI must be valid Base64.' };
  }

  const spkiBuf = Buffer.from(cleanB64, 'base64');
  // Validate that DER bytes represent a genuine EC P-256 SPKI public key
  try {
    const keyObj = crypto.createPublicKey({
      key: spkiBuf,
      format: 'der',
      type: 'spki',
    });
    const details = keyObj.asymmetricKeyDetails;
    if (keyObj.asymmetricKeyType !== 'ec' || details?.namedCurve !== 'prime256v1') {
      return { valid: false, error: 'Public key must be an ECDH P-256 (prime256v1) SPKI key.' };
    }
  } catch {
    return { valid: false, error: 'Invalid DER SPKI public key.' };
  }

  const hex = crypto.createHash('sha256').update(spkiBuf).digest('hex').toUpperCase();
  const canonicalFingerprint = hex.match(/.{1,4}/g)?.join(' ') ?? hex;

  if (claimedFingerprint !== undefined) {
    const normalizedClaim = claimedFingerprint.trim().toUpperCase().replace(/\s+/g, '');
    const normalizedCanonical = hex;
    if (normalizedClaim !== normalizedCanonical) {
      return {
        valid: false,
        error: 'Public key fingerprint does not match SHA-256 of the provided SPKI key.',
      };
    }
  }

  return { valid: true, canonicalFingerprint };
}

export function isValidUsername(username: string): boolean {
  return /^[a-z0-9._-]{3,32}$/.test(username);
}

const IPV4_BLOCKLIST = (() => {
  const bl = new net.BlockList();
  // IPv4 non-routable, loopback, private, link-local, CGNAT, test, multicast, reserved
  bl.addSubnet('0.0.0.0', 8, 'ipv4');
  bl.addSubnet('10.0.0.0', 8, 'ipv4');
  bl.addSubnet('100.64.0.0', 10, 'ipv4');
  bl.addSubnet('127.0.0.0', 8, 'ipv4');
  bl.addSubnet('169.254.0.0', 16, 'ipv4');
  bl.addSubnet('172.16.0.0', 12, 'ipv4');
  bl.addSubnet('192.0.0.0', 24, 'ipv4');
  bl.addSubnet('192.0.2.0', 24, 'ipv4');
  bl.addSubnet('192.88.99.0', 24, 'ipv4');
  bl.addSubnet('192.168.0.0', 16, 'ipv4');
  bl.addSubnet('198.18.0.0', 15, 'ipv4');
  bl.addSubnet('198.51.100.0', 24, 'ipv4');
  bl.addSubnet('203.0.113.0', 24, 'ipv4');
  bl.addSubnet('224.0.0.0', 4, 'ipv4');
  bl.addSubnet('240.0.0.0', 4, 'ipv4');
  return bl;
})();

const IPV6_BLOCKLIST = (() => {
  const bl = new net.BlockList();
  // IPv6 unspecified, loopback, NAT64, discard, Teredo, benchmarking, docs, ULA, link-local, site-local, multicast
  bl.addSubnet('::', 128, 'ipv6');
  bl.addSubnet('::1', 128, 'ipv6');
  bl.addSubnet('64:ff9b::', 96, 'ipv6');
  bl.addSubnet('64:ff9b:1::', 48, 'ipv6');
  bl.addSubnet('100::', 64, 'ipv6');
  bl.addSubnet('2001::', 32, 'ipv6');
  bl.addSubnet('2001:2::', 48, 'ipv6');
  bl.addSubnet('2001:db8::', 32, 'ipv6');
  bl.addSubnet('fc00::', 7, 'ipv6');
  bl.addSubnet('fe80::', 10, 'ipv6');
  bl.addSubnet('fec0::', 10, 'ipv6');
  bl.addSubnet('ff00::', 8, 'ipv6');
  return bl;
})();

function unwrapMappedIpv4(ipv6: string): string | null {
  const lower = ipv6.toLowerCase();
  if (!lower.startsWith('::ffff:')) return null;
  const tail = lower.slice(7);
  if (net.isIPv4(tail)) return tail;
  const parts = tail.split(':');
  if (parts.length === 2) {
    const hi = parseInt(parts[0], 16);
    const lo = parseInt(parts[1], 16);
    if (Number.isFinite(hi) && Number.isFinite(lo) && hi <= 0xffff && lo <= 0xffff) {
      return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  return null;
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const cleaned = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0];
  const family = net.isIP(cleaned);
  if (family === 4) {
    return IPV4_BLOCKLIST.check(cleaned, 'ipv4');
  }
  if (family === 6) {
    if (cleaned.toLowerCase().startsWith('::ffff:')) {
      const mapped = unwrapMappedIpv4(cleaned);
      return mapped ? IPV4_BLOCKLIST.check(mapped, 'ipv4') : true;
    }
    return IPV6_BLOCKLIST.check(cleaned, 'ipv6');
  }
  return true; // Reject unparseable IP strings fail-closed
}

export function isSafeWebhookUrl(rawUrl: string, allowHttpInDev = false): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      return false;
    }
    if (parsed.protocol !== 'https:' && !(allowHttpInDev && parsed.protocol === 'http:')) {
      return false;
    }

    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (
      !host ||
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.arpa')
    ) {
      return false;
    }

    // Reject integer, hex, or octal IP obfuscations (e.g., 0x7f000001, 2130706433, 0177.0.0.1)
    if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
      return false;
    }
    if (
      host.includes('.') &&
      host.split('.').every((part) => /^(0[0-7]+|0x[0-9a-f]+|\d+)$/i.test(part)) &&
      !net.isIPv4(host)
    ) {
      return false;
    }

    if (net.isIP(host) !== 0) {
      return !isPrivateOrReservedIp(host);
    }

    return true;
  } catch {
    return false;
  }
}

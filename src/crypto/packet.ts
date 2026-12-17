export const MAGIC_BYTES = new Uint8Array([0x43, 0x50, 0x49, 0x58]); // "CPIX"
export const PACKET_VERSION = 1;
export const IV_LENGTH = 12;
export const AUTH_TAG_LENGTH = 16;
export const CHECKSUM_LENGTH = 4;

export enum EncryptionMode {
  Passphrase = 1,
  ReceiverKey = 2,
  LinkFragment = 3,
}

export interface ParsedPacket {
  version: number;
  mode: EncryptionMode;
  flags: number;
  salt: Uint8Array;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  authTag: Uint8Array;
}

export interface LargeAttachmentManifest {
  name: string;
  mimeType: string;
  size: number;
  chunkSize: number;
  totalChunks: number;
  fileIdBase64Url: string;
  keyBase64Url: string;
}

export interface DecryptedEnvelope {
  message: string;
  createdAt: number;
  receiptToken?: string;
  attachment?: {
    name: string;
    mimeType: string;
    size: number;
    data: Uint8Array;
  };
  largeAttachment?: LargeAttachmentManifest;
}

export function buildPacketAad(params: {
  version?: number;
  mode: EncryptionMode;
  flags?: number;
  salt: Uint8Array;
  iv: Uint8Array;
}): Uint8Array {
  const version = params.version ?? PACKET_VERSION;
  const flags = params.flags ?? 0;
  const aad = new Uint8Array(4 + 1 + 1 + 1 + 1 + params.salt.length + params.iv.length);
  let offset = 0;
  aad.set(MAGIC_BYTES, offset);
  offset += 4;
  aad[offset++] = version;
  aad[offset++] = params.mode;
  aad[offset++] = flags;
  aad[offset++] = params.salt.length;
  aad.set(params.salt, offset);
  offset += params.salt.length;
  aad.set(params.iv, offset);
  return aad;
}

export class ImageCorruptedError extends Error {
  constructor(
    message = 'Corrupted or compressed image detected. Messaging apps like WhatsApp or Instagram re-encode images and strip encrypted pixels—send as a lossless file/document or use a CipherPix secure link.',
  ) {
    super(message);
    this.name = 'ImageCorruptedError';
  }
}

export class DecryptionFailedError extends Error {
  constructor(
    message = 'Decryption failed: incorrect passphrase or private key (AES-GCM authentication tag mismatch).',
  ) {
    super(message);
    this.name = 'DecryptionFailedError';
  }
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    crc = CRC32_TABLE[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function packPacket(params: {
  mode: EncryptionMode;
  flags?: number;
  salt: Uint8Array;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  authTag: Uint8Array;
}): Uint8Array {
  const { mode, flags = 0, salt, iv, ciphertext, authTag } = params;
  if (iv.length !== IV_LENGTH) {
    throw new Error(`IV must be ${IV_LENGTH} bytes.`);
  }
  if (authTag.length !== AUTH_TAG_LENGTH) {
    throw new Error(`Auth tag must be ${AUTH_TAG_LENGTH} bytes.`);
  }
  if (salt.length > 255) {
    throw new Error('Salt/ephemeral key length exceeds 255 bytes.');
  }

  const headerPrefix = buildPacketAad({
    version: PACKET_VERSION,
    mode,
    flags,
    salt,
    iv,
  });
  const headerLen = headerPrefix.length + 4;
  const bodyLen = headerLen + ciphertext.length + AUTH_TAG_LENGTH;
  const out = new Uint8Array(bodyLen + CHECKSUM_LENGTH);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);

  let offset = 0;
  out.set(headerPrefix, offset);
  offset += headerPrefix.length;
  view.setUint32(offset, ciphertext.length, false);
  offset += 4;
  out.set(ciphertext, offset);
  offset += ciphertext.length;
  out.set(authTag, offset);
  offset += AUTH_TAG_LENGTH;

  const checksum = crc32(out.subarray(0, bodyLen));
  view.setUint32(offset, checksum, false);
  return out;
}

export function parsePacket(raw: Uint8Array): ParsedPacket {
  // Minimum header: 4 magic + 1 ver + 1 mode + 1 flags + 1 saltLen + 12 iv + 4 ctLen + 16 tag + 4 crc = 44 bytes
  if (raw.length < 44) {
    throw new ImageCorruptedError();
  }
  for (let i = 0; i < 4; i++) {
    if (raw[i] !== MAGIC_BYTES[i]) {
      throw new ImageCorruptedError();
    }
  }

  const version = raw[4];
  if (version !== PACKET_VERSION) {
    throw new ImageCorruptedError(`Unsupported CipherPix packet version (${version}).`);
  }

  const mode = raw[5] as EncryptionMode;
  if (
    mode !== EncryptionMode.Passphrase &&
    mode !== EncryptionMode.ReceiverKey &&
    mode !== EncryptionMode.LinkFragment
  ) {
    throw new ImageCorruptedError('Unknown encryption mode in packet header.');
  }

  const flags = raw[6];
  const saltLen = raw[7];
  const ivOffset = 8 + saltLen;
  const ctLenOffset = ivOffset + IV_LENGTH;
  const ctOffset = ctLenOffset + 4;

  if (raw.length < ctOffset + AUTH_TAG_LENGTH + CHECKSUM_LENGTH) {
    throw new ImageCorruptedError();
  }

  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const ciphertextLen = view.getUint32(ctLenOffset, false);
  const expectedTotalLen = ctOffset + ciphertextLen + AUTH_TAG_LENGTH + CHECKSUM_LENGTH;

  if (ciphertextLen > 64 * 1024 * 1024 || raw.length < expectedTotalLen) {
    throw new ImageCorruptedError();
  }

  const bodyEnd = ctOffset + ciphertextLen + AUTH_TAG_LENGTH;
  const storedChecksum = view.getUint32(bodyEnd, false);
  const computedChecksum = crc32(raw.subarray(0, bodyEnd));

  if (storedChecksum !== computedChecksum) {
    throw new ImageCorruptedError();
  }

  return {
    version,
    mode,
    flags,
    salt: raw.slice(8, ivOffset),
    iv: raw.slice(ivOffset, ctLenOffset),
    ciphertext: raw.slice(ctOffset, ctOffset + ciphertextLen),
    authTag: raw.slice(ctOffset + ciphertextLen, bodyEnd),
  };
}

export function encodeEnvelope(envelope: DecryptedEnvelope): Uint8Array {
  const encoder = new TextEncoder();
  const meta = {
    message: envelope.message,
    createdAt: envelope.createdAt,
    ...(envelope.receiptToken ? { receiptToken: envelope.receiptToken } : {}),
    attachment: envelope.attachment
      ? {
          name: envelope.attachment.name,
          mimeType: envelope.attachment.mimeType,
          size: envelope.attachment.size,
        }
      : undefined,
    ...(envelope.largeAttachment ? { largeAttachment: envelope.largeAttachment } : {}),
  };
  const metaBytes = encoder.encode(JSON.stringify(meta));
  const attBytes = envelope.attachment?.data ?? new Uint8Array(0);
  const out = new Uint8Array(4 + metaBytes.length + attBytes.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, metaBytes.length, false);
  out.set(metaBytes, 4);
  if (attBytes.length > 0) {
    out.set(attBytes, 4 + metaBytes.length);
  }
  return out;
}

export function decodeEnvelope(bytes: Uint8Array): DecryptedEnvelope {
  if (bytes.length < 4) {
    throw new DecryptionFailedError('Decrypted payload is malformed.');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const metaLen = view.getUint32(0, false);
  if (4 + metaLen > bytes.length) {
    throw new DecryptionFailedError('Decrypted payload metadata length invalid.');
  }
  const decoder = new TextDecoder();
  const metaJson = decoder.decode(bytes.subarray(4, 4 + metaLen));
  const meta = JSON.parse(metaJson) as {
    message: string;
    createdAt: number;
    receiptToken?: string;
    attachment?: { name: string; mimeType: string; size: number };
    largeAttachment?: LargeAttachmentManifest;
  };
  const attBytes = bytes.slice(4 + metaLen);
  return {
    message: meta.message,
    createdAt: meta.createdAt,
    ...(typeof meta.receiptToken === 'string' ? { receiptToken: meta.receiptToken } : {}),
    attachment: meta.attachment
      ? {
          name: meta.attachment.name,
          mimeType: meta.attachment.mimeType,
          size: meta.attachment.size,
          data: attBytes,
        }
      : undefined,
    ...(meta.largeAttachment ? { largeAttachment: meta.largeAttachment } : {}),
  };
}

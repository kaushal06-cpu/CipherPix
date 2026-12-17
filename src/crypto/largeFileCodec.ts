import { DecryptionFailedError, type LargeAttachmentManifest } from './packet';

export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024 * 1024; // 10 GB (10 GiB)
export const INLINE_ATTACHMENT_MAX_BYTES = 3_000_000; // 3 MB fits inside PNG/WAV/Video & 4.5 MB serverless links
export const LARGE_FILE_CHUNK_BYTES = 4 * 1024 * 1024; // 4 MB AES-256-GCM chunks
export const STREAM_TO_DISK_THRESHOLD_BYTES = 256 * 1024 * 1024; // 256 MB

const FILE_MAGIC = new Uint8Array([0x43, 0x50, 0x58, 0x46]); // "CPXF"
const FILE_VERSION = 1;
const FILE_HEADER_BYTES = 34; // 4 magic + 1 ver + 1 flags + 4 chunkSize + 8 totalSize + 16 fileId
const AUTH_TAG_BYTES = 16;

export interface WritableStreamSink {
  write(data: Uint8Array): Promise<void>;
  close(): Promise<void>;
  abort?(reason?: unknown): Promise<void>;
}

export interface LargeFileProgress {
  percent: number;
  processedBytes: number;
  totalBytes: number;
}

export function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export type AttachmentMediaKind = 'video' | 'audio' | 'image' | 'file';

const EXT_MIME_MAP: Record<string, { kind: AttachmentMediaKind; mimeType: string }> = {
  mp4: { kind: 'video', mimeType: 'video/mp4' },
  m4v: { kind: 'video', mimeType: 'video/mp4' },
  webm: { kind: 'video', mimeType: 'video/webm' },
  mov: { kind: 'video', mimeType: 'video/quicktime' },
  ogv: { kind: 'video', mimeType: 'video/ogg' },
  mkv: { kind: 'video', mimeType: 'video/x-matroska' },
  avi: { kind: 'video', mimeType: 'video/x-msvideo' },
  mp3: { kind: 'audio', mimeType: 'audio/mpeg' },
  wav: { kind: 'audio', mimeType: 'audio/wav' },
  wave: { kind: 'audio', mimeType: 'audio/wav' },
  ogg: { kind: 'audio', mimeType: 'audio/ogg' },
  oga: { kind: 'audio', mimeType: 'audio/ogg' },
  m4a: { kind: 'audio', mimeType: 'audio/mp4' },
  aac: { kind: 'audio', mimeType: 'audio/aac' },
  flac: { kind: 'audio', mimeType: 'audio/flac' },
  opus: { kind: 'audio', mimeType: 'audio/opus' },
  png: { kind: 'image', mimeType: 'image/png' },
  jpg: { kind: 'image', mimeType: 'image/jpeg' },
  jpeg: { kind: 'image', mimeType: 'image/jpeg' },
  gif: { kind: 'image', mimeType: 'image/gif' },
  webp: { kind: 'image', mimeType: 'image/webp' },
  svg: { kind: 'image', mimeType: 'image/svg+xml' },
  avif: { kind: 'image', mimeType: 'image/avif' },
  bmp: { kind: 'image', mimeType: 'image/bmp' },
};

export function inferAttachmentMedia(
  name: string,
  mimeType?: string,
): { kind: AttachmentMediaKind; mimeType: string } {
  const cleanMime = (mimeType || '').trim().toLowerCase();
  if (cleanMime.startsWith('video/')) return { kind: 'video', mimeType: cleanMime };
  if (cleanMime.startsWith('audio/')) return { kind: 'audio', mimeType: cleanMime };
  if (cleanMime.startsWith('image/')) return { kind: 'image', mimeType: cleanMime };

  const dotIdx = name.lastIndexOf('.');
  if (dotIdx !== -1) {
    const ext = name.slice(dotIdx + 1).toLowerCase();
    const hit = EXT_MIME_MAP[ext];
    if (hit) {
      return {
        kind: hit.kind,
        mimeType:
          cleanMime && cleanMime !== 'application/octet-stream' ? cleanMime : hit.mimeType,
      };
    }
  }
  return { kind: 'file', mimeType: cleanMime || 'application/octet-stream' };
}

function getWebCrypto(): Crypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto API is unavailable in this environment.');
  }
  return globalThis.crypto;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(input: string): Uint8Array {
  const padded =
    input.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((input.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function buildChunkIv(fileId: Uint8Array, chunkIndex: number): Uint8Array {
  const iv = new Uint8Array(12);
  iv.set(fileId.subarray(0, 8), 0);
  new DataView(iv.buffer).setUint32(8, chunkIndex >>> 0, false);
  return iv;
}

function buildChunkAad(
  fileId: Uint8Array,
  chunkIndex: number,
  plainChunkLength: number,
): Uint8Array {
  const aad = new Uint8Array(4 + 1 + 16 + 4 + 4);
  aad.set(FILE_MAGIC, 0);
  aad[4] = FILE_VERSION;
  aad.set(fileId, 5);
  const view = new DataView(aad.buffer);
  view.setUint32(21, chunkIndex >>> 0, false);
  view.setUint32(25, plainChunkLength >>> 0, false);
  return aad;
}

function buildFileHeader(chunkSize: number, totalSize: number, fileId: Uint8Array): Uint8Array {
  const header = new Uint8Array(FILE_HEADER_BYTES);
  header.set(FILE_MAGIC, 0);
  header[4] = FILE_VERSION;
  header[5] = 0;
  const view = new DataView(header.buffer);
  view.setUint32(6, chunkSize >>> 0, false);
  view.setBigUint64(10, BigInt(totalSize), false);
  header.set(fileId, 18);
  return header;
}

export async function encryptLargeFile(params: {
  file: Blob;
  name: string;
  mimeType: string;
  chunkSize?: number;
  writable?: WritableStreamSink;
  onProgress?: (progress: LargeFileProgress) => void;
}): Promise<{ manifest: LargeAttachmentManifest; encryptedBlob?: Blob }> {
  const { file, name, mimeType, writable, onProgress } = params;
  const chunkSize = params.chunkSize ?? LARGE_FILE_CHUNK_BYTES;

  if (file.size <= 0) {
    throw new Error('Cannot encrypt an empty attachment.');
  }
  if (file.size > MAX_ATTACHMENT_BYTES) {
    throw new Error('Attachment exceeds the 10 GB maximum limit.');
  }
  if (chunkSize < 1024 || chunkSize > 64 * 1024 * 1024) {
    throw new Error('Invalid chunk size for large file encryption.');
  }

  const cryptoObj = getWebCrypto();
  const rawKey = cryptoObj.getRandomValues(new Uint8Array(32));
  const fileId = cryptoObj.getRandomValues(new Uint8Array(16));
  const aesKey = await cryptoObj.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const totalSize = file.size;
  const totalChunks = Math.ceil(totalSize / chunkSize);
  const header = buildFileHeader(chunkSize, totalSize, fileId);

  const blobParts: ArrayBuffer[] = [];
  if (writable) {
    await writable.write(header);
  } else {
    blobParts.push(toArrayBuffer(header));
  }

  try {
    let offset = 0;
    for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
      const end = Math.min(totalSize, offset + chunkSize);
      const plainBuf = await file.slice(offset, end).arrayBuffer();
      const plainBytes = new Uint8Array(plainBuf);
      const iv = buildChunkIv(fileId, chunkIndex);
      const aad = buildChunkAad(fileId, chunkIndex, plainBytes.length);

      const encBuf = await cryptoObj.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(aad),
          tagLength: 128,
        },
        aesKey,
        plainBuf,
      );

      const lenPrefix = new Uint8Array(4);
      new DataView(lenPrefix.buffer).setUint32(0, encBuf.byteLength, false);

      if (writable) {
        const frame = new Uint8Array(4 + encBuf.byteLength);
        frame.set(lenPrefix, 0);
        frame.set(new Uint8Array(encBuf), 4);
        await writable.write(frame);
      } else {
        blobParts.push(toArrayBuffer(lenPrefix), encBuf);
      }

      offset = end;
      onProgress?.({
        percent: Math.min(100, Math.round((offset / totalSize) * 100)),
        processedBytes: offset,
        totalBytes: totalSize,
      });
    }

    if (writable) {
      await writable.close();
    }

    const manifest: LargeAttachmentManifest = {
      name,
      mimeType: mimeType || 'application/octet-stream',
      size: totalSize,
      chunkSize,
      totalChunks,
      fileIdBase64Url: toBase64Url(fileId),
      keyBase64Url: toBase64Url(rawKey),
    };

    return {
      manifest,
      encryptedBlob: writable
        ? undefined
        : new Blob(blobParts, { type: 'application/octet-stream' }),
    };
  } catch (err) {
    if (writable?.abort) {
      await writable.abort(err).catch(() => undefined);
    }
    throw err;
  }
}

export async function decryptLargeFile(params: {
  encryptedFile: Blob;
  manifest: LargeAttachmentManifest;
  writable?: WritableStreamSink;
  onProgress?: (progress: LargeFileProgress) => void;
}): Promise<{ decryptedBlob?: Blob }> {
  const { encryptedFile, manifest, writable, onProgress } = params;

  if (encryptedFile.size < FILE_HEADER_BYTES) {
    throw new DecryptionFailedError('Encrypted .cpix companion file is too small or corrupted.');
  }

  const headerBytes = new Uint8Array(
    await encryptedFile.slice(0, FILE_HEADER_BYTES).arrayBuffer(),
  );
  for (let i = 0; i < FILE_MAGIC.length; i++) {
    if (headerBytes[i] !== FILE_MAGIC[i]) {
      throw new DecryptionFailedError('Invalid .cpix encrypted file magic header.');
    }
  }
  if (headerBytes[4] !== FILE_VERSION) {
    throw new DecryptionFailedError(`Unsupported .cpix file version (${headerBytes[4]}).`);
  }

  const headerView = new DataView(headerBytes.buffer);
  const headerChunkSize = headerView.getUint32(6, false);
  const headerTotalSize = Number(headerView.getBigUint64(10, false));
  const headerFileId = headerBytes.subarray(18, 34);
  const expectedFileId = fromBase64Url(manifest.fileIdBase64Url);

  if (expectedFileId.length !== 16) {
    throw new DecryptionFailedError('Manifest file identifier is invalid.');
  }
  let fileIdMatch = true;
  for (let i = 0; i < 16; i++) {
    if (headerFileId[i] !== expectedFileId[i]) fileIdMatch = false;
  }
  if (!fileIdMatch) {
    throw new DecryptionFailedError(
      'This .cpix encrypted file does not match the container decryption manifest.',
    );
  }
  if (headerChunkSize !== manifest.chunkSize || headerTotalSize !== manifest.size) {
    throw new DecryptionFailedError(
      'Encrypted .cpix file dimensions do not match the authenticated manifest.',
    );
  }

  const cryptoObj = getWebCrypto();
  const rawKey = fromBase64Url(manifest.keyBase64Url);
  if (rawKey.length !== 32) {
    throw new DecryptionFailedError('Manifest AES-256 key length is invalid.');
  }
  const aesKey = await cryptoObj.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );

  const blobParts: ArrayBuffer[] = [];
  let fileOffset = FILE_HEADER_BYTES;
  let decryptedBytes = 0;

  try {
    for (let chunkIndex = 0; chunkIndex < manifest.totalChunks; chunkIndex++) {
      if (fileOffset + 4 > encryptedFile.size) {
        throw new DecryptionFailedError('Encrypted .cpix file was truncated mid-stream.');
      }
      const lenBuf = await encryptedFile.slice(fileOffset, fileOffset + 4).arrayBuffer();
      const encLen = new DataView(lenBuf).getUint32(0, false);
      fileOffset += 4;

      if (encLen < AUTH_TAG_BYTES || fileOffset + encLen > encryptedFile.size) {
        throw new DecryptionFailedError('Encrypted .cpix chunk frame is truncated or malformed.');
      }

      const expectedPlainLen = Math.min(
        manifest.chunkSize,
        manifest.size - chunkIndex * manifest.chunkSize,
      );
      if (encLen !== expectedPlainLen + AUTH_TAG_BYTES) {
        throw new DecryptionFailedError('Encrypted .cpix chunk length mismatches manifest.');
      }

      const encBuf = await encryptedFile.slice(fileOffset, fileOffset + encLen).arrayBuffer();
      fileOffset += encLen;

      const iv = buildChunkIv(expectedFileId, chunkIndex);
      const aad = buildChunkAad(expectedFileId, chunkIndex, expectedPlainLen);

      let plainBuf: ArrayBuffer;
      try {
        plainBuf = await cryptoObj.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: toArrayBuffer(iv),
            additionalData: toArrayBuffer(aad),
            tagLength: 128,
          },
          aesKey,
          encBuf,
        );
      } catch {
        throw new DecryptionFailedError(
          `AES-GCM authentication failed on chunk ${chunkIndex + 1} of ${manifest.totalChunks}.`,
        );
      }

      if (writable) {
        await writable.write(new Uint8Array(plainBuf));
      } else {
        blobParts.push(plainBuf);
      }

      decryptedBytes += plainBuf.byteLength;
      onProgress?.({
        percent: Math.min(100, Math.round((decryptedBytes / manifest.size) * 100)),
        processedBytes: decryptedBytes,
        totalBytes: manifest.size,
      });
    }

    if (fileOffset !== encryptedFile.size || decryptedBytes !== manifest.size) {
      throw new DecryptionFailedError(
        'Encrypted .cpix file contains unexpected trailing data or incomplete bytes.',
      );
    }

    if (writable) {
      await writable.close();
    }

    return {
      decryptedBlob: writable
        ? undefined
        : new Blob(blobParts, { type: manifest.mimeType || 'application/octet-stream' }),
    };
  } catch (err) {
    if (writable?.abort) {
      await writable.abort(err).catch(() => undefined);
    }
    throw err;
  }
}

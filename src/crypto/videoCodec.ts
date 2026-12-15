import { randomBytes } from './cipher';
import { ImageCorruptedError, ParsedPacket, parsePacket } from './packet';
import {
  CARRIER_HEADER_OVERHEAD,
  CARRIER_NONCE_LEN,
  buildWhitenedContainerPayload,
  unwhitenPacketLength,
  xorWithKeystream,
} from './stego';

export type VideoCarrierType = 'video-mp4' | 'video-webm';

export interface VideoAnalysisResult {
  format: 'mp4' | 'webm';
  containerSizeBytes: number;
  carrierBoxType: 'uuid' | 'ebml-void';
  summary: string;
}

export interface Mp4BoxInfo {
  type: string;
  offset: number;
  size: number;
  headerSize: number;
  dataOffset: number;
  endOffset: number;
}

export function detectVideoFormatFromBytes(
  bytes: Uint8Array,
): 'mp4' | 'webm' | null {
  if (bytes.length >= 12) {
    const boxType = String.fromCharCode(bytes[4], bytes[5], bytes[6], bytes[7]);
    if (boxType === 'ftyp') {
      return 'mp4';
    }
  }
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x1a &&
    bytes[1] === 0x45 &&
    bytes[2] === 0xdf &&
    bytes[3] === 0xa3
  ) {
    return 'webm';
  }
  return null;
}

export function inspectMp4Boxes(bytes: Uint8Array): Mp4BoxInfo[] {
  if (bytes.length < 16) {
    throw new ImageCorruptedError('MP4 file is truncated.');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const boxes: Mp4BoxInfo[] = [];
  let offset = 0;

  while (offset + 8 <= bytes.length) {
    const size32 = view.getUint32(offset, false);
    const type = String.fromCharCode(
      bytes[offset + 4],
      bytes[offset + 5],
      bytes[offset + 6],
      bytes[offset + 7],
    );
    let headerSize = 8;
    let totalSize = size32;

    if (size32 === 1) {
      if (offset + 16 > bytes.length) {
        throw new ImageCorruptedError('Truncated 64-bit MP4 box header.');
      }
      const hi = view.getUint32(offset + 8, false);
      const lo = view.getUint32(offset + 12, false);
      totalSize = hi * 0x100000000 + lo;
      headerSize = 16;
    } else if (size32 === 0) {
      totalSize = bytes.length - offset;
    }

    if (totalSize < headerSize || offset + totalSize > bytes.length) {
      throw new ImageCorruptedError(`Malformed MP4 box "${type}" bounds.`);
    }

    boxes.push({
      type,
      offset,
      size: totalSize,
      headerSize,
      dataOffset: offset + headerSize,
      endOffset: offset + totalSize,
    });

    offset += totalSize;
  }

  if (boxes.length === 0 || boxes[0].type !== 'ftyp' || offset !== bytes.length) {
    throw new ImageCorruptedError('Invalid ISO BMFF MP4 structure.');
  }

  return boxes;
}

export function encodePacketIntoMp4Bytes(
  mp4Bytes: Uint8Array,
  packetBytes: Uint8Array,
): {
  videoBytes: Uint8Array;
  carrier: 'video-mp4';
  analysis: VideoAnalysisResult;
} {
  inspectMp4Boxes(mp4Bytes);
  const whitened = buildWhitenedContainerPayload(packetBytes);
  const uuid16 = randomBytes(16); // Randomized vendor UUID leaks zero static signatures
  const boxSize = 8 + 16 + whitened.length;

  const box = new Uint8Array(boxSize);
  const view = new DataView(box.buffer);
  view.setUint32(0, boxSize, false);
  box.set([0x75, 0x75, 0x69, 0x64], 4); // "uuid"
  box.set(uuid16, 8);
  box.set(whitened, 24);

  const out = new Uint8Array(mp4Bytes.length + box.length);
  out.set(mp4Bytes, 0);
  out.set(box, mp4Bytes.length);

  return {
    videoBytes: out,
    carrier: 'video-mp4',
    analysis: {
      format: 'mp4',
      containerSizeBytes: out.length,
      carrierBoxType: 'uuid',
      summary: `Packed into a spec-compliant trailing ISO BMFF uuid box (${(out.length / 1024).toFixed(1)} KB MP4), keeping original video/audio chunk offsets intact.`,
    },
  };
}

function tryUnwhitenPayload(payload: Uint8Array): { packetBytes: Uint8Array; parsed: ParsedPacket } | null {
  if (payload.length < CARRIER_HEADER_OVERHEAD + 44) return null;
  const nonce16 = payload.subarray(0, CARRIER_NONCE_LEN);
  const maskedLen = payload.subarray(CARRIER_NONCE_LEN, CARRIER_HEADER_OVERHEAD);
  const packetLen = unwhitenPacketLength(nonce16, maskedLen);
  if (packetLen < 44 || CARRIER_HEADER_OVERHEAD + packetLen > payload.length) {
    return null;
  }
  const maskedFramed = payload.subarray(CARRIER_NONCE_LEN, CARRIER_HEADER_OVERHEAD + packetLen);
  const unmasked = xorWithKeystream(nonce16, maskedFramed);
  const packetBytes = unmasked.slice(4);
  const parsed = parsePacket(packetBytes);
  return { packetBytes, parsed };
}

export function extractPacketFromMp4Bytes(mp4Bytes: Uint8Array): {
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: 'video-mp4';
} {
  const boxes = inspectMp4Boxes(mp4Bytes);
  for (let i = boxes.length - 1; i >= 0; i--) {
    const b = boxes[i];
    if (b.type === 'uuid' && b.endOffset - b.dataOffset >= 16 + CARRIER_HEADER_OVERHEAD + 44) {
      const candidate = mp4Bytes.subarray(b.dataOffset + 16, b.endOffset);
      try {
        const hit = tryUnwhitenPayload(candidate);
        if (hit) {
          return { ...hit, carrier: 'video-mp4' };
        }
      } catch {
        // Ignore unrelated MP4 uuid boxes
      }
    }
  }
  throw new ImageCorruptedError(
    'No valid CipherPix payload found in MP4 container. Social media re-encoding strips custom uuid boxes.',
  );
}

// EBML variable-size integer helpers for WebM/Matroska
function readEbmlVint(
  bytes: Uint8Array,
  offset: number,
  keepMarkerBit = false,
): { value: number; width: number; isUnknown: boolean } | null {
  if (offset >= bytes.length) return null;
  const first = bytes[offset];
  if (first === 0) return null;
  let width = 1;
  let mask = 0x80;
  while (width <= 8 && (first & mask) === 0) {
    width++;
    mask >>= 1;
  }
  if (width > 8 || offset + width > bytes.length) return null;

  let value = keepMarkerBit ? first : first & (mask - 1);
  let allOnes = !keepMarkerBit && (first & (mask - 1)) === mask - 1;
  for (let i = 1; i < width; i++) {
    const b = bytes[offset + i];
    if (b !== 0xff) allOnes = false;
    value = value * 256 + b;
  }
  return { value, width, isUnknown: allOnes };
}

function encodeEbmlDataSize8(value: number): Uint8Array {
  const out = new Uint8Array(8);
  let rem = value;
  for (let i = 7; i >= 1; i--) {
    out[i] = rem & 0xff;
    rem = Math.floor(rem / 256);
  }
  out[0] = 0x01 | (rem & 0x7f);
  return out;
}

function encodeEbmlVoidElement(payload: Uint8Array): Uint8Array {
  const sizeBytes = encodeEbmlDataSize8(payload.length);
  const el = new Uint8Array(1 + 8 + payload.length);
  el[0] = 0xec; // EBML Void element ID
  el.set(sizeBytes, 1);
  el.set(payload, 9);
  return el;
}

export function encodePacketIntoWebmBytes(
  webmBytes: Uint8Array,
  packetBytes: Uint8Array,
): {
  videoBytes: Uint8Array;
  carrier: 'video-webm';
  analysis: VideoAnalysisResult;
} {
  if (detectVideoFormatFromBytes(webmBytes) !== 'webm') {
    throw new ImageCorruptedError('Invalid WebM / EBML header.');
  }

  // Parse EBML header element (starts with 0x1A45DFA3)
  const ebmlSize = readEbmlVint(webmBytes, 4, false);
  if (!ebmlSize || ebmlSize.isUnknown) {
    throw new ImageCorruptedError('Malformed EBML header size.');
  }
  const segOffset = 4 + ebmlSize.width + ebmlSize.value;
  if (
    segOffset + 5 > webmBytes.length ||
    webmBytes[segOffset] !== 0x18 ||
    webmBytes[segOffset + 1] !== 0x53 ||
    webmBytes[segOffset + 2] !== 0x80 ||
    webmBytes[segOffset + 3] !== 0x67
  ) {
    throw new ImageCorruptedError('WebM Segment header not found.');
  }

  const segSizeVint = readEbmlVint(webmBytes, segOffset + 4, false);
  if (!segSizeVint) {
    throw new ImageCorruptedError('Malformed WebM Segment size.');
  }

  const whitened = buildWhitenedContainerPayload(packetBytes);
  const voidEl = encodeEbmlVoidElement(whitened);

  const out = new Uint8Array(webmBytes.length + voidEl.length);
  out.set(webmBytes, 0);
  out.set(voidEl, webmBytes.length);

  // If Segment has explicit finite VINT size, widen it to encompass the appended EBML Void element
  if (!segSizeVint.isUnknown) {
    const newSegSize = segSizeVint.value + voidEl.length;
    const width = segSizeVint.width;
    const maxRepresentable = Math.pow(2, width * 7) - 2;
    if (newSegSize <= maxRepresentable) {
      let rem = newSegSize;
      for (let i = width - 1; i >= 1; i--) {
        out[segOffset + 4 + i] = rem & 0xff;
        rem = Math.floor(rem / 256);
      }
      const marker = 1 << (8 - width);
      out[segOffset + 4] = marker | (rem & (marker - 1));
    }
  }

  return {
    videoBytes: out,
    carrier: 'video-webm',
    analysis: {
      format: 'webm',
      containerSizeBytes: out.length,
      carrierBoxType: 'ebml-void',
      summary: `Packed into a spec-compliant EBML Void element inside the WebM Segment (${(out.length / 1024).toFixed(1)} KB WebM).`,
    },
  };
}

export function extractPacketFromWebmBytes(webmBytes: Uint8Array): {
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: 'video-webm';
} {
  if (detectVideoFormatFromBytes(webmBytes) !== 'webm') {
    throw new ImageCorruptedError('Invalid WebM / EBML container.');
  }

  const ebmlSize = readEbmlVint(webmBytes, 4, false);
  if (!ebmlSize || ebmlSize.isUnknown) {
    throw new ImageCorruptedError('Malformed WebM EBML header.');
  }
  const segOffset = 4 + ebmlSize.width + ebmlSize.value;
  if (
    segOffset + 5 > webmBytes.length ||
    webmBytes[segOffset] !== 0x18 ||
    webmBytes[segOffset + 1] !== 0x53 ||
    webmBytes[segOffset + 2] !== 0x80 ||
    webmBytes[segOffset + 3] !== 0x67
  ) {
    throw new ImageCorruptedError('WebM Segment header missing.');
  }

  const segSizeVint = readEbmlVint(webmBytes, segOffset + 4, false);
  if (!segSizeVint) {
    throw new ImageCorruptedError('Malformed WebM Segment size.');
  }

  let cursor = segOffset + 4 + segSizeVint.width;
  const segmentEnd = segSizeVint.isUnknown
    ? webmBytes.length
    : Math.min(webmBytes.length, cursor + segSizeVint.value);

  const candidates: Uint8Array[] = [];
  while (cursor + 2 < segmentEnd) {
    const idInfo = readEbmlVint(webmBytes, cursor, true);
    if (!idInfo) break;
    const sizeInfo = readEbmlVint(webmBytes, cursor + idInfo.width, false);
    if (!sizeInfo || sizeInfo.isUnknown) break;

    const dataStart = cursor + idInfo.width + sizeInfo.width;
    const dataEnd = dataStart + sizeInfo.value;
    if (dataEnd > segmentEnd) break;

    if (idInfo.width === 1 && webmBytes[cursor] === 0xec) {
      candidates.push(webmBytes.subarray(dataStart, dataEnd));
    }
    cursor = dataEnd;
  }

  // Fallback check if an EBML Void element sits right at EOF after unknown-length subelements
  if (candidates.length === 0) {
    for (let i = Math.max(segOffset, webmBytes.length - 2_500_000); i + 9 < webmBytes.length; i++) {
      if (webmBytes[i] === 0xec && webmBytes[i + 1] === 0x01) {
        const sizeInfo = readEbmlVint(webmBytes, i + 1, false);
        if (
          sizeInfo &&
          sizeInfo.width === 8 &&
          i + 9 + sizeInfo.value === webmBytes.length
        ) {
          candidates.push(webmBytes.subarray(i + 9, webmBytes.length));
          break;
        }
      }
    }
  }

  for (let i = candidates.length - 1; i >= 0; i--) {
    try {
      const hit = tryUnwhitenPayload(candidates[i]);
      if (hit) {
        return { ...hit, carrier: 'video-webm' };
      }
    } catch {
      // Ignore unrelated Void padding blocks
    }
  }

  throw new ImageCorruptedError(
    'No valid CipherPix packet found in WebM container. Social media video transcoding removes container padding boxes.',
  );
}

export function extractPacketFromVideoBytesAuto(videoBytes: Uint8Array): {
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: VideoCarrierType;
} {
  const fmt = detectVideoFormatFromBytes(videoBytes);
  if (fmt === 'mp4') return extractPacketFromMp4Bytes(videoBytes);
  if (fmt === 'webm') return extractPacketFromWebmBytes(videoBytes);
  throw new ImageCorruptedError(
    'Unsupported video container. Upload an un-reencoded CipherPix MP4 or WebM file.',
  );
}

/**
 * Records a short (~1s) genuine animated visual cipher clip in the browser using
 * HTMLCanvasElement.captureStream() + MediaRecorder for WebM or MP4 video containers.
 */
export async function createSampleCipherVideoBlob(durationMs = 1050): Promise<{
  blob: Blob;
  mimeType: 'video/webm' | 'video/mp4';
}> {
  if (typeof document === 'undefined' || typeof MediaRecorder === 'undefined') {
    throw new Error('MediaRecorder is unavailable in this environment. Upload an MP4 or WebM cover video.');
  }

  const canvas = document.createElement('canvas');
  canvas.width = 320;
  canvas.height = 180;
  const ctx = canvas.getContext('2d');
  if (!ctx || typeof canvas.captureStream !== 'function') {
    throw new Error('Canvas video capture is unavailable. Upload an MP4 or WebM cover video.');
  }

  const candidates = [
    'video/webm;codecs=vp8',
    'video/webm;codecs=vp9',
    'video/webm',
    'video/mp4',
  ];
  const chosenMime = candidates.find((m) => MediaRecorder.isTypeSupported(m)) || '';
  const stream = canvas.captureStream(15);
  const recorder = chosenMime
    ? new MediaRecorder(stream, { mimeType: chosenMime, videoBitsPerSecond: 320_000 })
    : new MediaRecorder(stream);

  const chunks: BlobPart[] = [];
  recorder.ondataavailable = (e) => {
    if (e.data && e.data.size > 0) chunks.push(e.data);
  };

  let frame = 0;
  const drawFrame = () => {
    ctx.fillStyle = '#090d16';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    for (let y = 0; y < 9; y++) {
      for (let x = 0; x < 16; x++) {
        const v = ((x * 37 + y * 53 + frame * 19) % 256);
        ctx.fillStyle = `rgb(${(v >> 1) + 20}, ${Math.min(255, v + 40)}, 220)`;
        ctx.fillRect(x * 20 + 2, y * 20 + 2, 16, 16);
      }
    }
    ctx.fillStyle = 'rgba(15, 23, 42, 0.86)';
    ctx.fillRect(16, 68, 288, 44);
    ctx.fillStyle = '#f8fafc';
    ctx.font = 'bold 14px monospace';
    ctx.textAlign = 'center';
    ctx.fillText('CIPHERPIX · ENCRYPTED VIDEO', 160, 95);
    frame++;
  };

  drawFrame();
  const interval = window.setInterval(drawFrame, 66);

  const recordedBlob = await new Promise<Blob>((resolve, reject) => {
    recorder.onerror = () => reject(new Error('Failed to record cipher video container.'));
    recorder.onstop = () => {
      window.clearInterval(interval);
      stream.getTracks().forEach((t) => t.stop());
      const outType = chosenMime.includes('mp4') ? 'video/mp4' : 'video/webm';
      resolve(new Blob(chunks, { type: outType }));
    };
    recorder.start(200);
    window.setTimeout(() => {
      if (recorder.state !== 'inactive') {
        recorder.stop();
      }
    }, durationMs);
  });

  const mimeType = recordedBlob.type.includes('mp4') ? 'video/mp4' : 'video/webm';
  return { blob: recordedBlob, mimeType };
}

export async function encodePacketToVideoBlob(
  packetBytes: Uint8Array,
  options?: {
    coverFile?: Blob | null;
  },
): Promise<{
  blob: Blob;
  dataUrl: string;
  mimeType: 'video/mp4' | 'video/webm';
  carrier: VideoCarrierType;
  videoAnalysis: VideoAnalysisResult;
}> {
  let sourceBytes: Uint8Array;
  if (options?.coverFile) {
    sourceBytes = new Uint8Array(await options.coverFile.arrayBuffer());
  } else {
    const generated = await createSampleCipherVideoBlob();
    sourceBytes = new Uint8Array(await generated.blob.arrayBuffer());
  }

  const fmt = detectVideoFormatFromBytes(sourceBytes);
  if (!fmt) {
    throw new Error('Cover video must be a valid MP4 (.mp4/.mov) or WebM (.webm) file.');
  }

  const encoded =
    fmt === 'mp4'
      ? encodePacketIntoMp4Bytes(sourceBytes, packetBytes)
      : encodePacketIntoWebmBytes(sourceBytes, packetBytes);

  const mimeType = fmt === 'mp4' ? 'video/mp4' : 'video/webm';
  const copy = new Uint8Array(encoded.videoBytes);
  const blob = new Blob([copy.buffer], { type: mimeType });
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error('Failed to read video container.'));
    reader.readAsDataURL(blob);
  });

  return {
    blob,
    dataUrl,
    mimeType,
    carrier: encoded.carrier,
    videoAnalysis: encoded.analysis,
  };
}

export async function decodeVideoBlobToPacket(fileOrBlob: Blob): Promise<{
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: VideoCarrierType;
}> {
  const bytes = new Uint8Array(await fileOrBlob.arrayBuffer());
  return extractPacketFromVideoBytesAuto(bytes);
}

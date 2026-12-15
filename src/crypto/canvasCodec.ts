import {
  EncodedPixelImage,
  StegoAnalysisResult,
  analyzeStegoResistance,
  calculateLsbCapacityBytes,
  encodeAdaptiveLsbPixels,
  encodeLsbPixels,
  encodeNoisePixels,
  extractPacketFromRgbaAuto,
} from './stego';
import type { ParsedPacket } from './packet';

async function loadBitmapOrImageElement(blob: Blob): Promise<{
  width: number;
  height: number;
  draw: (ctx: CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D) => void;
  cleanup: () => void;
}> {
  if (typeof createImageBitmap === 'function') {
    try {
      const bitmap = await createImageBitmap(blob);
      return {
        width: bitmap.width,
        height: bitmap.height,
        draw: (ctx) => ctx.drawImage(bitmap, 0, 0),
        cleanup: () => bitmap.close(),
      };
    } catch {
      // Fallback for Safari/older mobile browsers where createImageBitmap rejects certain blobs
    }
  }

  const url = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Failed to decode image in browser.'));
      el.src = url;
    });
    return {
      width: img.naturalWidth || img.width,
      height: img.naturalHeight || img.height,
      draw: (ctx) => ctx.drawImage(img, 0, 0),
      cleanup: () => URL.revokeObjectURL(url),
    };
  } catch (err) {
    URL.revokeObjectURL(url);
    throw err;
  }
}

async function rgbaToPngBlob(
  rgba: Uint8ClampedArray,
  width: number,
  height: number,
): Promise<Blob> {
  const imageData = new ImageData(new Uint8ClampedArray(rgba), width, height);

  if (typeof OffscreenCanvas !== 'undefined') {
    try {
      const canvas = new OffscreenCanvas(width, height);
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      if (ctx && typeof canvas.convertToBlob === 'function') {
        ctx.putImageData(imageData, 0, 0);
        return await canvas.convertToBlob({ type: 'image/png' });
      }
    } catch {
      // Fall back to standard DOM canvas (e.g., older Safari versions)
    }
  }

  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) throw new Error('Failed to create 2D canvas context.');
  ctx.putImageData(imageData, 0, 0);
  return new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (!blob) reject(new Error('PNG export failed.'));
      else resolve(blob);
    }, 'image/png');
  });
}

export async function readImageFileToRgba(fileOrBlob: Blob): Promise<{
  rgba: Uint8ClampedArray;
  width: number;
  height: number;
}> {
  const source = await loadBitmapOrImageElement(fileOrBlob);
  try {
    const { width, height } = source;

    if (typeof OffscreenCanvas !== 'undefined') {
      try {
        const canvas = new OffscreenCanvas(width, height);
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        if (ctx) {
          source.draw(ctx);
          const data = ctx.getImageData(0, 0, width, height);
          return { rgba: data.data, width, height };
        }
      } catch {
        // Fallback to HTMLCanvasElement
      }
    }

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) throw new Error('Failed to create 2D canvas context.');
    source.draw(ctx);
    const data = ctx.getImageData(0, 0, width, height);
    return { rgba: data.data, width, height };
  } finally {
    source.cleanup();
  }
}

export async function encodePacketToPngBlob(
  packetBytes: Uint8Array,
  options?: {
    coverFile?: Blob | null;
    bitsPerChannel?: 1 | 2;
    adaptive?: boolean;
  },
): Promise<{
  blob: Blob;
  dataUrl: string;
  width: number;
  height: number;
  carrier: EncodedPixelImage['carrier'];
  analysis?: StegoAnalysisResult;
}> {
  let encoded: EncodedPixelImage;
  let analysis: StegoAnalysisResult | undefined;

  if (options?.coverFile) {
    const cover = await readImageFileToRgba(options.coverFile);
    if (options.adaptive) {
      encoded = encodeAdaptiveLsbPixels(cover.rgba, cover.width, cover.height, packetBytes);
    } else {
      encoded = encodeLsbPixels(
        cover.rgba,
        cover.width,
        cover.height,
        packetBytes,
        options.bitsPerChannel ?? 1,
      );
    }
    analysis = analyzeStegoResistance(encoded.rgba, encoded.width, encoded.height, cover.rgba);
  } else {
    encoded = encodeNoisePixels(packetBytes);
  }

  const blob = await rgbaToPngBlob(encoded.rgba, encoded.width, encoded.height);
  const dataUrl = await blobToDataUrl(blob);
  return {
    blob,
    dataUrl,
    width: encoded.width,
    height: encoded.height,
    carrier: encoded.carrier,
    ...(analysis ? { analysis } : {}),
  };
}

export async function inspectCoverCapacity(
  coverFile: Blob,
  bitsPerChannel: 1 | 2 = 1,
): Promise<{ width: number; height: number; capacityBytes: number }> {
  const source = await loadBitmapOrImageElement(coverFile);
  try {
    const capacityBytes = calculateLsbCapacityBytes(
      source.width,
      source.height,
      bitsPerChannel,
    );
    return { width: source.width, height: source.height, capacityBytes };
  } finally {
    source.cleanup();
  }
}

export async function decodePngBlobToPacket(fileOrBlob: Blob): Promise<{
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: 'noise' | 'lsb-1' | 'lsb-2' | 'lsb-adaptive';
  width: number;
  height: number;
}> {
  const { rgba, width, height } = await readImageFileToRgba(fileOrBlob);
  const result = extractPacketFromRgbaAuto(rgba, width, height);
  return { ...result, width, height };
}

export function blobToDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error('Failed to read PNG blob.'));
    reader.readAsDataURL(blob);
  });
}

export async function blobToBase64(blob: Blob): Promise<string> {
  const buf = new Uint8Array(await blob.arrayBuffer());
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < buf.length; i += chunk) {
    binary += String.fromCharCode(...buf.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export type ContainerMediaType = 'image' | 'audio' | 'video';

export function detectContainerMimeType(bytes: Uint8Array): {
  mediaType: ContainerMediaType;
  mimeType: 'image/png' | 'audio/wav' | 'video/mp4' | 'video/webm';
} {
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    return { mediaType: 'image', mimeType: 'image/png' };
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x41 &&
    bytes[10] === 0x56 &&
    bytes[11] === 0x45
  ) {
    return { mediaType: 'audio', mimeType: 'audio/wav' };
  }
  if (
    bytes.length >= 12 &&
    bytes[4] === 0x66 &&
    bytes[5] === 0x74 &&
    bytes[6] === 0x79 &&
    bytes[7] === 0x70
  ) {
    return { mediaType: 'video', mimeType: 'video/mp4' };
  }
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x1a &&
    bytes[1] === 0x45 &&
    bytes[2] === 0xdf &&
    bytes[3] === 0xa3
  ) {
    return { mediaType: 'video', mimeType: 'video/webm' };
  }
  return { mediaType: 'image', mimeType: 'image/png' };
}

export function base64ToMediaBlob(base64: string): {
  blob: Blob;
  mediaType: ContainerMediaType;
  mimeType: 'image/png' | 'audio/wav' | 'video/mp4' | 'video/webm';
} {
  const clean = base64.replace(
    /^data:(image\/png|audio\/(wav|wave|x-wav)|video\/(mp4|webm|quicktime));base64,/,
    '',
  );
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const detected = detectContainerMimeType(bytes);
  return {
    blob: new Blob([bytes], { type: detected.mimeType }),
    mediaType: detected.mediaType,
    mimeType: detected.mimeType,
  };
}

export function base64ToPngBlob(base64: string): Blob {
  return base64ToMediaBlob(base64).blob;
}

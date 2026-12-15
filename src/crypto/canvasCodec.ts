import {
  EncodedPixelImage,
  calculateLsbCapacityBytes,
  encodeLsbPixels,
  encodeNoisePixels,
  extractPacketFromRgbaAuto,
} from './stego';
import type { ParsedPacket } from './packet';

async function rgbaToPngBlob(
  rgba: Uint8ClampedArray,
  width: number,
  height: number,
): Promise<Blob> {
  const imageData = new ImageData(new Uint8ClampedArray(rgba), width, height);

  if (typeof OffscreenCanvas !== 'undefined') {
    const canvas = new OffscreenCanvas(width, height);
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) throw new Error('Failed to create 2D OffscreenCanvas context.');
    ctx.putImageData(imageData, 0, 0);
    return canvas.convertToBlob({ type: 'image/png' });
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
  const bitmap = await createImageBitmap(fileOrBlob);
  try {
    const width = bitmap.width;
    const height = bitmap.height;

    if (typeof OffscreenCanvas !== 'undefined') {
      const canvas = new OffscreenCanvas(width, height);
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      if (!ctx) throw new Error('Failed to create 2D OffscreenCanvas context.');
      ctx.drawImage(bitmap, 0, 0);
      const data = ctx.getImageData(0, 0, width, height);
      return { rgba: data.data, width, height };
    }

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) throw new Error('Failed to create 2D canvas context.');
    ctx.drawImage(bitmap, 0, 0);
    const data = ctx.getImageData(0, 0, width, height);
    return { rgba: data.data, width, height };
  } finally {
    bitmap.close();
  }
}

export async function encodePacketToPngBlob(
  packetBytes: Uint8Array,
  options?: {
    coverFile?: Blob | null;
    bitsPerChannel?: 1 | 2;
  },
): Promise<{
  blob: Blob;
  dataUrl: string;
  width: number;
  height: number;
  carrier: EncodedPixelImage['carrier'];
}> {
  let encoded: EncodedPixelImage;
  if (options?.coverFile) {
    const cover = await readImageFileToRgba(options.coverFile);
    encoded = encodeLsbPixels(
      cover.rgba,
      cover.width,
      cover.height,
      packetBytes,
      options.bitsPerChannel ?? 1,
    );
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
  };
}

export async function inspectCoverCapacity(
  coverFile: Blob,
  bitsPerChannel: 1 | 2 = 1,
): Promise<{ width: number; height: number; capacityBytes: number }> {
  const bitmap = await createImageBitmap(coverFile);
  try {
    const capacityBytes = calculateLsbCapacityBytes(
      bitmap.width,
      bitmap.height,
      bitsPerChannel,
    );
    return { width: bitmap.width, height: bitmap.height, capacityBytes };
  } finally {
    bitmap.close();
  }
}

export async function decodePngBlobToPacket(fileOrBlob: Blob): Promise<{
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: 'noise' | 'lsb-1' | 'lsb-2';
  width: number;
  height: number;
}> {
  const { rgba, width, height } = await readImageFileToRgba(fileOrBlob);
  const result = extractPacketFromRgbaAuto(rgba);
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

export function base64ToPngBlob(base64: string): Blob {
  const clean = base64.replace(/^data:image\/png;base64,/, '');
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new Blob([bytes], { type: 'image/png' });
}

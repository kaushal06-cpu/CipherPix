import { randomBytes } from './cipher';
import { ImageCorruptedError, ParsedPacket, parsePacket } from './packet';
import {
  CARRIER_HEADER_OVERHEAD,
  CARRIER_NONCE_LEN,
  buildWhitenedContainerPayload,
  unwhitenPacketLength,
  xorWithKeystream,
} from './stego';

export type AudioCarrierType = 'audio-pcm' | 'audio-lsb-1' | 'audio-lsb-2';

export interface AudioAnalysisResult {
  snrDb: number | null;
  sampleRate: number;
  channels: number;
  durationSec: number;
  bitsPerSample: 16;
  summary: string;
}

export interface ParsedWavAudio {
  sampleRate: number;
  channels: number;
  bitsPerSample: 16;
  samples: Int16Array;
  durationSec: number;
}

export function buildWavBytes(
  samples: Int16Array,
  sampleRate = 44100,
  channels = 1,
): Uint8Array {
  const bitsPerSample = 16;
  const blockAlign = channels * (bitsPerSample / 8);
  const byteRate = sampleRate * blockAlign;
  const dataByteLength = samples.length * 2;
  const totalSize = 44 + dataByteLength;

  const out = new Uint8Array(totalSize);
  const view = new DataView(out.buffer);

  // RIFF header
  out.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  view.setUint32(4, 36 + dataByteLength, true);
  out.set([0x57, 0x41, 0x56, 0x45], 8); // "WAVE"

  // fmt subchunk
  out.set([0x66, 0x6d, 0x74, 0x20], 12); // "fmt "
  view.setUint32(16, 16, true); // PCM subchunk size
  view.setUint16(20, 1, true); // PCM format = 1
  view.setUint16(22, channels, true);
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, byteRate, true);
  view.setUint16(32, blockAlign, true);
  view.setUint16(34, bitsPerSample, true);

  // data subchunk
  out.set([0x64, 0x61, 0x74, 0x61], 36); // "data"
  view.setUint32(40, dataByteLength, true);

  for (let i = 0; i < samples.length; i++) {
    view.setInt16(44 + i * 2, samples[i], true);
  }

  return out;
}

export function parseWavBytes(wavBytes: Uint8Array): ParsedWavAudio {
  if (wavBytes.length < 44) {
    throw new ImageCorruptedError('WAV file is truncated or too small.');
  }
  const view = new DataView(wavBytes.buffer, wavBytes.byteOffset, wavBytes.byteLength);
  const riff = String.fromCharCode(wavBytes[0], wavBytes[1], wavBytes[2], wavBytes[3]);
  const wave = String.fromCharCode(wavBytes[8], wavBytes[9], wavBytes[10], wavBytes[11]);
  if (riff !== 'RIFF' || wave !== 'WAVE') {
    throw new ImageCorruptedError('Invalid RIFF/WAVE header. Lossy audio formats cannot preserve LSB bits.');
  }

  let offset = 12;
  let audioFormat = 0;
  let channels = 0;
  let sampleRate = 0;
  let bitsPerSample = 0;
  let dataOffset = -1;
  let dataSize = 0;

  while (offset + 8 <= wavBytes.length) {
    const chunkId = String.fromCharCode(
      wavBytes[offset],
      wavBytes[offset + 1],
      wavBytes[offset + 2],
      wavBytes[offset + 3],
    );
    const chunkSize = view.getUint32(offset + 4, true);
    const payloadStart = offset + 8;
    const payloadEnd = payloadStart + chunkSize;
    if (payloadEnd > wavBytes.length) {
      throw new ImageCorruptedError(`Truncated WAV chunk "${chunkId}".`);
    }

    if (chunkId === 'fmt ') {
      if (chunkSize < 16) {
        throw new ImageCorruptedError('Invalid WAV fmt chunk.');
      }
      audioFormat = view.getUint16(payloadStart, true);
      channels = view.getUint16(payloadStart + 2, true);
      sampleRate = view.getUint32(payloadStart + 4, true);
      bitsPerSample = view.getUint16(payloadStart + 14, true);
    } else if (chunkId === 'data') {
      dataOffset = payloadStart;
      dataSize = chunkSize;
      break;
    }

    // Chunks are padded to even byte boundaries
    offset = payloadEnd + (chunkSize & 1);
  }

  if (
    (audioFormat !== 1 && audioFormat !== 0xfffe) ||
    channels < 1 ||
    channels > 8 ||
    sampleRate < 8000 ||
    bitsPerSample !== 16 ||
    dataOffset < 0 ||
    dataSize < 2
  ) {
    throw new ImageCorruptedError('WAV must be uncompressed 16-bit PCM audio.');
  }

  const sampleCount = Math.floor(dataSize / 2);
  const samples = new Int16Array(sampleCount);
  for (let i = 0; i < sampleCount; i++) {
    samples[i] = view.getInt16(dataOffset + i * 2, true);
  }

  return {
    sampleRate,
    channels,
    bitsPerSample: 16,
    samples,
    durationSec: sampleCount / (sampleRate * channels),
  };
}

export function calculateWavLsbCapacityBytes(
  sampleCount: number,
  bitsPerSampleSlot: 1 | 2 = 1,
): number {
  const totalBits = sampleCount * bitsPerSampleSlot;
  return Math.max(0, Math.floor(totalBits / 8) - CARRIER_HEADER_OVERHEAD);
}

export function computeWavSnrDb(original: Int16Array, stego: Int16Array): number | null {
  const len = Math.min(original.length, stego.length);
  if (len === 0) return null;
  let signalPower = 0;
  let noisePower = 0;
  for (let i = 0; i < len; i++) {
    const s = original[i];
    const d = stego[i] - s;
    signalPower += s * s;
    noisePower += d * d;
  }
  if (noisePower === 0) return 99;
  if (signalPower === 0) return 0;
  return Math.round(10 * Math.log10(signalPower / noisePower) * 10) / 10;
}

export function encodePacketToPcmWavBytes(
  packetBytes: Uint8Array,
  sampleRate = 44100,
): {
  wavBytes: Uint8Array;
  carrier: 'audio-pcm';
  analysis: AudioAnalysisResult;
} {
  const container = buildWhitenedContainerPayload(packetBytes);
  const payloadSamples = Math.ceil(container.length / 2);
  // Ensure at least 1.5s playable duration at 44.1 kHz mono
  const totalSamples = Math.max(Math.floor(sampleRate * 1.5), payloadSamples);
  const paddedBytes = new Uint8Array(totalSamples * 2);
  paddedBytes.set(container, 0);
  if (paddedBytes.length > container.length) {
    paddedBytes.set(randomBytes(paddedBytes.length - container.length), container.length);
  }

  const samples = new Int16Array(totalSamples);
  const byteView = new DataView(paddedBytes.buffer, paddedBytes.byteOffset, paddedBytes.byteLength);
  for (let i = 0; i < totalSamples; i++) {
    samples[i] = byteView.getInt16(i * 2, true);
  }

  const wavBytes = buildWavBytes(samples, sampleRate, 1);
  const durationSec = Math.round((totalSamples / sampleRate) * 10) / 10;
  return {
    wavBytes,
    carrier: 'audio-pcm',
    analysis: {
      snrDb: null,
      sampleRate,
      channels: 1,
      durationSec,
      bitsPerSample: 16,
      summary: `Direct 16-bit PCM cipher stream (${durationSec}s @ ${sampleRate} Hz). Lower playback volume before listening.`,
    },
  };
}

export function encodePacketToLsbWavBytes(
  coverSamples: Int16Array,
  sampleRate: number,
  channels: number,
  packetBytes: Uint8Array,
  bitsPerSampleSlot: 1 | 2 = 1,
): {
  wavBytes: Uint8Array;
  carrier: 'audio-lsb-1' | 'audio-lsb-2';
  analysis: AudioAnalysisResult;
} {
  const capacity = calculateWavLsbCapacityBytes(coverSamples.length, bitsPerSampleSlot);
  if (packetBytes.length > capacity) {
    throw new Error(
      `Cover audio capacity exceeded (${packetBytes.length} bytes needed, ${capacity} bytes available at ${bitsPerSampleSlot}-bit LSB). Use a longer cover audio clip, switch to 2-bit LSB, or use Cipher Audio (PCM).`,
    );
  }

  const container = buildWhitenedContainerPayload(packetBytes);
  const stegoSamples = new Int16Array(coverSamples);
  const clearMask = bitsPerSampleSlot === 1 ? ~0x01 : ~0x03;
  const chunkMask = bitsPerSampleSlot === 1 ? 0x01 : 0x03;

  let sampleIdx = 0;
  for (let b = 0; b < container.length; b++) {
    const byteVal = container[b];
    for (let shift = 8 - bitsPerSampleSlot; shift >= 0; shift -= bitsPerSampleSlot) {
      const bits = (byteVal >> shift) & chunkMask;
      stegoSamples[sampleIdx] = (stegoSamples[sampleIdx] & clearMask) | bits;
      sampleIdx++;
    }
  }

  const snrDb = computeWavSnrDb(coverSamples, stegoSamples);
  const durationSec = Math.round((stegoSamples.length / (sampleRate * channels)) * 10) / 10;
  const wavBytes = buildWavBytes(stegoSamples, sampleRate, channels);
  const carrier = bitsPerSampleSlot === 1 ? 'audio-lsb-1' : 'audio-lsb-2';

  return {
    wavBytes,
    carrier,
    analysis: {
      snrDb,
      sampleRate,
      channels,
      durationSec,
      bitsPerSample: 16,
      summary: `Embedded in ${bitsPerSampleSlot}-bit sample LSBs across ${durationSec}s ${channels === 2 ? 'stereo' : 'mono'} audio${snrDb !== null ? ` (${snrDb} dB SNR)` : ''}.`,
    },
  };
}

function decodePcmSamples(samples: Int16Array): Uint8Array {
  const maxBytes = samples.length * 2;
  if (maxBytes < CARRIER_HEADER_OVERHEAD + 44) {
    throw new ImageCorruptedError();
  }
  const rawBytes = new Uint8Array(maxBytes);
  const view = new DataView(rawBytes.buffer);
  for (let i = 0; i < samples.length; i++) {
    view.setInt16(i * 2, samples[i], true);
  }

  const nonce16 = rawBytes.subarray(0, CARRIER_NONCE_LEN);
  const maskedLen = rawBytes.subarray(CARRIER_NONCE_LEN, CARRIER_HEADER_OVERHEAD);
  const packetLen = unwhitenPacketLength(nonce16, maskedLen);
  const maxCapacity = maxBytes - CARRIER_HEADER_OVERHEAD;
  if (packetLen < 44 || packetLen > maxCapacity) {
    throw new ImageCorruptedError();
  }

  const maskedFramed = rawBytes.subarray(CARRIER_NONCE_LEN, CARRIER_HEADER_OVERHEAD + packetLen);
  const unmasked = xorWithKeystream(nonce16, maskedFramed);
  return unmasked.slice(4);
}

function decodeLsbSamples(samples: Int16Array, bitsPerSampleSlot: 1 | 2): Uint8Array {
  const capacity = calculateWavLsbCapacityBytes(samples.length, bitsPerSampleSlot);
  if (capacity < 44) {
    throw new ImageCorruptedError();
  }

  const chunkMask = bitsPerSampleSlot === 1 ? 0x01 : 0x03;
  const chunksPerByte = 8 / bitsPerSampleSlot;
  let idx = 0;

  const readByte = (): number => {
    let val = 0;
    for (let k = 0; k < chunksPerByte; k++) {
      val = (val << bitsPerSampleSlot) | (samples[idx++] & chunkMask);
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

  const unmasked = xorWithKeystream(nonce16, maskedFramed);
  return unmasked.slice(4);
}

export function decodeWavBytesToPacket(wavBytes: Uint8Array): {
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: AudioCarrierType;
  sampleRate: number;
  channels: number;
  durationSec: number;
} {
  const wav = parseWavBytes(wavBytes);
  const attempts: Array<{ carrier: AudioCarrierType; extract: () => Uint8Array }> = [
    { carrier: 'audio-pcm', extract: () => decodePcmSamples(wav.samples) },
    { carrier: 'audio-lsb-1', extract: () => decodeLsbSamples(wav.samples, 1) },
    { carrier: 'audio-lsb-2', extract: () => decodeLsbSamples(wav.samples, 2) },
  ];

  for (const attempt of attempts) {
    try {
      const packetBytes = attempt.extract();
      const parsed = parsePacket(packetBytes);
      return {
        packetBytes,
        parsed,
        carrier: attempt.carrier,
        sampleRate: wav.sampleRate,
        channels: wav.channels,
        durationSec: Math.round(wav.durationSec * 10) / 10,
      };
    } catch {
      // Try next audio carrier layout
    }
  }

  throw new ImageCorruptedError(
    'Unable to locate a valid CipherPix packet in this WAV audio file. Lossy recompression destroys audio cipher data.',
  );
}

/**
 * Generates a gentle 4-second ambient harmonic synth chord WAV (44.1 kHz stereo)
 * usable as a built-in sample cover audio file (~22 KB 1-bit LSB / ~44 KB 2-bit LSB capacity).
 */
export function createSampleCoverWavBytes(durationSec = 4, sampleRate = 44100): Uint8Array {
  const channels = 2;
  const frameCount = Math.floor(durationSec * sampleRate);
  const samples = new Int16Array(frameCount * channels);
  const freqs = [220, 277.18, 329.63, 440]; // A major ambient pad

  for (let f = 0; f < frameCount; f++) {
    const t = f / sampleRate;
    const env = Math.min(1, t / 0.25) * Math.min(1, (durationSec - t) / 0.35);
    let left = 0;
    let right = 0;
    for (let k = 0; k < freqs.length; k++) {
      left += Math.sin(2 * Math.PI * freqs[k] * t + k * 0.4) * (0.22 / freqs.length);
      right += Math.sin(2 * Math.PI * (freqs[k] * 1.002) * t + k * 0.7) * (0.22 / freqs.length);
    }
    samples[f * 2] = Math.max(-32767, Math.min(32767, Math.round(left * env * 22000)));
    samples[f * 2 + 1] = Math.max(-32767, Math.min(32767, Math.round(right * env * 22000)));
  }

  return buildWavBytes(samples, sampleRate, channels);
}

export function createSampleCoverAudioFile(): File {
  const wav = createSampleCoverWavBytes(4, 44100);
  const copy = new Uint8Array(wav);
  const blob = new Blob([copy.buffer], { type: 'audio/wav' });
  return new File([blob], 'ambient-chime-cover.wav', { type: 'audio/wav' });
}

async function decodeAnyBrowserAudioToPcm(blob: Blob): Promise<{
  samples: Int16Array;
  sampleRate: number;
  channels: number;
  durationSec: number;
}> {
  const buf = new Uint8Array(await blob.arrayBuffer());
  // Fast lossless path if already 16-bit PCM WAV (preserves original samples untouched)
  if (
    buf.length >= 44 &&
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46
  ) {
    try {
      const parsed = parseWavBytes(buf);
      return parsed;
    } catch {
      // Fall through to Web Audio API decoder for float/24-bit WAV
    }
  }

  const AudioCtx =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioCtx) {
    throw new Error('Web Audio API is unavailable in this browser. Upload a 16-bit PCM WAV file.');
  }

  const ctx = new AudioCtx();
  try {
    const decoded = await ctx.decodeAudioData(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
    const channels = Math.min(2, decoded.numberOfChannels);
    const frameCount = decoded.length;
    const samples = new Int16Array(frameCount * channels);
    const chData = Array.from({ length: channels }, (_, c) => decoded.getChannelData(c));

    for (let f = 0; f < frameCount; f++) {
      for (let c = 0; c < channels; c++) {
        const clamped = Math.max(-1, Math.min(1, chData[c][f]));
        samples[f * channels + c] = clamped < 0 ? Math.round(clamped * 32768) : Math.round(clamped * 32767);
      }
    }
    return {
      samples,
      sampleRate: decoded.sampleRate,
      channels,
      durationSec: decoded.duration,
    };
  } finally {
    await ctx.close().catch(() => {});
  }
}

export async function inspectAudioCoverCapacity(
  coverFile: Blob,
  bitsPerSampleSlot: 1 | 2 = 1,
): Promise<{
  sampleRate: number;
  channels: number;
  durationSec: number;
  capacityBytes: number;
}> {
  const pcm = await decodeAnyBrowserAudioToPcm(coverFile);
  return {
    sampleRate: pcm.sampleRate,
    channels: pcm.channels,
    durationSec: Math.round(pcm.durationSec * 10) / 10,
    capacityBytes: calculateWavLsbCapacityBytes(pcm.samples.length, bitsPerSampleSlot),
  };
}

export async function encodePacketToAudioBlob(
  packetBytes: Uint8Array,
  options?: {
    coverFile?: Blob | null;
    bitsPerSampleSlot?: 1 | 2;
  },
): Promise<{
  blob: Blob;
  dataUrl: string;
  carrier: AudioCarrierType;
  audioAnalysis: AudioAnalysisResult;
}> {
  let encoded: {
    wavBytes: Uint8Array;
    carrier: AudioCarrierType;
    analysis: AudioAnalysisResult;
  };

  if (options?.coverFile) {
    const pcm = await decodeAnyBrowserAudioToPcm(options.coverFile);
    encoded = encodePacketToLsbWavBytes(
      pcm.samples,
      pcm.sampleRate,
      pcm.channels,
      packetBytes,
      options.bitsPerSampleSlot ?? 1,
    );
  } else {
    encoded = encodePacketToPcmWavBytes(packetBytes);
  }

  const copy = new Uint8Array(encoded.wavBytes);
  const blob = new Blob([copy.buffer], { type: 'audio/wav' });
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error('Failed to encode WAV data URL.'));
    reader.readAsDataURL(blob);
  });

  return {
    blob,
    dataUrl,
    carrier: encoded.carrier,
    audioAnalysis: encoded.analysis,
  };
}

export async function decodeAudioBlobToPacket(fileOrBlob: Blob): Promise<{
  packetBytes: Uint8Array;
  parsed: ParsedPacket;
  carrier: AudioCarrierType;
  sampleRate: number;
  channels: number;
  durationSec: number;
}> {
  const wavBytes = new Uint8Array(await fileOrBlob.arrayBuffer());
  return decodeWavBytesToPacket(wavBytes);
}

import { useEffect, useMemo, useState, type ChangeEvent } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileUp,
  Film,
  Flame,
  Image as ImageIcon,
  KeyRound,
  Link2,
  Lock,
  Music,
  Paperclip,
  Send,
  Shield,
  Trash2,
  UserCheck,
} from 'lucide-react';
import {
  encryptForLinkFragment,
  encryptForReceiver,
  encryptWithPassphrase,
  generateReceiptProof,
} from '../crypto/cipher';
import {
  blobToBase64,
  encodePacketToPngBlob,
  inspectCoverCapacity,
  type ContainerMediaType,
} from '../crypto/canvasCodec';
import {
  createSampleCoverAudioFile,
  encodePacketToAudioBlob,
  inspectAudioCoverCapacity,
  type AudioAnalysisResult,
  type AudioCarrierType,
} from '../crypto/audioCodec';
import {
  encodePacketToVideoBlob,
  type VideoAnalysisResult,
  type VideoCarrierType,
} from '../crypto/videoCodec';
import type { StegoAnalysisResult } from '../crypto/stego';
import type { DecryptedEnvelope } from '../crypto/packet';
import {
  INLINE_ATTACHMENT_MAX_BYTES,
  MAX_ATTACHMENT_BYTES,
  STREAM_TO_DISK_THRESHOLD_BYTES,
  encryptLargeFile,
  formatByteSize,
  inferAttachmentMedia,
  type WritableStreamSink,
} from '../crypto/largeFileCodec';
import { authFetch, csrfFetch, parseJsonSafe } from '../lib/firebase';
import type { LocalContact } from '../lib/localVault';
import { QrCodeCanvas } from './QrCodeCanvas';

export type ContainerCarrierType =
  | 'noise'
  | 'lsb-1'
  | 'lsb-2'
  | 'lsb-adaptive'
  | AudioCarrierType
  | VideoCarrierType;

export interface GeneratedPngResult {
  blob: Blob;
  dataUrl: string;
  mediaType: ContainerMediaType;
  mimeType: 'image/png' | 'audio/wav' | 'video/mp4' | 'video/webm';
  fileExtension: 'png' | 'wav' | 'mp4' | 'webm';
  width?: number;
  height?: number;
  carrier: ContainerCarrierType;
  stegoAnalysis?: StegoAnalysisResult;
  audioAnalysis?: AudioAnalysisResult;
  videoAnalysis?: VideoAnalysisResult;
  mode: 'receiver_key' | 'passphrase' | 'link_fragment';
  packetBytesLength: number;
  hasAttachment: boolean;
  burnAfterReading: boolean;
  expiresInHours: number;
  maxAttempts: number;
  receiptSha256: string;
  linkKeyFragment?: string;
  recipientHandle?: string;
  largeAttachment?: {
    name: string;
    size: number;
    encryptedBlob?: Blob;
    savedFileName?: string;
  };
}

export interface ServerContact {
  id: number;
  label: string;
  handleOrEmail: string;
  publicKeySpki: string;
  keyFingerprint: string;
  verified: boolean;
}

interface ComposeWizardProps {
  isAuthenticated: boolean;
  devicePublicKeySpki: string | null;
  deviceFingerprint: string | null;
  serverContacts: ServerContact[];
  localContacts: LocalContact[];
  onImageGenerated: (result: GeneratedPngResult) => void;
  onGoToDecryptWithResult: (result: GeneratedPngResult) => void;
}

type WizardStep = 1 | 2 | 3;
type ModeChoice = 'receiver_key' | 'passphrase' | 'link_fragment';

function estimatePassphraseStrength(passphrase: string): {
  label: string;
  percent: number;
  tone: string;
} {
  if (!passphrase) return { label: 'Required', percent: 0, tone: 'bg-slate-300 dark:bg-slate-700' };
  let score = 0;
  if (passphrase.length >= 8) score += 25;
  if (passphrase.length >= 14) score += 25;
  if (/[A-Z]/.test(passphrase) && /[a-z]/.test(passphrase)) score += 20;
  if (/\d/.test(passphrase)) score += 15;
  if (/[^A-Za-z0-9]/.test(passphrase)) score += 15;
  if (score >= 80) return { label: 'Strong', percent: 100, tone: 'bg-emerald-600' };
  if (score >= 55) return { label: 'Moderate', percent: 65, tone: 'bg-amber-500' };
  return { label: 'Weak', percent: 35, tone: 'bg-rose-600' };
}

async function createSampleCoverPng(): Promise<File> {
  const width = 480;
  const height = 320;
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas unavailable');

  const sky = ctx.createLinearGradient(0, 0, 0, height);
  sky.addColorStop(0, '#0f172a');
  sky.addColorStop(0.55, '#1e3a5f');
  sky.addColorStop(1, '#334155');
  ctx.fillStyle = sky;
  ctx.fillRect(0, 0, width, height);

  // Subtle geometric ridge layers so it looks like a clean twilight mountain cover photo
  ctx.fillStyle = '#1e293b';
  ctx.beginPath();
  ctx.moveTo(0, 220);
  ctx.lineTo(120, 150);
  ctx.lineTo(250, 200);
  ctx.lineTo(390, 130);
  ctx.lineTo(width, 195);
  ctx.lineTo(width, height);
  ctx.lineTo(0, height);
  ctx.closePath();
  ctx.fill();

  ctx.fillStyle = '#0f172a';
  ctx.beginPath();
  ctx.moveTo(0, 255);
  ctx.lineTo(165, 205);
  ctx.lineTo(315, 248);
  ctx.lineTo(width, 210);
  ctx.lineTo(width, height);
  ctx.lineTo(0, height);
  ctx.closePath();
  ctx.fill();

  const blob = await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((b) => (b ? resolve(b) : reject(new Error('Failed to build sample cover'))), 'image/png');
  });
  return new File([blob], 'twilight-cover.png', { type: 'image/png' });
}

export function ComposeWizard({
  isAuthenticated,
  devicePublicKeySpki,
  deviceFingerprint,
  serverContacts,
  localContacts,
  onImageGenerated,
  onGoToDecryptWithResult,
}: ComposeWizardProps) {
  const [step, setStep] = useState<WizardStep>(1);

  // Step 1 state
  const [message, setMessage] = useState('');
  const [attachment, setAttachment] = useState<{
    name: string;
    mimeType: string;
    size: number;
    file?: File;
    data?: Uint8Array;
    isStreamed: boolean;
  } | null>(null);
  const [encryptProgress, setEncryptProgress] = useState<number | null>(null);

  // Step 2 state
  const [mode, setMode] = useState<ModeChoice>('passphrase');
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);

  const [recipientQuery, setRecipientQuery] = useState('');
  const [recipientPublicKey, setRecipientPublicKey] = useState('');
  const [recipientFingerprint, setRecipientFingerprint] = useState('');
  const [recipientLabel, setRecipientLabel] = useState('');
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookingUp, setLookingUp] = useState(false);

  const [mediaType, setMediaType] = useState<ContainerMediaType>('image');

  const [disguiseEnabled, setDisguiseEnabled] = useState(false);
  const [coverFile, setCoverFile] = useState<File | null>(null);
  const [coverPreviewUrl, setCoverPreviewUrl] = useState<string>('');
  const [bitsPerChannel, setBitsPerChannel] = useState<1 | 2>(1);
  const [adaptiveEdgeMode, setAdaptiveEdgeMode] = useState(true);
  const [coverCapacity, setCoverCapacity] = useState<{
    width: number;
    height: number;
    capacityBytes: number;
  } | null>(null);

  const [audioDisguiseEnabled, setAudioDisguiseEnabled] = useState(false);
  const [audioCoverFile, setAudioCoverFile] = useState<File | null>(null);
  const [audioCoverPreviewUrl, setAudioCoverPreviewUrl] = useState<string>('');
  const [audioBitsPerSample, setAudioBitsPerSample] = useState<1 | 2>(1);
  const [audioCoverCapacity, setAudioCoverCapacity] = useState<{
    sampleRate: number;
    channels: number;
    durationSec: number;
    capacityBytes: number;
  } | null>(null);

  const [videoDisguiseEnabled, setVideoDisguiseEnabled] = useState(false);
  const [videoCoverFile, setVideoCoverFile] = useState<File | null>(null);
  const [videoCoverPreviewUrl, setVideoCoverPreviewUrl] = useState<string>('');

  const [burnAfterReading, setBurnAfterReading] = useState(false);
  const [expiresInHours, setExpiresInHours] = useState<number>(24);
  const [maxAttempts, setMaxAttempts] = useState<number>(5);

  const [encrypting, setEncrypting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Step 3 state
  const [result, setResult] = useState<GeneratedPngResult | null>(null);
  const [linkCreating, setLinkCreating] = useState(false);
  const [shareUrl, setShareUrl] = useState<string>('');
  const [inboxSending, setInboxSending] = useState(false);
  const [inboxSent, setInboxSent] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  const combinedContacts = useMemo(() => {
    const items: Array<{
      id: string;
      label: string;
      handleOrEmail: string;
      publicKeySpki: string;
      keyFingerprint: string;
      verified: boolean;
    }> = [];
    for (const c of serverContacts) {
      items.push({ ...c, id: `srv-${c.id}` });
    }
    for (const c of localContacts) {
      items.push(c);
    }
    return items;
  }, [serverContacts, localContacts]);

  const estimatedPayloadBytes = useMemo(() => {
    const msgBytes = new TextEncoder().encode(message).length;
    const attBytes = attachment
      ? attachment.isStreamed
        ? 320 // Chunked file manifest + 256-bit key lives inside container; encrypted .cpix streams separately
        : attachment.size
      : 0;
    return msgBytes + attBytes + 140; // Envelope JSON + CPIX header + AES tag + CRC32
  }, [message, attachment]);

  useEffect(() => {
    if (!coverFile) {
      setCoverCapacity(null);
      setCoverPreviewUrl('');
      return;
    }
    const url = URL.createObjectURL(coverFile);
    setCoverPreviewUrl(url);
    inspectCoverCapacity(coverFile, adaptiveEdgeMode ? 1 : bitsPerChannel)
      .then((cap) => setCoverCapacity(cap))
      .catch(() => setCoverCapacity(null));
    return () => URL.revokeObjectURL(url);
  }, [coverFile, bitsPerChannel, adaptiveEdgeMode]);

  useEffect(() => {
    if (!audioCoverFile) {
      setAudioCoverCapacity(null);
      setAudioCoverPreviewUrl('');
      return;
    }
    const url = URL.createObjectURL(audioCoverFile);
    setAudioCoverPreviewUrl(url);
    inspectAudioCoverCapacity(audioCoverFile, audioBitsPerSample)
      .then((cap) => setAudioCoverCapacity(cap))
      .catch(() => setAudioCoverCapacity(null));
    return () => URL.revokeObjectURL(url);
  }, [audioCoverFile, audioBitsPerSample]);

  useEffect(() => {
    if (!videoCoverFile) {
      setVideoCoverPreviewUrl('');
      return;
    }
    const url = URL.createObjectURL(videoCoverFile);
    setVideoCoverPreviewUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [videoCoverFile]);

  const strength = estimatePassphraseStrength(passphrase);
  const capacityRatio =
    coverCapacity && coverCapacity.capacityBytes > 0
      ? Math.min(100, Math.round((estimatedPayloadBytes / coverCapacity.capacityBytes) * 100))
      : 0;
  const exceedsCover =
    mediaType === 'image' &&
    disguiseEnabled &&
    coverCapacity !== null &&
    estimatedPayloadBytes > coverCapacity.capacityBytes;

  const audioCapacityRatio =
    audioCoverCapacity && audioCoverCapacity.capacityBytes > 0
      ? Math.min(100, Math.round((estimatedPayloadBytes / audioCoverCapacity.capacityBytes) * 100))
      : 0;
  const exceedsAudioCover =
    mediaType === 'audio' &&
    audioDisguiseEnabled &&
    audioCoverCapacity !== null &&
    estimatedPayloadBytes > audioCoverCapacity.capacityBytes;

  async function handleAttachmentUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size <= 0) {
      setErrorMsg('Attached file is empty (0 bytes).');
      return;
    }
    if (file.size > MAX_ATTACHMENT_BYTES) {
      setErrorMsg('Attachment must be 10 GB or smaller.');
      return;
    }
    setErrorMsg(null);
    const { mimeType } = inferAttachmentMedia(file.name, file.type);
    if (file.size <= INLINE_ATTACHMENT_MAX_BYTES) {
      const bytes = new Uint8Array(await file.arrayBuffer());
      setAttachment({
        name: file.name,
        mimeType,
        size: file.size,
        file,
        data: bytes,
        isStreamed: false,
      });
    } else {
      setAttachment({
        name: file.name,
        mimeType,
        size: file.size,
        file,
        isStreamed: true,
      });
    }
  }

  async function handleCoverUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setErrorMsg(null);
    setCoverFile(file);
  }

  async function handleUseSampleCover() {
    setErrorMsg(null);
    const sample = await createSampleCoverPng();
    setCoverFile(sample);
  }

  function handleAudioCoverUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setErrorMsg(null);
    setAudioCoverFile(file);
  }

  function handleUseSampleAudioCover() {
    setErrorMsg(null);
    setAudioCoverFile(createSampleCoverAudioFile());
  }

  function handleVideoCoverUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 4_500_000) {
      setErrorMsg('Cover video must be 4.5 MB or smaller for encrypted link/inbox delivery.');
      return;
    }
    setErrorMsg(null);
    setVideoCoverFile(file);
  }

  async function handleLookupRecipient() {
    if (!recipientQuery.trim()) return;
    if (!isAuthenticated) {
      setLookupError('Sign in with Google to search the user directory, or pick a saved/local contact.');
      return;
    }
    setLookingUp(true);
    setLookupError(null);
    try {
      const res = await authFetch(`/api/users/lookup?q=${encodeURIComponent(recipientQuery.trim())}`);
      const data = (await res.json()) as {
        error?: string;
        recipient?: {
          username: string;
          displayName?: string | null;
          publicKeySpki?: string | null;
          keyFingerprint?: string | null;
        };
      };
      if (!res.ok || !data.recipient) {
        setLookupError(data.error || 'Recipient not found.');
        return;
      }
      if (!data.recipient.publicKeySpki) {
        setLookupError('That user has not published an encryption public key yet.');
        return;
      }
      setRecipientPublicKey(data.recipient.publicKeySpki);
      setRecipientFingerprint(data.recipient.keyFingerprint ?? '');
      setRecipientLabel(data.recipient.username);
    } catch {
      setLookupError('Failed to look up recipient.');
    } finally {
      setLookingUp(false);
    }
  }

  function handleStep1Next() {
    if (!message.trim() && !attachment) {
      setErrorMsg('Write a message or attach a file before continuing.');
      return;
    }
    setErrorMsg(null);
    setStep(2);
  }

  async function handleEncryptAndEncode() {
    setErrorMsg(null);

    if (mode === 'passphrase' && passphrase.length < 6) {
      setErrorMsg('Enter a passphrase of at least 6 characters (12+ recommended).');
      return;
    }
    if (mode === 'receiver_key' && !recipientPublicKey.trim()) {
      setErrorMsg('Select a recipient contact, use your device key, or paste a receiver public key.');
      return;
    }
    if (mediaType === 'image' && disguiseEnabled && !coverFile) {
      setErrorMsg('Upload a cover photo or generate a sample cover for LSB disguise mode.');
      return;
    }
    if (exceedsCover) {
      setErrorMsg('Payload exceeds cover photo capacity. Switch to 2-bit LSB or disable disguise mode.');
      return;
    }
    if (mediaType === 'audio' && audioDisguiseEnabled && !audioCoverFile) {
      setErrorMsg('Upload a cover audio file or generate a sample cover for audio LSB mode.');
      return;
    }
    if (exceedsAudioCover) {
      setErrorMsg('Payload exceeds cover audio capacity. Switch to 2-bit LSB or use Cipher Audio (PCM).');
      return;
    }
    if (mediaType === 'video' && videoDisguiseEnabled && !videoCoverFile) {
      setErrorMsg('Upload an MP4 or WebM cover video, or disable cover mode to generate a Cipher Video.');
      return;
    }

    setEncrypting(true);
    setEncryptProgress(null);
    try {
      let streamWritable: WritableStreamSink | undefined;
      let savedCpixName: string | undefined;

      if (attachment?.isStreamed && attachment.file) {
        const pickerFn = (
          window as unknown as {
            showSaveFilePicker?: (opts?: {
              suggestedName?: string;
            }) => Promise<{
              name: string;
              createWritable: () => Promise<WritableStreamSink>;
            }>;
          }
        ).showSaveFilePicker;

        if (
          attachment.size > STREAM_TO_DISK_THRESHOLD_BYTES &&
          typeof pickerFn === 'function'
        ) {
          try {
            const handle = await pickerFn({
              suggestedName: `${attachment.name}.cpix`,
            });
            savedCpixName = handle.name;
            streamWritable = await handle.createWritable();
          } catch (pickerErr) {
            if (pickerErr instanceof Error && pickerErr.name === 'AbortError') {
              setEncrypting(false);
              return;
            }
            // Fall back to in-memory Blob assembly if picker fails for another reason
          }
        }
      }

      let largeAttachmentManifest: DecryptedEnvelope['largeAttachment'];
      let encryptedLargeBlob: Blob | undefined;

      if (attachment?.isStreamed && attachment.file) {
        setEncryptProgress(0);
        const encryptedLarge = await encryptLargeFile({
          file: attachment.file,
          name: attachment.name,
          mimeType: attachment.mimeType,
          writable: streamWritable,
          onProgress: (p) => setEncryptProgress(p.percent),
        });
        largeAttachmentManifest = encryptedLarge.manifest;
        encryptedLargeBlob = encryptedLarge.encryptedBlob;
      }

      const receiptProof = await generateReceiptProof();
      const envelope: DecryptedEnvelope = {
        message,
        createdAt: Date.now(),
        receiptToken: receiptProof.receiptToken,
        attachment:
          attachment && !attachment.isStreamed && attachment.data
            ? {
                name: attachment.name,
                mimeType: attachment.mimeType,
                size: attachment.size,
                data: attachment.data,
              }
            : undefined,
        largeAttachment: largeAttachmentManifest,
      };

      let packetBytes: Uint8Array;
      let linkKeyFragment: string | undefined;

      if (mode === 'passphrase') {
        packetBytes = await encryptWithPassphrase(envelope, passphrase, {
          burnHint: burnAfterReading,
        });
      } else if (mode === 'receiver_key') {
        packetBytes = await encryptForReceiver(envelope, recipientPublicKey.trim(), {
          burnHint: burnAfterReading,
        });
      } else {
        const linkEnc = await encryptForLinkFragment(envelope, {
          burnHint: burnAfterReading,
        });
        packetBytes = linkEnc.packetBytes;
        linkKeyFragment = linkEnc.keyBase64Url;
      }

      const largeAttachmentResult =
        attachment?.isStreamed && largeAttachmentManifest
          ? {
              name: attachment.name,
              size: attachment.size,
              encryptedBlob: encryptedLargeBlob,
              savedFileName: savedCpixName,
            }
          : undefined;

      let generated: GeneratedPngResult;

      if (mediaType === 'image') {
        const encoded = await encodePacketToPngBlob(packetBytes, {
          coverFile: disguiseEnabled ? coverFile : null,
          bitsPerChannel,
          adaptive: disguiseEnabled && adaptiveEdgeMode,
        });
        generated = {
          blob: encoded.blob,
          dataUrl: encoded.dataUrl,
          mediaType: 'image',
          mimeType: 'image/png',
          fileExtension: 'png',
          width: encoded.width,
          height: encoded.height,
          carrier: encoded.carrier,
          stegoAnalysis: encoded.analysis,
          mode,
          packetBytesLength: packetBytes.length,
          hasAttachment: Boolean(attachment),
          burnAfterReading,
          expiresInHours,
          maxAttempts,
          receiptSha256: receiptProof.receiptSha256,
          linkKeyFragment,
          recipientHandle: recipientLabel || recipientQuery || undefined,
          largeAttachment: largeAttachmentResult,
        };
      } else if (mediaType === 'audio') {
        const encoded = await encodePacketToAudioBlob(packetBytes, {
          coverFile: audioDisguiseEnabled ? audioCoverFile : null,
          bitsPerSampleSlot: audioBitsPerSample,
        });
        generated = {
          blob: encoded.blob,
          dataUrl: encoded.dataUrl,
          mediaType: 'audio',
          mimeType: 'audio/wav',
          fileExtension: 'wav',
          carrier: encoded.carrier,
          audioAnalysis: encoded.audioAnalysis,
          mode,
          packetBytesLength: packetBytes.length,
          hasAttachment: Boolean(attachment),
          burnAfterReading,
          expiresInHours,
          maxAttempts,
          receiptSha256: receiptProof.receiptSha256,
          linkKeyFragment,
          recipientHandle: recipientLabel || recipientQuery || undefined,
          largeAttachment: largeAttachmentResult,
        };
      } else {
        const encoded = await encodePacketToVideoBlob(packetBytes, {
          coverFile: videoDisguiseEnabled ? videoCoverFile : null,
        });
        generated = {
          blob: encoded.blob,
          dataUrl: encoded.dataUrl,
          mediaType: 'video',
          mimeType: encoded.mimeType,
          fileExtension: encoded.mimeType === 'video/mp4' ? 'mp4' : 'webm',
          carrier: encoded.carrier,
          videoAnalysis: encoded.videoAnalysis,
          mode,
          packetBytesLength: packetBytes.length,
          hasAttachment: Boolean(attachment),
          burnAfterReading,
          expiresInHours,
          maxAttempts,
          receiptSha256: receiptProof.receiptSha256,
          linkKeyFragment,
          recipientHandle: recipientLabel || recipientQuery || undefined,
          largeAttachment: largeAttachmentResult,
        };
      }

      setResult(generated);
      setShareUrl('');
      setInboxSent(false);
      onImageGenerated(generated);
      setStep(3);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Encryption or media encoding failed.');
    } finally {
      setEncrypting(false);
      setEncryptProgress(null);
    }
  }

  function handleDownloadPng() {
    if (!result) return;
    const url = URL.createObjectURL(result.blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cipherpix-${result.carrier}-${Date.now()}.${result.fileExtension}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function handleCreateSecureLink() {
    if (!result) return;
    setLinkCreating(true);
    setErrorMsg(null);
    try {
      const b64 = await blobToBase64(result.blob);
      if (b64.length > 6_800_000) {
        setErrorMsg(
          'Encrypted container exceeds the 5 MB online drop upload limit. Download the file directly or use a smaller cover.',
        );
        return;
      }
      const isDisguised =
        result.carrier !== 'noise' && result.carrier !== 'audio-pcm';
      const res = await csrfFetch('/api/drops', {
        method: 'POST',
        body: JSON.stringify({
          mode: result.mode,
          containerType: result.mediaType,
          disguised: isDisguised,
          hasAttachment: result.hasAttachment,
          encryptedImageBase64: b64,
          receiptSha256: result.receiptSha256,
          burnAfterReading: result.burnAfterReading,
          maxAttempts: result.maxAttempts,
          expiresInHours: result.expiresInHours,
        }),
      });
      const { data } = await parseJsonSafe<{ error?: string; drop?: { id: string } }>(res);
      if (!res.ok || !data?.drop) {
        const fallbackMsg =
          res.status === 413
            ? 'Encrypted container exceeds server upload limit (4.5–5 MB). Download the file directly or use a smaller cover.'
            : res.status === 404
              ? 'Drop API endpoint (/api/drops) is unreachable on this deployment.'
              : `Could not create secure link (HTTP ${res.status}).`;
        setErrorMsg(data?.error || fallbackMsg);
        return;
      }
      const fragment = result.linkKeyFragment ? `#k=${result.linkKeyFragment}` : '';
      const fullUrl = `${window.location.origin}/decrypt/${data.drop.id}${fragment}`;
      setShareUrl(fullUrl);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create secure link.');
    } finally {
      setLinkCreating(false);
    }
  }

  async function handleSendToInbox() {
    if (!result || !result.recipientHandle) return;
    if (!isAuthenticated) {
      setErrorMsg('Sign in with Google to deliver directly to a recipient inbox.');
      return;
    }
    setInboxSending(true);
    setErrorMsg(null);
    try {
      const b64 = await blobToBase64(result.blob);
      if (b64.length > 6_800_000) {
        setErrorMsg(
          'Encrypted container exceeds the 5 MB online drop upload limit. Download the file directly or use a smaller cover.',
        );
        return;
      }
      const isDisguised =
        result.carrier !== 'noise' && result.carrier !== 'audio-pcm';
      const res = await authFetch('/api/drops', {
        method: 'POST',
        body: JSON.stringify({
          mode: result.mode,
          containerType: result.mediaType,
          recipientHandle: result.recipientHandle,
          disguised: isDisguised,
          hasAttachment: result.hasAttachment,
          encryptedImageBase64: b64,
          receiptSha256: result.receiptSha256,
          burnAfterReading: result.burnAfterReading,
          maxAttempts: result.maxAttempts,
          expiresInHours: result.expiresInHours,
        }),
      });
      const { data } = await parseJsonSafe<{ error?: string }>(res);
      if (!res.ok) {
        setErrorMsg(
          data?.error ||
            (res.status === 413
              ? 'Encrypted container exceeds server upload limit.'
              : `Failed to deliver to inbox (HTTP ${res.status}).`),
        );
        return;
      }
      setInboxSent(true);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to deliver to inbox.');
    } finally {
      setInboxSending(false);
    }
  }

  async function handleCopyShareUrl() {
    if (!shareUrl) return;
    await navigator.clipboard.writeText(shareUrl);
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 2000);
  }

  function handleResetWizard() {
    setStep(1);
    setMessage('');
    setAttachment(null);
    setResult(null);
    setShareUrl('');
    setInboxSent(false);
    setErrorMsg(null);
  }

  return (
    <div className="space-y-8">
      {/* 3-Step Wizard Header */}
      <div className="flex flex-col gap-5 sm:flex-row sm:items-end sm:justify-between border-b border-[var(--cp-border)] pb-6">
        <div>
          <p className="text-xs font-mono text-blue-700 dark:text-blue-400 mb-2">
            Zero-Knowledge Media Studio
          </p>
          <h1 className="font-display text-2xl sm:text-4xl font-bold tracking-[-0.025em] text-[var(--cp-ink)]">
            Encrypt a Message into Media
          </h1>
          <p className="mt-2 text-sm sm:text-[15px] text-[var(--cp-ink-muted)]">
            AES-256-GCM · 12-byte random IV · Image (PNG), Audio (WAV), or Video (MP4/WebM)
          </p>
        </div>

        <nav
          aria-label="Encryption wizard steps"
          className="cp-well p-1 rounded-lg flex items-center gap-1 self-start sm:self-auto"
        >
          {[
            { id: 1 as const, label: '01. Write' },
            { id: 2 as const, label: '02. Security' },
            { id: 3 as const, label: '03. Get Container' },
          ].map((item) => {
            const active = step === item.id;
            const completed = step > item.id;
            const clickable = item.id < step || (item.id === 3 && result !== null);
            return (
              <button
                key={item.id}
                type="button"
                disabled={!clickable && !active}
                onClick={() => {
                  if (clickable) setStep(item.id);
                }}
                className={`px-3.5 py-2 text-xs font-semibold rounded-md transition-colors duration-150 whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-[var(--cp-surface)] text-[var(--cp-ink)] shadow-sm border border-[var(--cp-border)]'
                    : completed
                      ? 'text-[var(--cp-ink)] hover:bg-[var(--cp-surface)]/60'
                      : 'text-[var(--cp-ink-subtle)] opacity-65 cursor-not-allowed'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-rose-300 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/40 px-4 py-3.5 text-sm text-rose-900 dark:text-rose-200"
        >
          <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* STEP 1: WRITE */}
      {step === 1 && (
        <div className="cp-surface rounded-xl overflow-hidden">
          <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[var(--cp-border)] items-stretch">
            <div className="lg:col-span-8 p-6 sm:p-7 space-y-5 flex flex-col justify-between">
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-4">
                  <label
                    htmlFor="compose-message"
                    className="font-display text-base font-semibold text-[var(--cp-ink)]"
                  >
                    Secret Message
                  </label>
                  <span className="text-xs font-mono tabular-nums text-[var(--cp-ink-muted)]">
                    {message.length.toLocaleString()} chars ·{' '}
                    {new TextEncoder().encode(message).length.toLocaleString()} bytes
                  </span>
                </div>

                <textarea
                  id="compose-message"
                  rows={9}
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  placeholder="Write the message you want encrypted inside a lossless image, audio, or video container..."
                  className="w-full rounded-lg cp-well px-4 py-3.5 text-sm sm:text-[15px] leading-relaxed text-[var(--cp-ink)] placeholder:text-[var(--cp-ink-subtle)] focus:outline-none focus:ring-2 focus:ring-blue-700 dark:focus:ring-blue-500"
                />
              </div>

              {/* Optional encrypted attachment */}
              <div className="pt-4 border-t border-[var(--cp-border)] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-3">
                  <label
                    htmlFor="compose-attachment"
                    className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-well)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] cursor-pointer whitespace-nowrap shrink-0 transition-colors duration-150"
                  >
                    <Paperclip className="h-3.5 w-3.5" />
                    <span>{attachment ? 'Replace Attachment' : 'Attach File (Optional)'}</span>
                  </label>
                  <input
                    id="compose-attachment"
                    type="file"
                    onChange={handleAttachmentUpload}
                    className="sr-only"
                  />
                  {attachment ? (
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--cp-ink-muted)]">
                      <span className="truncate max-w-[180px] font-semibold text-[var(--cp-ink)]">
                        {attachment.name}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {formatByteSize(attachment.size)}
                      </span>
                      {attachment.isStreamed && (
                        <span className="text-[11px] font-medium text-blue-700 dark:text-blue-400">
                          (Streamed 4 MB AES-GCM chunks → .cpix + container key)
                        </span>
                      )}
                      <button
                        type="button"
                        onClick={() => setAttachment(null)}
                        aria-label="Remove attachment"
                        className="p-1 text-[var(--cp-ink-subtle)] hover:text-rose-600 dark:hover:text-rose-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ) : (
                    <span className="text-xs text-[var(--cp-ink-muted)]">
                      Encrypted with the same AES-256-GCM key (max 10 GB)
                    </span>
                  )}
                </div>

                <button
                  type="button"
                  onClick={handleStep1Next}
                  className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-blue-700 hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500 text-white text-sm font-semibold transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  <span>Choose Security</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              </div>
            </div>

            <aside className="lg:col-span-4 p-6 sm:p-7 space-y-6 bg-[var(--cp-well)]/45">
              <div>
                <h2 className="font-display text-base font-semibold text-[var(--cp-ink)]">
                  Container Blueprint
                </h2>
                <p className="mt-1 text-xs text-[var(--cp-ink-muted)] leading-relaxed">
                  Local Web Crypto encryption runs before any pixel, sample, or container byte is
                  written.
                </p>
              </div>

              <dl className="divide-y divide-[var(--cp-border)] text-xs">
                <div className="flex items-center justify-between py-3">
                  <dt className="text-[var(--cp-ink-muted)]">Estimated Packet</dt>
                  <dd className="font-mono tabular-nums font-semibold text-[var(--cp-ink)]">
                    {estimatedPayloadBytes.toLocaleString()} bytes
                  </dd>
                </div>
                <div className="flex items-center justify-between py-3">
                  <dt className="text-[var(--cp-ink-muted)]">Supported Carriers</dt>
                  <dd className="font-mono tabular-nums font-medium text-[var(--cp-ink)]">
                    PNG · WAV · MP4/WebM
                  </dd>
                </div>
                <div className="flex items-center justify-between py-3">
                  <dt className="text-[var(--cp-ink-muted)]">Server Visibility</dt>
                  <dd className="font-semibold text-emerald-700 dark:text-emerald-400">
                    Zero plaintext
                  </dd>
                </div>
              </dl>

              <div className="pt-2 border-t border-[var(--cp-border)] space-y-2.5">
                <p className="text-xs font-semibold text-[var(--cp-ink)]">Encoding Pipeline</p>
                <ol className="space-y-2 text-xs text-[var(--cp-ink-muted)]">
                  <li className="flex items-baseline gap-2.5">
                    <span className="font-mono text-[11px] text-blue-700 dark:text-blue-400">01</span>
                    <span>AES-256-GCM payload + 16 B auth tag</span>
                  </li>
                  <li className="flex items-baseline gap-2.5">
                    <span className="font-mono text-[11px] text-blue-700 dark:text-blue-400">02</span>
                    <span>ChaCha20 packet whitening + CRC32</span>
                  </li>
                  <li className="flex items-baseline gap-2.5">
                    <span className="font-mono text-[11px] text-blue-700 dark:text-blue-400">03</span>
                    <span>Lossless PNG, PCM WAV, or EBML/MP4 box</span>
                  </li>
                </ol>
              </div>
            </aside>
          </div>
        </div>
      )}

      {/* STEP 2: CHOOSE SECURITY & STEGANOGRAPHY */}
      {step === 2 && (
        <div className="cp-surface rounded-xl overflow-hidden">
          <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[var(--cp-border)] items-start">
            <div className="lg:col-span-7 p-6 sm:p-7 space-y-6">
              <div>
                <h2 className="font-display text-base font-semibold text-[var(--cp-ink)] mb-3">
                  1. Encryption Mode
                </h2>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-1.5 p-1 rounded-lg cp-well">
                  <button
                    type="button"
                    onClick={() => setMode('receiver_key')}
                    className={`flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-semibold transition-colors duration-150 whitespace-nowrap ${
                      mode === 'receiver_key'
                        ? 'bg-[var(--cp-surface)] text-[var(--cp-ink)] shadow-sm border border-[var(--cp-border)]'
                        : 'text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)]'
                    }`}
                  >
                    <UserCheck className="h-3.5 w-3.5" />
                    <span>Receiver Key</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode('passphrase')}
                    className={`flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-semibold transition-colors duration-150 whitespace-nowrap ${
                      mode === 'passphrase'
                        ? 'bg-[var(--cp-surface)] text-[var(--cp-ink)] shadow-sm border border-[var(--cp-border)]'
                        : 'text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)]'
                    }`}
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    <span>Passphrase</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode('link_fragment')}
                    className={`flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-semibold transition-colors duration-150 whitespace-nowrap ${
                      mode === 'link_fragment'
                        ? 'bg-[var(--cp-surface)] text-[var(--cp-ink)] shadow-sm border border-[var(--cp-border)]'
                        : 'text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)]'
                    }`}
                  >
                    <Link2 className="h-3.5 w-3.5" />
                    <span>Link Key (#)</span>
                  </button>
                </div>
              </div>

              {mode === 'passphrase' && (
                <div className="space-y-3">
                  <label
                    htmlFor="compose-passphrase"
                    className="block text-xs font-semibold text-[var(--cp-ink-muted)]"
                  >
                    Shared Passphrase (PBKDF2-SHA256 · 600,000 iterations)
                  </label>
                  <div className="relative">
                    <input
                      id="compose-passphrase"
                      type={showPassphrase ? 'text' : 'password'}
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder="Enter a strong passphrase to share separately..."
                      className="w-full rounded-lg cp-well pl-4 pr-11 py-2.5 text-sm text-[var(--cp-ink)] focus:outline-none focus:ring-2 focus:ring-blue-700 dark:focus:ring-blue-500"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassphrase((v) => !v)}
                      aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--cp-ink-subtle)] hover:text-[var(--cp-ink)]"
                    >
                      {showPassphrase ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  <div className="flex items-center justify-between text-xs text-[var(--cp-ink-muted)]">
                    <span>Strength: {strength.label}</span>
                    <span>No account needed to decrypt</span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--cp-well)] overflow-hidden">
                    <div
                      className={`h-full transition-all ${strength.tone}`}
                      style={{ width: `${strength.percent}%` }}
                    />
                  </div>
                </div>
              )}

              {mode === 'receiver_key' && (
                <div className="space-y-4">
                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      type="text"
                      aria-label="Lookup recipient username or email"
                      value={recipientQuery}
                      onChange={(e) => setRecipientQuery(e.target.value)}
                      placeholder="Username or email (e.g. alice_9a12)"
                      className="flex-1 rounded-lg cp-well px-3.5 py-2 text-sm text-[var(--cp-ink)] focus:outline-none focus:ring-2 focus:ring-blue-700"
                    />
                    <button
                      type="button"
                      onClick={handleLookupRecipient}
                      disabled={lookingUp}
                      className="px-4 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] whitespace-nowrap shrink-0"
                    >
                      {lookingUp ? 'Searching...' : 'Find User Key'}
                    </button>
                  </div>

                  {lookupError && (
                    <p className="text-xs text-amber-700 dark:text-amber-400">{lookupError}</p>
                  )}

                  {combinedContacts.length > 0 && (
                    <div className="space-y-2">
                      <span className="text-xs font-semibold text-[var(--cp-ink-muted)]">
                        Or select a saved contact:
                      </span>
                      <div className="flex flex-wrap gap-2">
                        {combinedContacts.map((c) => (
                          <button
                            key={c.id}
                            type="button"
                            onClick={() => {
                              setRecipientPublicKey(c.publicKeySpki);
                              setRecipientFingerprint(c.keyFingerprint);
                              setRecipientLabel(c.handleOrEmail);
                              setLookupError(null);
                            }}
                            className={`px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors whitespace-nowrap ${
                              recipientPublicKey === c.publicKeySpki
                                ? 'border-blue-700 dark:border-blue-500 bg-blue-50 dark:bg-blue-950/50 text-blue-800 dark:text-blue-300'
                                : 'border-[var(--cp-border)] text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)]'
                            }`}
                          >
                            {c.label} ({c.verified ? 'Verified' : 'Unverified'})
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {devicePublicKeySpki && (
                    <button
                      type="button"
                      onClick={() => {
                        setRecipientPublicKey(devicePublicKeySpki);
                        setRecipientFingerprint(deviceFingerprint ?? '');
                        setRecipientLabel('This Device Vault');
                        setLookupError(null);
                      }}
                      className="text-xs font-semibold text-blue-700 dark:text-blue-400 hover:underline"
                    >
                      Use my own device public key (for self-encryption test)
                    </button>
                  )}

                  <div>
                    <label
                      htmlFor="recipient-spki"
                      className="block text-xs font-semibold text-[var(--cp-ink-muted)] mb-1.5"
                    >
                      Recipient ECDH P-256 Public Key (SPKI Base64)
                    </label>
                    <textarea
                      id="recipient-spki"
                      rows={3}
                      value={recipientPublicKey}
                      onChange={(e) => {
                        setRecipientPublicKey(e.target.value);
                        setRecipientFingerprint('');
                      }}
                      placeholder="Paste recipient's Base64 SPKI public key..."
                      className="w-full rounded-lg cp-well px-3.5 py-2.5 text-xs font-mono text-[var(--cp-ink)] focus:outline-none focus:ring-2 focus:ring-blue-700"
                    />
                    {recipientFingerprint && (
                      <p className="mt-1.5 text-xs font-mono text-emerald-700 dark:text-emerald-400">
                        Fingerprint: {recipientFingerprint}
                      </p>
                    )}
                  </div>
                </div>
              )}

              {mode === 'link_fragment' && (
                <div className="cp-well rounded-lg p-4 text-xs text-[var(--cp-ink-muted)] space-y-1.5">
                  <p className="font-semibold text-[var(--cp-ink)]">
                    Zero-Knowledge URL Fragment Mode
                  </p>
                  <p className="leading-relaxed">
                    A fresh 256-bit random key will be generated in your browser and placed solely
                    in the URL <code className="font-mono text-[var(--cp-ink)]">#k=...</code>{' '}
                    fragment when you create a secure link. Browsers never transmit the URL fragment
                    to the server.
                  </p>
                </div>
              )}

              {/* 2. Carrier Medium & Steganography */}
              <div className="pt-5 border-t border-[var(--cp-border)] space-y-4">
                <div>
                  <h2 className="font-display text-base font-semibold text-[var(--cp-ink)] mb-3">
                    2. Carrier Medium &amp; Steganography
                  </h2>
                  <div
                    role="tablist"
                    aria-label="Carrier medium"
                    className="grid grid-cols-1 sm:grid-cols-3 gap-1.5 p-1 rounded-lg cp-well"
                  >
                    <button
                      type="button"
                      role="tab"
                      aria-selected={mediaType === 'image'}
                      onClick={() => setMediaType('image')}
                      className={`flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-semibold transition-colors duration-150 whitespace-nowrap ${
                        mediaType === 'image'
                          ? 'bg-[var(--cp-surface)] text-[var(--cp-ink)] shadow-sm border border-[var(--cp-border)]'
                          : 'text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)]'
                      }`}
                    >
                      <ImageIcon className="h-3.5 w-3.5" />
                      <span>Image (PNG)</span>
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={mediaType === 'audio'}
                      onClick={() => setMediaType('audio')}
                      className={`flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-semibold transition-colors duration-150 whitespace-nowrap ${
                        mediaType === 'audio'
                          ? 'bg-[var(--cp-surface)] text-[var(--cp-ink)] shadow-sm border border-[var(--cp-border)]'
                          : 'text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)]'
                      }`}
                    >
                      <Music className="h-3.5 w-3.5" />
                      <span>Audio (WAV)</span>
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={mediaType === 'video'}
                      onClick={() => setMediaType('video')}
                      className={`flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-semibold transition-colors duration-150 whitespace-nowrap ${
                        mediaType === 'video'
                          ? 'bg-[var(--cp-surface)] text-[var(--cp-ink)] shadow-sm border border-[var(--cp-border)]'
                          : 'text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)]'
                      }`}
                    >
                      <Film className="h-3.5 w-3.5" />
                      <span>Video (MP4/WebM)</span>
                    </button>
                  </div>
                </div>

                {mediaType === 'image' && (
                  <div className="space-y-4">
                    <div className="flex items-center justify-between gap-4">
                      <div>
                        <p className="text-xs font-semibold text-[var(--cp-ink)]">
                          Cover Photo Disguise (LSB Steganography)
                        </p>
                        <p className="text-xs text-[var(--cp-ink-muted)]">
                          Embed the encrypted packet into the lowest bits of a cover photo instead
                          of visible noise.
                        </p>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={disguiseEnabled}
                        aria-label="Enable cover photo disguise"
                        onClick={() => setDisguiseEnabled((v) => !v)}
                        className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                          disguiseEnabled
                            ? 'bg-blue-700 dark:bg-blue-600'
                            : 'bg-slate-300 dark:bg-slate-700'
                        }`}
                      >
                        <span
                          className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform ${
                            disguiseEnabled ? 'translate-x-5' : 'translate-x-0'
                          }`}
                        />
                      </button>
                    </div>

                    {disguiseEnabled && (
                      <div className="cp-well space-y-4 rounded-lg p-4">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <label
                            htmlFor="cover-upload"
                            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] cursor-pointer whitespace-nowrap shrink-0"
                          >
                            <FileUp className="h-3.5 w-3.5" />
                            <span>{coverFile ? 'Change Cover Photo' : 'Upload Cover Photo'}</span>
                          </label>
                          <input
                            id="cover-upload"
                            type="file"
                            accept="image/*"
                            onChange={handleCoverUpload}
                            className="sr-only"
                          />
                          <button
                            type="button"
                            onClick={handleUseSampleCover}
                            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] whitespace-nowrap shrink-0"
                          >
                            <ImageIcon className="h-3.5 w-3.5" />
                            <span>Use Sample Cover</span>
                          </button>

                          <div className="flex flex-wrap items-center gap-1 ml-auto">
                            <button
                              type="button"
                              onClick={() => {
                                setAdaptiveEdgeMode(true);
                                setBitsPerChannel(1);
                              }}
                              className={`px-2.5 py-1.5 rounded-md text-xs font-semibold transition-colors ${
                                adaptiveEdgeMode
                                  ? 'bg-blue-700 dark:bg-blue-600 text-white'
                                  : 'bg-[var(--cp-surface)] text-[var(--cp-ink-muted)] border border-[var(--cp-border)]'
                              }`}
                            >
                              Adaptive Edge
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setAdaptiveEdgeMode(false);
                                setBitsPerChannel(1);
                              }}
                              className={`px-2.5 py-1.5 rounded-md text-xs font-semibold transition-colors ${
                                !adaptiveEdgeMode && bitsPerChannel === 1
                                  ? 'bg-blue-700 dark:bg-blue-600 text-white'
                                  : 'bg-[var(--cp-surface)] text-[var(--cp-ink-muted)] border border-[var(--cp-border)]'
                              }`}
                            >
                              1-bit LSB
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setAdaptiveEdgeMode(false);
                                setBitsPerChannel(2);
                              }}
                              className={`px-2.5 py-1.5 rounded-md text-xs font-semibold transition-colors ${
                                !adaptiveEdgeMode && bitsPerChannel === 2
                                  ? 'bg-blue-700 dark:bg-blue-600 text-white'
                                  : 'bg-[var(--cp-surface)] text-[var(--cp-ink-muted)] border border-[var(--cp-border)]'
                              }`}
                            >
                              2-bit LSB
                            </button>
                          </div>
                        </div>
                        <p className="text-[11px] text-[var(--cp-ink-muted)] leading-relaxed">
                          {adaptiveEdgeMode
                            ? 'Adaptive Edge mode concentrates bits into high-texture edges first so smooth areas keep natural Pairs-of-Values variance.'
                            : 'Sequential LSB writes top-to-bottom; 2-bit LSB doubles capacity at slightly higher pixel distortion.'}
                        </p>

                        {coverCapacity && (
                          <div className="flex flex-col sm:flex-row gap-4 items-center pt-1">
                            {coverPreviewUrl && (
                              <img
                                src={coverPreviewUrl}
                                alt="Selected cover preview"
                                referrerPolicy="no-referrer"
                                className="w-24 h-16 object-cover rounded-lg border border-[var(--cp-border)] shrink-0"
                              />
                            )}
                            <div className="flex-1 w-full space-y-1.5">
                              <div className="flex items-center justify-between text-xs">
                                <span className="font-semibold text-[var(--cp-ink)]">
                                  Cover Capacity ({coverCapacity.width}×{coverCapacity.height})
                                </span>
                                <span
                                  className={`font-mono tabular-nums font-semibold ${
                                    exceedsCover
                                      ? 'text-rose-600 dark:text-rose-400'
                                      : 'text-emerald-700 dark:text-emerald-400'
                                  }`}
                                >
                                  {estimatedPayloadBytes.toLocaleString()} /{' '}
                                  {coverCapacity.capacityBytes.toLocaleString()} B ({capacityRatio}
                                  %)
                                </span>
                              </div>
                              <div className="h-2 w-full rounded-full bg-[var(--cp-surface)] border border-[var(--cp-border)] overflow-hidden">
                                <div
                                  className={`h-full transition-all ${
                                    exceedsCover ? 'bg-rose-600' : 'bg-blue-700 dark:bg-blue-500'
                                  }`}
                                  style={{ width: `${capacityRatio}%` }}
                                />
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {mediaType === 'audio' && (
                  <div className="space-y-4">
                    <div className="flex items-center justify-between gap-4">
                      <div>
                        <p className="text-xs font-semibold text-[var(--cp-ink)]">
                          Cover Audio Disguise (Lossless WAV LSB)
                        </p>
                        <p className="text-xs text-[var(--cp-ink-muted)]">
                          Hide the ciphertext inside the lowest bits of an audio clip instead of a
                          raw 16-bit PCM cipher sound wave.
                        </p>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={audioDisguiseEnabled}
                        aria-label="Enable cover audio disguise"
                        onClick={() => setAudioDisguiseEnabled((v) => !v)}
                        className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                          audioDisguiseEnabled
                            ? 'bg-blue-700 dark:bg-blue-600'
                            : 'bg-slate-300 dark:bg-slate-700'
                        }`}
                      >
                        <span
                          className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform ${
                            audioDisguiseEnabled ? 'translate-x-5' : 'translate-x-0'
                          }`}
                        />
                      </button>
                    </div>

                    {!audioDisguiseEnabled ? (
                      <div className="cp-well rounded-lg p-3.5 text-xs text-[var(--cp-ink-muted)] leading-relaxed">
                        Generates an uncompressed <strong className="text-[var(--cp-ink)]">16-bit PCM WAV</strong> file carrying your
                        ChaCha20-whitened packet directly in audio samples. Ideal for large payloads
                        and attachments.
                      </div>
                    ) : (
                      <div className="cp-well space-y-4 rounded-lg p-4">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <label
                            htmlFor="audio-cover-upload"
                            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] cursor-pointer whitespace-nowrap shrink-0"
                          >
                            <FileUp className="h-3.5 w-3.5" />
                            <span>
                              {audioCoverFile ? 'Change Cover Audio' : 'Upload Cover Audio'}
                            </span>
                          </label>
                          <input
                            id="audio-cover-upload"
                            type="file"
                            accept="audio/*"
                            onChange={handleAudioCoverUpload}
                            className="sr-only"
                          />
                          <button
                            type="button"
                            onClick={handleUseSampleAudioCover}
                            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] whitespace-nowrap shrink-0"
                          >
                            <Music className="h-3.5 w-3.5" />
                            <span>Use Sample Cover Audio</span>
                          </button>

                          <div className="flex items-center gap-1 ml-auto">
                            <button
                              type="button"
                              onClick={() => setAudioBitsPerSample(1)}
                              className={`px-2.5 py-1.5 rounded-md text-xs font-semibold ${
                                audioBitsPerSample === 1
                                  ? 'bg-blue-700 dark:bg-blue-600 text-white'
                                  : 'bg-[var(--cp-surface)] text-[var(--cp-ink-muted)] border border-[var(--cp-border)]'
                              }`}
                            >
                              1-bit LSB
                            </button>
                            <button
                              type="button"
                              onClick={() => setAudioBitsPerSample(2)}
                              className={`px-2.5 py-1.5 rounded-md text-xs font-semibold ${
                                audioBitsPerSample === 2
                                  ? 'bg-blue-700 dark:bg-blue-600 text-white'
                                  : 'bg-[var(--cp-surface)] text-[var(--cp-ink-muted)] border border-[var(--cp-border)]'
                              }`}
                            >
                              2-bit LSB
                            </button>
                          </div>
                        </div>

                        {audioCoverPreviewUrl && (
                          <audio controls src={audioCoverPreviewUrl} className="w-full h-9" />
                        )}

                        {audioCoverCapacity && (
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between text-xs">
                              <span className="font-semibold text-[var(--cp-ink)]">
                                Audio Cover Capacity ({audioCoverCapacity.durationSec}s ·{' '}
                                {(audioCoverCapacity.sampleRate / 1000).toFixed(1)} kHz)
                              </span>
                              <span
                                className={`font-mono tabular-nums font-semibold ${
                                  exceedsAudioCover
                                    ? 'text-rose-600 dark:text-rose-400'
                                    : 'text-emerald-700 dark:text-emerald-400'
                                }`}
                              >
                                {estimatedPayloadBytes.toLocaleString()} /{' '}
                                {audioCoverCapacity.capacityBytes.toLocaleString()} B (
                                {audioCapacityRatio}%)
                              </span>
                            </div>
                            <div className="h-2 w-full rounded-full bg-[var(--cp-surface)] border border-[var(--cp-border)] overflow-hidden">
                              <div
                                className={`h-full transition-all ${
                                  exceedsAudioCover
                                    ? 'bg-rose-600'
                                    : 'bg-blue-700 dark:bg-blue-500'
                                }`}
                                style={{ width: `${audioCapacityRatio}%` }}
                              />
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {mediaType === 'video' && (
                  <div className="space-y-4">
                    <div className="flex items-center justify-between gap-4">
                      <div>
                        <p className="text-xs font-semibold text-[var(--cp-ink)]">
                          Cover Video Disguise (MP4 / WebM Container)
                        </p>
                        <p className="text-xs text-[var(--cp-ink-muted)]">
                          Attach the encrypted packet to your own MP4/WebM clip instead of
                          generating an animated cipher video.
                        </p>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={videoDisguiseEnabled}
                        aria-label="Enable cover video disguise"
                        onClick={() => setVideoDisguiseEnabled((v) => !v)}
                        className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                          videoDisguiseEnabled
                            ? 'bg-blue-700 dark:bg-blue-600'
                            : 'bg-slate-300 dark:bg-slate-700'
                        }`}
                      >
                        <span
                          className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform ${
                            videoDisguiseEnabled ? 'translate-x-5' : 'translate-x-0'
                          }`}
                        />
                      </button>
                    </div>

                    {!videoDisguiseEnabled ? (
                      <div className="cp-well rounded-lg p-3.5 text-xs text-[var(--cp-ink-muted)] leading-relaxed">
                        Generates a playable animated <strong className="text-[var(--cp-ink)]">WebM cipher video</strong> in your
                        browser and appends your ChaCha20-whitened packet inside an EBML{' '}
                        <code className="font-mono text-[var(--cp-ink)]">Void</code> container
                        element.
                      </div>
                    ) : (
                      <div className="cp-well space-y-3 rounded-lg p-4">
                        <div className="flex flex-wrap items-center gap-3">
                          <label
                            htmlFor="video-cover-upload"
                            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] cursor-pointer whitespace-nowrap shrink-0"
                          >
                            <FileUp className="h-3.5 w-3.5" />
                            <span>
                              {videoCoverFile ? 'Change Cover Video' : 'Upload MP4 / WebM Cover'}
                            </span>
                          </label>
                          <input
                            id="video-cover-upload"
                            type="file"
                            accept="video/mp4,video/webm,.mp4,.webm"
                            onChange={handleVideoCoverUpload}
                            className="sr-only"
                          />
                          {videoCoverFile && (
                            <span className="text-xs font-mono text-[var(--cp-ink-muted)]">
                              {videoCoverFile.name} ({(videoCoverFile.size / 1024).toFixed(1)} KB)
                            </span>
                          )}
                        </div>
                        {videoCoverPreviewUrl && (
                          <video
                            controls
                            muted
                            playsInline
                            src={videoCoverPreviewUrl}
                            className="w-full max-h-40 rounded-lg bg-black"
                          />
                        )}
                        <p className="text-[11px] text-[var(--cp-ink-muted)] leading-relaxed">
                          Embeds a whitened <code className="font-mono text-[var(--cp-ink)]">uuid</code> box (MP4) or{' '}
                          <code className="font-mono text-[var(--cp-ink)]">Void</code> box (WebM)
                          without altering video or audio playback tracks (max 4.5 MB).
                        </p>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Right column: Self-Destruct & Submit */}
            <div className="lg:col-span-5 p-6 sm:p-7 space-y-6 bg-[var(--cp-well)]/45">
              <h2 className="font-display text-base font-semibold text-[var(--cp-ink)] pb-3 border-b border-[var(--cp-border)]">
                3. Self-Destruct &amp; Delivery Policy
              </h2>

              <label className="flex items-start gap-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={burnAfterReading}
                  onChange={(e) => setBurnAfterReading(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-[var(--cp-border-strong)] accent-blue-700"
                />
                <div className="text-xs">
                  <span className="font-semibold text-[var(--cp-ink)] block">
                    Burn after reading
                  </span>
                  <span className="text-[var(--cp-ink-muted)] leading-relaxed">
                    Permanently wipe the stored drop after its first successful decryption.
                  </span>
                </div>
              </label>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="expiry-select"
                    className="block text-xs font-semibold text-[var(--cp-ink-muted)] mb-1.5"
                  >
                    Link / Inbox Expiry
                  </label>
                  <select
                    id="expiry-select"
                    value={expiresInHours}
                    onChange={(e) => setExpiresInHours(Number(e.target.value))}
                    className="w-full rounded-lg cp-surface px-3 py-2 text-xs font-semibold text-[var(--cp-ink)]"
                  >
                    <option value={1}>1 hour</option>
                    <option value={24}>24 hours</option>
                    <option value={168}>7 days</option>
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="attempts-select"
                    className="block text-xs font-semibold text-[var(--cp-ink-muted)] mb-1.5"
                  >
                    Max Decrypt Attempts
                  </label>
                  <select
                    id="attempts-select"
                    value={maxAttempts}
                    onChange={(e) => setMaxAttempts(Number(e.target.value))}
                    className="w-full rounded-lg cp-surface px-3 py-2 text-xs font-semibold text-[var(--cp-ink)]"
                  >
                    <option value={1}>1 attempt</option>
                    <option value={3}>3 attempts</option>
                    <option value={5}>5 attempts</option>
                    <option value={10}>10 attempts</option>
                  </select>
                </div>
              </div>

              <div className="pt-4 border-t border-[var(--cp-border)] flex items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={() => setStep(1)}
                  className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] whitespace-nowrap shrink-0 transition-colors duration-150"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back</span>
                </button>

                <button
                  type="button"
                  onClick={handleEncryptAndEncode}
                  disabled={encrypting}
                  className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-blue-700 hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-semibold transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  <Lock className="h-4 w-4" />
                  <span>
                    {encrypting
                      ? encryptProgress !== null
                        ? `Encrypting File (${encryptProgress}%)...`
                        : 'Encrypting in Browser...'
                      : mediaType === 'image'
                        ? 'Encrypt & Encode PNG'
                        : mediaType === 'audio'
                          ? 'Encrypt & Encode WAV'
                          : 'Encrypt & Encode Video'}
                  </span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* STEP 3: GET CONTAINER */}
      {step === 3 && result && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 cp-surface rounded-xl p-6 flex flex-col items-center gap-4">
            <div className="w-full flex items-center justify-between text-xs pb-3 border-b border-[var(--cp-border)]">
              <span className="font-display text-sm font-semibold text-[var(--cp-ink)]">
                {result.mediaType === 'image'
                  ? 'Generated Lossless PNG'
                  : result.mediaType === 'audio'
                    ? 'Generated Lossless WAV'
                    : `Generated Encrypted ${result.fileExtension.toUpperCase()}`}
              </span>
              <span className="font-mono tabular-nums text-[var(--cp-ink-muted)]">
                {result.width && result.height ? `${result.width}×${result.height} · ` : ''}
                {(result.blob.size / 1024).toFixed(1)} KB
              </span>
            </div>

            {result.mediaType === 'image' && (
              <div className="relative w-full aspect-square max-h-72 rounded-lg cp-well flex items-center justify-center overflow-hidden p-3">
                <span aria-hidden="true" className="pointer-events-none absolute top-2 left-2 w-2.5 h-2.5 border-t border-l border-[var(--cp-border-strong)]" />
                <span aria-hidden="true" className="pointer-events-none absolute top-2 right-2 w-2.5 h-2.5 border-t border-r border-[var(--cp-border-strong)]" />
                <span aria-hidden="true" className="pointer-events-none absolute bottom-2 left-2 w-2.5 h-2.5 border-b border-l border-[var(--cp-border-strong)]" />
                <span aria-hidden="true" className="pointer-events-none absolute bottom-2 right-2 w-2.5 h-2.5 border-b border-r border-[var(--cp-border-strong)]" />
                <img
                  src={result.dataUrl}
                  alt="Encrypted CipherPix PNG output"
                  referrerPolicy="no-referrer"
                  className="max-h-full max-w-full object-contain rounded"
                  style={{ imageRendering: result.carrier === 'noise' ? 'pixelated' : 'auto' }}
                />
              </div>
            )}

            {result.mediaType === 'audio' && (
              <div className="w-full cp-well rounded-lg p-5 space-y-3">
                <div className="flex items-center gap-2 text-xs font-semibold text-[var(--cp-ink)]">
                  <Music className="h-4 w-4 text-blue-700 dark:text-blue-400" />
                  <span>
                    {result.carrier === 'audio-pcm'
                      ? '16-bit PCM Cipher Audio Stream'
                      : 'Disguised Cover Audio (WAV)'}
                  </span>
                </div>
                <audio controls src={result.dataUrl} className="w-full" />
              </div>
            )}

            {result.mediaType === 'video' && (
              <div className="w-full rounded-lg bg-black flex items-center justify-center overflow-hidden">
                <video
                  controls
                  muted
                  playsInline
                  src={result.dataUrl}
                  className="w-full max-h-72 rounded"
                />
              </div>
            )}

            <div className="w-full flex items-center justify-between gap-2 text-xs text-[var(--cp-ink-muted)]">
              <span>
                Carrier:{' '}
                <strong className="text-[var(--cp-ink)] font-medium">
                  {result.carrier === 'noise'
                    ? 'RGB Cipher Noise'
                    : result.carrier === 'lsb-adaptive'
                      ? 'Disguised (Adaptive Edge LSB)'
                      : result.carrier === 'audio-pcm'
                        ? 'Lossless PCM WAV'
                        : result.carrier.startsWith('audio-lsb')
                          ? `Cover Audio (${result.carrier})`
                          : result.carrier === 'video-mp4'
                            ? 'MP4 Container Box'
                            : result.carrier === 'video-webm'
                              ? 'WebM EBML Void'
                              : `Disguised (${result.carrier})`}
                </strong>
              </span>
              <span className="font-mono tabular-nums">
                Packet: {result.packetBytesLength.toLocaleString()} B
              </span>
            </div>

            {result.stegoAnalysis && (
              <div className="w-full pt-3 border-t border-[var(--cp-border)] space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[var(--cp-ink)]">
                    Statistical Resistance
                  </span>
                  <span
                    className={`font-semibold ${
                      result.stegoAnalysis.rating === 'High Resistance'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : result.stegoAnalysis.rating === 'Moderate'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    {result.stegoAnalysis.rating}
                  </span>
                </div>
                <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono tabular-nums text-[var(--cp-ink-muted)]">
                  {result.stegoAnalysis.psnrDb !== null && (
                    <span>PSNR: {result.stegoAnalysis.psnrDb} dB</span>
                  )}
                  {result.stegoAnalysis.smoothRegionModifiedPct !== null && (
                    <span>Smooth modified: {result.stegoAnalysis.smoothRegionModifiedPct}%</span>
                  )}
                  <span>Edge placement: {result.stegoAnalysis.edgePixelCoveragePct}%</span>
                </div>
                <p className="text-[11px] text-[var(--cp-ink-muted)] leading-relaxed">
                  {result.stegoAnalysis.summary}
                </p>
              </div>
            )}

            {result.audioAnalysis && (
              <div className="w-full pt-3 border-t border-[var(--cp-border)] space-y-1.5 text-xs">
                <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-[var(--cp-ink-muted)]">
                  <span>
                    {(result.audioAnalysis.sampleRate / 1000).toFixed(1)} kHz ·{' '}
                    {result.audioAnalysis.channels === 2 ? 'Stereo' : 'Mono'} ·{' '}
                    {result.audioAnalysis.durationSec}s
                  </span>
                  {result.audioAnalysis.snrDb !== null && (
                    <span>SNR: {result.audioAnalysis.snrDb} dB</span>
                  )}
                </div>
                <p className="text-[11px] text-[var(--cp-ink-muted)] leading-relaxed">
                  {result.audioAnalysis.summary}
                </p>
              </div>
            )}

            {result.videoAnalysis && (
              <div className="w-full pt-3 border-t border-[var(--cp-border)] space-y-1 text-xs">
                <p className="text-[11px] text-[var(--cp-ink-muted)] leading-relaxed">
                  {result.videoAnalysis.summary}
                </p>
              </div>
            )}
          </div>

          <div className="lg:col-span-7 space-y-5">
            {/* Compression warning */}
            <div className="rounded-xl border border-amber-300 dark:border-amber-800/70 bg-amber-50/90 dark:bg-amber-950/30 p-4 flex items-start gap-3">
              <AlertTriangle className="h-5 w-5 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5" />
              <div className="text-xs leading-relaxed text-amber-950 dark:text-amber-200 space-y-1">
                <p className="font-semibold">
                  {result.mediaType === 'image'
                    ? 'Do not send as a compressed photo'
                    : result.mediaType === 'audio'
                      ? 'Do not convert to MP3 or voice notes'
                      : 'Do not send via social video transcoding'}
                </p>
                <p>
                  {result.mediaType === 'image'
                    ? 'WhatsApp, Instagram, Messenger, and MMS recompress images into lossy JPEGs and destroy the encrypted pixel values.'
                    : result.mediaType === 'audio'
                      ? 'Voice-note recorders and messengers re-encode audio into Opus/AAC/MP3 and destroy 16-bit PCM sample LSBs.'
                      : 'Messaging apps re-encode videos into new streams and strip custom MP4 uuid / WebM Void metadata boxes.'}{' '}
                  Always send this {result.fileExtension.toUpperCase()} as a{' '}
                  <strong>File / Document</strong>, email attachment, or share via a{' '}
                  <strong>CipherPix Secure Link</strong> below.
                </p>
              </div>
            </div>

            {/* Delivery Actions */}
            <div className="cp-surface rounded-xl p-6 sm:p-7 space-y-5">
              <h2 className="font-display text-base font-semibold text-[var(--cp-ink)] pb-3 border-b border-[var(--cp-border)]">
                Deliver Encrypted{' '}
                {result.mediaType === 'image'
                  ? 'Image'
                  : result.mediaType === 'audio'
                    ? 'Audio'
                    : 'Video'}
              </h2>

              <div className="flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={handleDownloadPng}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-blue-700 hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500 text-white text-xs font-semibold transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  <Download className="h-4 w-4" />
                  <span>
                    Download{' '}
                    {result.mediaType === 'image'
                      ? 'Lossless PNG'
                      : result.mediaType === 'audio'
                        ? 'Lossless WAV'
                        : `${result.fileExtension.toUpperCase()} Video`}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={handleCreateSecureLink}
                  disabled={linkCreating}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-well)] hover:border-[var(--cp-border-strong)] text-xs font-semibold text-[var(--cp-ink)] transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  <Link2 className="h-4 w-4" />
                  <span>{linkCreating ? 'Creating Link...' : 'Generate One-Time Secure Link'}</span>
                </button>

                {result.mode === 'receiver_key' && result.recipientHandle && isAuthenticated && (
                  <button
                    type="button"
                    onClick={handleSendToInbox}
                    disabled={inboxSending || inboxSent}
                    className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 hover:bg-emerald-100 dark:hover:bg-emerald-950/60 text-xs font-semibold text-emerald-800 dark:text-emerald-300 transition-colors duration-150 whitespace-nowrap shrink-0"
                  >
                    <Send className="h-4 w-4" />
                    <span>
                      {inboxSent
                        ? 'Delivered to Inbox'
                        : inboxSending
                          ? 'Delivering...'
                          : `Send to ${result.recipientHandle}`}
                    </span>
                  </button>
                )}

                {result.largeAttachment?.encryptedBlob && (
                  <button
                    type="button"
                    onClick={() => {
                      const blob = result.largeAttachment?.encryptedBlob;
                      if (!blob) return;
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = `${result.largeAttachment!.name}.cpix`;
                      document.body.appendChild(a);
                      a.click();
                      a.remove();
                      URL.revokeObjectURL(url);
                    }}
                    className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-blue-300 dark:border-blue-800 bg-blue-50 dark:bg-blue-950/40 hover:bg-blue-100 dark:hover:bg-blue-950/60 text-xs font-semibold text-blue-800 dark:text-blue-300 transition-colors duration-150 whitespace-nowrap shrink-0"
                  >
                    <Download className="h-4 w-4" />
                    <span>
                      Download Encrypted .cpix ({formatByteSize(result.largeAttachment.encryptedBlob.size)})
                    </span>
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => onGoToDecryptWithResult(result)}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-[var(--cp-border)] text-xs font-semibold text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] whitespace-nowrap shrink-0 transition-colors duration-150"
                >
                  <Shield className="h-4 w-4" />
                  <span>Test in Decrypt Page</span>
                </button>
              </div>

              {result.largeAttachment && (
                <div className="rounded-lg border border-blue-300/70 dark:border-blue-900/60 bg-blue-50/70 dark:bg-blue-950/30 px-3.5 py-2.5 text-xs text-blue-950 dark:text-blue-200 space-y-1">
                  <p className="font-semibold">
                    Large Encrypted Attachment ({formatByteSize(result.largeAttachment.size)})
                  </p>
                  <p className="leading-relaxed">
                    {result.largeAttachment.savedFileName
                      ? `Streamed & saved directly to "${result.largeAttachment.savedFileName}". `
                      : 'Download the encrypted .cpix companion file above. '}
                    Send the <strong>.cpix</strong> file along with this CipherPix media container
                    or one-time secure link—the container holds the 256-bit decryption key and
                    chunk integrity manifest.
                  </p>
                </div>
              )}

              {errorMsg && (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-lg border border-rose-300 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/40 px-3.5 py-2.5 text-xs text-rose-900 dark:text-rose-200"
                >
                  <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
                  <span>{errorMsg}</span>
                </div>
              )}

              {shareUrl && (
                <div className="pt-5 border-t border-[var(--cp-border)] flex flex-col sm:flex-row gap-4 items-start sm:items-center">
                  <div className="p-1.5 rounded bg-white border border-[var(--cp-border)] shrink-0">
                    <QrCodeCanvas value={shareUrl} size={106} alt="Secure drop QR code" />
                  </div>
                  <div className="flex-1 min-w-0 space-y-2.5 w-full">
                    <div className="flex items-center gap-2 text-xs text-[var(--cp-ink-muted)]">
                      <Flame className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                      <span>
                        {result.burnAfterReading
                          ? 'Burns after first read'
                          : `${result.maxAttempts} max attempts`}{' '}
                        · Expires in {result.expiresInHours}h
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        readOnly
                        aria-label="Generated secure link"
                        value={shareUrl}
                        className="flex-1 min-w-0 rounded-lg cp-well px-3 py-2 text-xs font-mono text-[var(--cp-ink)]"
                      />
                      <button
                        type="button"
                        onClick={handleCopyShareUrl}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--cp-ink)] text-[var(--cp-bg)] text-xs font-semibold whitespace-nowrap shrink-0 hover:opacity-90"
                      >
                        {copiedLink ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        <span>{copiedLink ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    {result.linkKeyFragment && (
                      <p className="text-xs text-[var(--cp-ink-muted)]">
                        The decryption key is stored exclusively in the{' '}
                        <code className="font-mono text-[var(--cp-ink)]">#k=...</code> fragment and
                        was never sent to the server.
                      </p>
                    )}
                  </div>
                </div>
              )}

              <div className="pt-3 border-t border-[var(--cp-border)] flex items-center justify-between">
                <button
                  type="button"
                  onClick={() => setStep(2)}
                  className="text-xs font-semibold text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)]"
                >
                  Adjust Security Options
                </button>
                <button
                  type="button"
                  onClick={handleResetWizard}
                  className="text-xs font-semibold text-blue-700 dark:text-blue-400 hover:underline"
                >
                  Compose Another Message
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

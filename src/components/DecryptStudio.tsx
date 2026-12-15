import { useCallback, useEffect, useState, type ChangeEvent, type DragEvent } from 'react';
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCheck2,
  Flame,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  Upload,
} from 'lucide-react';
import {
  decryptWithLinkFragment,
  decryptWithPassphrase,
  decryptWithReceiverKey,
  unwrapPrivateKeyWithPassword,
} from '../crypto/cipher';
import {
  base64ToMediaBlob,
  decodePngBlobToPacket,
  detectContainerMimeType,
  type ContainerMediaType,
} from '../crypto/canvasCodec';
import { decodeAudioBlobToPacket } from '../crypto/audioCodec';
import { decodeVideoBlobToPacket } from '../crypto/videoCodec';
import {
  DecryptionFailedError,
  EncryptionMode,
  ImageCorruptedError,
  type DecryptedEnvelope,
  type ParsedPacket,
} from '../crypto/packet';
import { csrfFetch } from '../lib/firebase';
import { loadEncryptedVaultFromDevice } from '../lib/localVault';
import type { ContainerCarrierType, GeneratedPngResult } from './ComposeWizard';

interface DecryptStudioProps {
  activeDropId: string | null;
  initialFragmentKey: string | null;
  lastGeneratedPng: GeneratedPngResult | null;
  preloadNonce: number;
  unlockedPrivateKey: CryptoKey | null;
  onUnlockDeviceKey: (key: CryptoKey) => void;
  onClearDropSelection: () => void;
}

interface DropMetadata {
  id: string;
  mode: string;
  disguised: boolean;
  hasAttachment: boolean;
  burnAfterReading: boolean;
  maxAttempts: number;
  attemptsUsed: number;
  expiresAt: string;
  attemptNonce?: string;
}

export function DecryptStudio({
  activeDropId,
  initialFragmentKey,
  lastGeneratedPng,
  preloadNonce,
  unlockedPrivateKey,
  onUnlockDeviceKey,
  onClearDropSelection,
}: DecryptStudioProps) {
  const [dragging, setDragging] = useState(false);
  const [loadingDrop, setLoadingDrop] = useState(false);
  const [dropMeta, setDropMeta] = useState<DropMetadata | null>(null);
  const [dropLoadError, setDropLoadError] = useState<string | null>(null);

  const [imagePreviewUrl, setImagePreviewUrl] = useState<string>('');
  const [previewMediaType, setPreviewMediaType] = useState<ContainerMediaType>('image');
  const [packetBytes, setPacketBytes] = useState<Uint8Array | null>(null);
  const [parsedPacket, setParsedPacket] = useState<ParsedPacket | null>(null);
  const [carrierType, setCarrierType] = useState<ContainerCarrierType | null>(null);
  const [parseError, setParseError] = useState<string | null>(null);

  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [fragmentKey, setFragmentKey] = useState(initialFragmentKey ?? '');
  const [vaultPassword, setVaultPassword] = useState('');

  const [decrypting, setDecrypting] = useState(false);
  const [decryptError, setDecryptError] = useState<string | null>(null);
  const [decrypted, setDecrypted] = useState<DecryptedEnvelope | null>(null);
  const [copiedMsg, setCopiedMsg] = useState(false);
  const [autoHideSeconds, setAutoHideSeconds] = useState(60);

  const hasDeviceVault = Boolean(loadEncryptedVaultFromDevice());

  useEffect(() => {
    if (initialFragmentKey) {
      setFragmentKey(initialFragmentKey);
    }
  }, [initialFragmentKey]);

  // Auto-hide countdown when decrypted plaintext is visible
  useEffect(() => {
    if (!decrypted) return;
    setAutoHideSeconds(60);
    const timer = window.setInterval(() => {
      setAutoHideSeconds((prev) => {
        if (prev <= 1) {
          setDecrypted(null);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [decrypted]);

  const inspectImageBlob = useCallback(async (blob: Blob, previewUrl?: string) => {
    setParseError(null);
    setDecryptError(null);
    setDecrypted(null);
    setPacketBytes(null);
    setParsedPacket(null);
    setCarrierType(null);

    const headBytes = new Uint8Array(await blob.slice(0, 16).arrayBuffer());
    const detected = detectContainerMimeType(headBytes);
    setPreviewMediaType(detected.mediaType);

    if (previewUrl) {
      setImagePreviewUrl(previewUrl);
    } else {
      const reader = new FileReader();
      reader.onload = () => setImagePreviewUrl(String(reader.result));
      reader.readAsDataURL(blob);
    }

    try {
      if (detected.mediaType === 'audio') {
        const result = await decodeAudioBlobToPacket(blob);
        setPacketBytes(result.packetBytes);
        setParsedPacket(result.parsed);
        setCarrierType(result.carrier);
      } else if (detected.mediaType === 'video') {
        const result = await decodeVideoBlobToPacket(blob);
        setPacketBytes(result.packetBytes);
        setParsedPacket(result.parsed);
        setCarrierType(result.carrier);
      } else {
        const result = await decodePngBlobToPacket(blob);
        setPacketBytes(result.packetBytes);
        setParsedPacket(result.parsed);
        setCarrierType(result.carrier);
      }
    } catch (err) {
      if (err instanceof ImageCorruptedError) {
        setParseError(err.message);
      } else {
        setParseError(
          'Unable to extract CipherPix packet from this media file. Ensure it was not lossily compressed.',
        );
      }
    }
  }, []);

  useEffect(() => {
    if (preloadNonce > 0 && lastGeneratedPng && !activeDropId) {
      if (lastGeneratedPng.linkKeyFragment) {
        setFragmentKey(lastGeneratedPng.linkKeyFragment);
      }
      void inspectImageBlob(lastGeneratedPng.blob, lastGeneratedPng.dataUrl);
    }
  }, [preloadNonce, lastGeneratedPng, activeDropId, inspectImageBlob]);

  // Load drop from backend if activeDropId is set
  useEffect(() => {
    if (!activeDropId) {
      setDropMeta(null);
      setDropLoadError(null);
      return;
    }

    let cancelled = false;
    setLoadingDrop(true);
    setDropLoadError(null);
    setDecrypted(null);

    csrfFetch(`/api/drops/${encodeURIComponent(activeDropId)}`)
      .then(async (res) => {
        const data = (await res.json()) as {
          error?: string;
          drop?: DropMetadata & { encryptedImageBase64: string; attemptNonce?: string };
        };
        if (cancelled) return;
        if (!res.ok || !data.drop) {
          setDropLoadError(data.error || 'Could not load encrypted drop.');
          setDropMeta(null);
          return;
        }
        setDropMeta({
          id: data.drop.id,
          mode: data.drop.mode,
          disguised: data.drop.disguised,
          hasAttachment: data.drop.hasAttachment,
          burnAfterReading: data.drop.burnAfterReading,
          maxAttempts: data.drop.maxAttempts,
          attemptsUsed: data.drop.attemptsUsed,
          expiresAt: data.drop.expiresAt,
          attemptNonce: data.drop.attemptNonce,
        });
        const media = base64ToMediaBlob(data.drop.encryptedImageBase64);
        await inspectImageBlob(media.blob);
      })
      .catch(() => {
        if (!cancelled) setDropLoadError('Network error retrieving encrypted media.');
      })
      .finally(() => {
        if (!cancelled) setLoadingDrop(false);
      });

    return () => {
      cancelled = true;
    };
  }, [activeDropId, inspectImageBlob]);

  async function handleFileSelect(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    onClearDropSelection();
    await inspectImageBlob(file);
  }

  async function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    onClearDropSelection();
    await inspectImageBlob(file);
  }

  async function handleLoadLastGenerated() {
    if (!lastGeneratedPng) return;
    onClearDropSelection();
    if (lastGeneratedPng.linkKeyFragment) {
      setFragmentKey(lastGeneratedPng.linkKeyFragment);
    }
    await inspectImageBlob(lastGeneratedPng.blob, lastGeneratedPng.dataUrl);
  }

  async function handleUnlockAndDecrypt() {
    if (!packetBytes || !parsedPacket) return;
    setDecryptError(null);
    setDecrypting(true);

    try {
      let result: DecryptedEnvelope;
      if (parsedPacket.mode === EncryptionMode.Passphrase) {
        if (!passphrase) {
          setDecryptError('Enter the shared passphrase to decrypt.');
          setDecrypting(false);
          return;
        }
        result = await decryptWithPassphrase(packetBytes, passphrase);
      } else if (parsedPacket.mode === EncryptionMode.LinkFragment) {
        if (!fragmentKey.trim()) {
          setDecryptError('Missing #k fragment decryption key from the secure link.');
          setDecrypting(false);
          return;
        }
        result = await decryptWithLinkFragment(packetBytes, fragmentKey.trim());
      } else {
        let privKey = unlockedPrivateKey;
        if (!privKey) {
          const backup = loadEncryptedVaultFromDevice();
          if (!backup) {
            setDecryptError(
              'No device keypair found. Import your backup key in Vault & Keys first.',
            );
            setDecrypting(false);
            return;
          }
          if (!vaultPassword) {
            setDecryptError('Enter your device vault password to unlock your private key.');
            setDecrypting(false);
            return;
          }
          const unwrapped = await unwrapPrivateKeyWithPassword(backup, vaultPassword);
          privKey = unwrapped.privateKey;
          onUnlockDeviceKey(privKey);
        }
        result = await decryptWithReceiverKey(packetBytes, privKey);
      }

      setDecrypted(result);
      setPassphrase('');
      setVaultPassword('');

      if (dropMeta && result.receiptToken) {
        const res = await csrfFetch(`/api/drops/${encodeURIComponent(dropMeta.id)}/attempt`, {
          method: 'POST',
          body: JSON.stringify({ receiptToken: result.receiptToken }),
        });
        if (res.ok) {
          const updated = (await res.json()) as {
            status: string;
            attemptsUsed: number;
            maxAttempts: number;
          };
          setDropMeta((prev) =>
            prev
              ? {
                  ...prev,
                  attemptsUsed: updated.attemptsUsed,
                  maxAttempts: updated.maxAttempts,
                }
              : null,
          );
        }
      }
    } catch (err) {
      const msg =
        err instanceof DecryptionFailedError
          ? err.message
          : err instanceof Error
            ? err.message
            : 'Decryption failed.';
      setDecryptError(msg);

      if (dropMeta?.attemptNonce) {
        const res = await csrfFetch(`/api/drops/${encodeURIComponent(dropMeta.id)}/attempt`, {
          method: 'POST',
          body: JSON.stringify({ attemptNonce: dropMeta.attemptNonce }),
        });
        if (res.ok) {
          const updated = (await res.json()) as {
            status: string;
            attemptsUsed: number;
            maxAttempts: number;
            attemptNonce?: string;
          };
          setDropMeta((prev) =>
            prev
              ? {
                  ...prev,
                  attemptsUsed: updated.attemptsUsed,
                  maxAttempts: updated.maxAttempts,
                  attemptNonce: updated.attemptNonce,
                }
              : null,
          );
        }
      }
    } finally {
      setDecrypting(false);
    }
  }

  async function handleCopyDecrypted() {
    if (!decrypted) return;
    await navigator.clipboard.writeText(decrypted.message);
    setCopiedMsg(true);
    setTimeout(() => setCopiedMsg(false), 2000);
  }

  function handleDownloadAttachment() {
    if (!decrypted?.attachment) return;
    const copy = new Uint8Array(decrypted.attachment.data);
    const blob = new Blob([copy.buffer], {
      type: decrypted.attachment.mimeType || 'application/octet-stream',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = decrypted.attachment.name || 'attachment';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  const modeLabel =
    parsedPacket?.mode === EncryptionMode.Passphrase
      ? 'Passphrase (PBKDF2 600k + AES-256-GCM)'
      : parsedPacket?.mode === EncryptionMode.ReceiverKey
        ? 'Receiver Key (ECDH P-256 + HKDF)'
        : parsedPacket?.mode === EncryptionMode.LinkFragment
          ? 'One-Time Link Key (#fragment)'
          : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            Decrypt a CipherPix File
          </h1>
          <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
            Drop an encrypted PNG, WAV audio, or MP4/WebM video below — parsing and decryption run
            solely in your browser.
          </p>
        </div>

        {lastGeneratedPng && (
          <button
            type="button"
            onClick={handleLoadLastGenerated}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <FileCheck2 className="h-4 w-4 text-blue-600" />
            <span>Load Last Generated {lastGeneratedPng.fileExtension.toUpperCase()}</span>
          </button>
        )}
      </div>

      {loadingDrop && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-center text-sm text-slate-500 dark:text-slate-400">
          Fetching encrypted media from drop storage...
        </div>
      )}

      {dropLoadError && (
        <div
          role="alert"
          className="rounded-xl border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/40 p-5 flex items-start gap-3 text-sm text-rose-800 dark:text-rose-200"
        >
          <ShieldAlert className="h-5 w-5 shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold">Encrypted drop unavailable</p>
            <p className="mt-1 text-xs">{dropLoadError}</p>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Dropzone & Packet Inspection */}
        <div className="lg:col-span-5 space-y-4">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            className={`rounded-xl border-2 border-dashed p-6 text-center transition-colors ${
              dragging
                ? 'border-blue-600 bg-blue-50/70 dark:bg-blue-950/30'
                : 'border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900'
            }`}
          >
            {imagePreviewUrl ? (
              <div className="space-y-3">
                {previewMediaType === 'audio' ? (
                  <div className="rounded-lg bg-slate-100 dark:bg-slate-950 p-4">
                    <audio controls src={imagePreviewUrl} className="w-full" />
                  </div>
                ) : previewMediaType === 'video' ? (
                  <div className="rounded-lg bg-black overflow-hidden">
                    <video
                      controls
                      muted
                      playsInline
                      src={imagePreviewUrl}
                      className="w-full max-h-48"
                    />
                  </div>
                ) : (
                  <div className="h-44 flex items-center justify-center rounded-lg bg-slate-100 dark:bg-slate-950 p-2 overflow-hidden">
                    <img
                      src={imagePreviewUrl}
                      alt="Uploaded encrypted CipherPix preview"
                      referrerPolicy="no-referrer"
                      className="max-h-full max-w-full object-contain rounded"
                      style={{ imageRendering: carrierType === 'noise' ? 'pixelated' : 'auto' }}
                    />
                  </div>
                )}
                <label
                  htmlFor="decrypt-file-input"
                  className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  <Upload className="h-3.5 w-3.5" />
                  <span>Choose Another File</span>
                </label>
              </div>
            ) : (
              <div className="py-8 space-y-3">
                <Upload className="h-8 w-8 mx-auto text-slate-400" />
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Drag &amp; drop an encrypted PNG, WAV, or Video
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Supports PNG pixels/LSB, 16-bit WAV audio, and MP4/WebM containers
                  </p>
                </div>
                <label
                  htmlFor="decrypt-file-input"
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold cursor-pointer"
                >
                  <span>Select Media File</span>
                </label>
              </div>
            )}
            <input
              id="decrypt-file-input"
              type="file"
              accept="image/png,image/*,audio/wav,audio/x-wav,.wav,video/mp4,video/webm,.mp4,.webm"
              onChange={handleFileSelect}
              className="sr-only"
            />
          </div>

          {parseError && (
            <div
              role="alert"
              className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 p-4 flex items-start gap-3 text-xs text-amber-900 dark:text-amber-200"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <p className="font-semibold">Packet Verification Failed</p>
                <p className="leading-relaxed">{parseError}</p>
              </div>
            </div>
          )}

          {parsedPacket && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                <ShieldCheck className="h-4 w-4" />
                <span>Valid CipherPix Header & CRC32 Verified</span>
              </div>
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2 py-1 border-b border-slate-100 dark:border-slate-800">
                  <dt className="text-slate-500 dark:text-slate-400">Encryption</dt>
                  <dd className="font-medium text-slate-900 dark:text-slate-100 text-right">
                    {modeLabel}
                  </dd>
                </div>
                <div className="flex justify-between gap-2 py-1 border-b border-slate-100 dark:border-slate-800">
                  <dt className="text-slate-500 dark:text-slate-400">Carrier</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100">
                    {carrierType === 'noise'
                      ? 'Raw RGB Noise (PNG)'
                      : carrierType === 'audio-pcm'
                        ? '16-bit PCM Audio (WAV)'
                        : carrierType?.startsWith('audio-lsb')
                          ? `Audio Stego (${carrierType})`
                          : carrierType === 'video-mp4'
                            ? 'MP4 Container Box'
                            : carrierType === 'video-webm'
                              ? 'WebM EBML Void'
                              : `Image Stego (${carrierType})`}
                  </dd>
                </div>
                <div className="flex justify-between gap-2 py-1">
                  <dt className="text-slate-500 dark:text-slate-400">Ciphertext Size</dt>
                  <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {parsedPacket.ciphertext.length.toLocaleString()} B
                  </dd>
                </div>
              </dl>

              {dropMeta && (
                <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                  <span className="inline-flex items-center gap-1">
                    <Flame className="h-3.5 w-3.5 text-amber-600" />
                    {dropMeta.burnAfterReading ? 'Burns after reading' : 'Standard drop'}
                  </span>
                  <span className="font-mono tabular-nums">
                    Attempts: {dropMeta.attemptsUsed}/{dropMeta.maxAttempts}
                  </span>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Right: Unlock & Browser-Only Plaintext Reveal */}
        <div className="lg:col-span-7 space-y-5">
          {!parsedPacket && !parseError && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-center space-y-2">
              <Lock className="h-7 w-7 mx-auto text-slate-400" />
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Waiting for an encrypted media file
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                Upload a CipherPix PNG, WAV, or MP4/WebM file — or open a secure link — to inspect
                its cryptographic header and unlock its contents locally.
              </p>
            </div>
          )}

          {parsedPacket && !decrypted && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Unlock Message in Browser
              </h2>

              {parsedPacket.mode === EncryptionMode.Passphrase && (
                <div className="space-y-2">
                  <label
                    htmlFor="decrypt-passphrase"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Enter Shared Passphrase
                  </label>
                  <div className="relative">
                    <input
                      id="decrypt-passphrase"
                      type={showPassphrase ? 'text' : 'password'}
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') void handleUnlockAndDecrypt();
                      }}
                      placeholder="Passphrase provided by sender..."
                      className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 pl-4 pr-11 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassphrase((v) => !v)}
                      aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                    >
                      {showPassphrase ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>
              )}

              {parsedPacket.mode === EncryptionMode.LinkFragment && (
                <div className="space-y-2">
                  <label
                    htmlFor="decrypt-fragment-key"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    URL Fragment Key (<code className="font-mono">#k=...</code>)
                  </label>
                  <input
                    id="decrypt-fragment-key"
                    type="text"
                    value={fragmentKey}
                    onChange={(e) => setFragmentKey(e.target.value)}
                    placeholder="Auto-filled from #k=... link fragment"
                    className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-xs font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              )}

              {parsedPacket.mode === EncryptionMode.ReceiverKey && (
                <div className="space-y-3">
                  {unlockedPrivateKey ? (
                    <div className="flex items-center gap-2 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                      <KeyRound className="h-4 w-4" />
                      <span>Device ECDH private key is unlocked in browser memory.</span>
                    </div>
                  ) : hasDeviceVault ? (
                    <div className="space-y-2">
                      <label
                        htmlFor="decrypt-vault-pw"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                      >
                        Device Keypair Vault Password
                      </label>
                      <input
                        id="decrypt-vault-pw"
                        type="password"
                        value={vaultPassword}
                        onChange={(e) => setVaultPassword(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') void handleUnlockAndDecrypt();
                        }}
                        placeholder="Enter vault password to unwrap your private key..."
                        className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                    </div>
                  ) : (
                    <p className="text-xs text-amber-700 dark:text-amber-300">
                      No device keypair found in this browser. Open <strong>Vault & Keys</strong> to
                      generate or import your encrypted key backup.
                    </p>
                  )}
                </div>
              )}

              {decryptError && (
                <div
                  role="alert"
                  className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/40 px-4 py-3 text-xs font-medium text-rose-800 dark:text-rose-200 flex items-start gap-2.5"
                >
                  <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>{decryptError}</span>
                </div>
              )}

              <button
                type="button"
                onClick={handleUnlockAndDecrypt}
                disabled={decrypting}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-semibold transition-colors whitespace-nowrap"
              >
                <Unlock className="h-4 w-4" />
                <span>{decrypting ? 'Deriving Key & Decrypting...' : 'Decrypt Message'}</span>
              </button>
            </div>
          )}

          {decrypted && (
            <div className="rounded-xl border border-emerald-300 dark:border-emerald-800/70 bg-white dark:bg-slate-900 p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                  <ShieldCheck className="h-4 w-4" />
                  <span>Decrypted in Browser Only</span>
                </div>
                <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
                  <span className="inline-flex items-center gap-1 font-mono tabular-nums">
                    <Clock className="h-3.5 w-3.5" />
                    Auto-hides in {autoHideSeconds}s
                  </span>
                  <button
                    type="button"
                    onClick={() => setDecrypted(null)}
                    className="px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Hide Now
                  </button>
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 text-sm text-slate-900 dark:text-slate-100 whitespace-pre-wrap break-words leading-relaxed">
                {decrypted.message || '(No text body — file attachment only)'}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={handleCopyDecrypted}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-semibold whitespace-nowrap shrink-0"
                  >
                    {copiedMsg ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    <span>{copiedMsg ? 'Copied Plaintext' : 'Copy Message'}</span>
                  </button>

                  {decrypted.attachment && (
                    <button
                      type="button"
                      onClick={handleDownloadAttachment}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-blue-300 dark:border-blue-800 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300 text-xs font-semibold whitespace-nowrap shrink-0"
                    >
                      <Download className="h-3.5 w-3.5" />
                      <span>
                        Download {decrypted.attachment.name} (
                        {(decrypted.attachment.size / 1024).toFixed(1)} KB)
                      </span>
                    </button>
                  )}
                </div>

                <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  Signed timestamp: {new Date(decrypted.createdAt).toLocaleString()}
                </span>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

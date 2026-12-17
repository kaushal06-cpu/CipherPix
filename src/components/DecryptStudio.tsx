import { useCallback, useEffect, useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import {
  AlertTriangle,
  Check,
  ClipboardPaste,
  Clock,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCheck2,
  Film,
  Flame,
  Image as ImageIcon,
  KeyRound,
  Lock,
  Music,
  Paperclip,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  Upload,
  X,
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
import {
  STREAM_TO_DISK_THRESHOLD_BYTES,
  decryptLargeFile,
  formatByteSize,
  inferAttachmentMedia,
  type AttachmentMediaKind,
  type WritableStreamSink,
} from '../crypto/largeFileCodec';
import { csrfFetch, parseJsonSafe } from '../lib/firebase';
import {
  extractFragmentKeyFromHash,
  normalizeFragmentKeyInput,
  validateLinkFragmentKey,
} from '../lib/fragmentKey';
import { loadEncryptedVaultFromDevice } from '../lib/localVault';
import type { ContainerCarrierType, GeneratedPngResult } from './ComposeWizard';
import { CipherPixMark } from './CipherPixLogo';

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

interface DecryptedMediaPreview {
  url: string;
  kind: AttachmentMediaKind;
  name: string;
  mimeType: string;
  size: number;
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
  const [fragmentKey, setFragmentKey] = useState<string>(() => {
    if (initialFragmentKey) {
      const normalized = normalizeFragmentKeyInput(initialFragmentKey);
      if (normalized) return normalized;
    }
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.hash.slice(1));
      const key = params.get('k');
      if (key && key.trim()) return key.trim();
    }
    return '';
  });
  const [vaultPassword, setVaultPassword] = useState('');

  const [decrypting, setDecrypting] = useState(false);
  const decryptingRef = useRef(false);
  const decryptGenerationRef = useRef(0);
  const passphraseInputRef = useRef<HTMLInputElement | null>(null);
  const fragmentKeyInputRef = useRef<HTMLInputElement | null>(null);
  const vaultPasswordInputRef = useRef<HTMLInputElement | null>(null);
  const [decryptError, setDecryptError] = useState<string | null>(null);
  const [decrypted, setDecrypted] = useState<DecryptedEnvelope | null>(null);
  const [decryptedMediaPreview, setDecryptedMediaPreview] =
    useState<DecryptedMediaPreview | null>(null);
  const [copiedMsg, setCopiedMsg] = useState(false);
  const [autoHideSeconds, setAutoHideSeconds] = useState(60);

  const [selectedCpixFile, setSelectedCpixFile] = useState<File | null>(null);
  const [largeDecrypting, setLargeDecrypting] = useState(false);
  const [largeDecryptProgress, setLargeDecryptProgress] = useState<number | null>(null);
  const [largeDecryptError, setLargeDecryptError] = useState<string | null>(null);
  const [largeDecryptDoneName, setLargeDecryptDoneName] = useState<string | null>(null);

  const hasDeviceVault = Boolean(loadEncryptedVaultFromDevice());

  const clearDecryptedOutput = useCallback(() => {
    decryptGenerationRef.current += 1;
    setDecrypted(null);
    setDecryptedMediaPreview(null);
    setSelectedCpixFile(null);
    setLargeDecrypting(false);
    setLargeDecryptProgress(null);
    setLargeDecryptError(null);
    setLargeDecryptDoneName(null);
  }, []);

  useEffect(() => {
    if (!decryptedMediaPreview) return;
    return () => {
      URL.revokeObjectURL(decryptedMediaPreview.url);
    };
  }, [decryptedMediaPreview]);

  useEffect(() => {
    if (initialFragmentKey) {
      const normalized = normalizeFragmentKeyInput(initialFragmentKey);
      if (normalized) {
        setFragmentKey(normalized);
      }
    }
  }, [initialFragmentKey]);

  useEffect(() => {
    const syncKeyFromUrlHash = () => {
      const params = new URLSearchParams(window.location.hash.slice(1));
      const key = params.get('k') ?? extractFragmentKeyFromHash(window.location.hash);
      if (key && key.trim()) {
        setFragmentKey(key.trim());
      }
    };

    syncKeyFromUrlHash();
    window.addEventListener('hashchange', syncKeyFromUrlHash);
    window.addEventListener('popstate', syncKeyFromUrlHash);
    return () => {
      window.removeEventListener('hashchange', syncKeyFromUrlHash);
      window.removeEventListener('popstate', syncKeyFromUrlHash);
    };
  }, [activeDropId]);

  // Auto-hide countdown when decrypted plaintext or attachment is visible
  useEffect(() => {
    if (!decrypted) return;
    setAutoHideSeconds(60);
    const timer = window.setInterval(() => {
      if (largeDecrypting) return;
      setAutoHideSeconds((prev) => {
        if (prev <= 1) {
          clearDecryptedOutput();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [decrypted, largeDecrypting, clearDecryptedOutput]);

  const inspectImageBlob = useCallback(
    async (blob: Blob, previewUrl?: string) => {
      setParseError(null);
      setDecryptError(null);
      clearDecryptedOutput();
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
    },
    [clearDecryptedOutput],
  );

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
    clearDecryptedOutput();

    csrfFetch(`/api/drops/${encodeURIComponent(activeDropId)}`)
      .then(async (res) => {
        const { data } = await parseJsonSafe<{
          error?: string;
          drop?: DropMetadata & { encryptedImageBase64: string; attemptNonce?: string };
        }>(res);
        if (cancelled) return;
        if (!res.ok || !data?.drop) {
          setDropLoadError(
            data?.error || `Could not load encrypted drop (HTTP ${res.status}).`,
          );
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
  }, [activeDropId, inspectImageBlob, clearDecryptedOutput]);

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

  async function handlePasteUnlockInput(mode: EncryptionMode) {
    setDecryptError(null);
    if (typeof navigator === 'undefined' || !navigator.clipboard?.readText) {
      setDecryptError('Clipboard paste is unavailable here — focus the field and press Ctrl+V / Cmd+V.');
      return;
    }
    try {
      const clipboardText = await navigator.clipboard.readText();
      if (!clipboardText) {
        setDecryptError('Clipboard is empty.');
        return;
      }
      if (mode === EncryptionMode.LinkFragment) {
        const normalized = normalizeFragmentKeyInput(clipboardText);
        setFragmentKey(normalized || clipboardText.trim());
        fragmentKeyInputRef.current?.focus();
      } else if (mode === EncryptionMode.Passphrase) {
        setPassphrase(clipboardText);
        passphraseInputRef.current?.focus();
      } else {
        setVaultPassword(clipboardText);
        vaultPasswordInputRef.current?.focus();
      }
    } catch {
      setDecryptError('Clipboard permission denied — click the input and press Ctrl+V / Cmd+V.');
      if (mode === EncryptionMode.LinkFragment) fragmentKeyInputRef.current?.focus();
      else if (mode === EncryptionMode.Passphrase) passphraseInputRef.current?.focus();
      else vaultPasswordInputRef.current?.focus();
    }
  }

  function handleRemoveUnlockInput(mode: EncryptionMode) {
    setDecryptError(null);
    if (mode === EncryptionMode.LinkFragment) {
      setFragmentKey('');
      fragmentKeyInputRef.current?.focus();
    } else if (mode === EncryptionMode.Passphrase) {
      setPassphrase('');
      passphraseInputRef.current?.focus();
    } else {
      setVaultPassword('');
      vaultPasswordInputRef.current?.focus();
    }
  }

  async function handleUnlockAndDecrypt(providedFragmentKey: string = fragmentKey) {
    if (decryptingRef.current || !packetBytes || !parsedPacket) return;
    decryptingRef.current = true;
    setDecryptError(null);
    setDecrypting(true);

    try {
      let result: DecryptedEnvelope;
      if (parsedPacket.mode === EncryptionMode.Passphrase) {
        if (!passphrase) {
          setDecryptError('Enter the shared passphrase to decrypt.');
          return;
        }
        result = await decryptWithPassphrase(packetBytes, passphrase);
      } else if (parsedPacket.mode === EncryptionMode.LinkFragment) {
        const keyValidation = validateLinkFragmentKey(providedFragmentKey);
        if (!keyValidation.valid) {
          setDecryptError(keyValidation.error);
          return;
        }
        result = await decryptWithLinkFragment(packetBytes, keyValidation.normalizedKey);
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

      setSelectedCpixFile(null);
      setLargeDecryptError(null);
      setLargeDecryptDoneName(null);
      setLargeDecryptProgress(null);

      if (result.attachment) {
        const mediaInfo = inferAttachmentMedia(result.attachment.name, result.attachment.mimeType);
        const copy = new Uint8Array(result.attachment.data);
        const attBlob = new Blob([copy.buffer], { type: mediaInfo.mimeType });
        setDecryptedMediaPreview({
          url: URL.createObjectURL(attBlob),
          kind: mediaInfo.kind,
          name: result.attachment.name || 'attachment',
          mimeType: mediaInfo.mimeType,
          size: result.attachment.size,
        });
      } else {
        setDecryptedMediaPreview(null);
      }

      setDecrypted(result);
      setPassphrase('');
      setVaultPassword('');

      if (
        result.largeAttachment &&
        lastGeneratedPng?.largeAttachment?.encryptedBlob &&
        lastGeneratedPng.largeAttachment.name === result.largeAttachment.name &&
        lastGeneratedPng.largeAttachment.size === result.largeAttachment.size
      ) {
        const companionFile = new File(
          [lastGeneratedPng.largeAttachment.encryptedBlob],
          `${result.largeAttachment.name}.cpix`,
          { type: 'application/octet-stream' },
        );
        setSelectedCpixFile(companionFile);
        if (result.largeAttachment.size <= STREAM_TO_DISK_THRESHOLD_BYTES) {
          void decryptCompanionBlobToPreview(companionFile, result.largeAttachment, false);
        }
      }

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
      decryptingRef.current = false;
      setDecrypting(false);
    }
  }

  async function handleCopyDecrypted() {
    if (!decrypted) return;
    await navigator.clipboard.writeText(decrypted.message);
    setCopiedMsg(true);
    setTimeout(() => setCopiedMsg(false), 2000);
  }

  function handleDownloadPreviewMedia() {
    if (decryptedMediaPreview) {
      const a = document.createElement('a');
      a.href = decryptedMediaPreview.url;
      a.download = decryptedMediaPreview.name || 'attachment';
      document.body.appendChild(a);
      a.click();
      a.remove();
      return;
    }
    if (!decrypted?.attachment) return;
    const mediaInfo = inferAttachmentMedia(
      decrypted.attachment.name,
      decrypted.attachment.mimeType,
    );
    const copy = new Uint8Array(decrypted.attachment.data);
    const blob = new Blob([copy.buffer], { type: mediaInfo.mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = decrypted.attachment.name || 'attachment';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function decryptCompanionBlobToPreview(
    encryptedFile: Blob,
    manifest: NonNullable<DecryptedEnvelope['largeAttachment']>,
    triggerDownload: boolean,
  ) {
    const startGeneration = decryptGenerationRef.current;
    setLargeDecryptError(null);
    setLargeDecryptDoneName(null);
    setLargeDecrypting(true);
    setLargeDecryptProgress(0);

    try {
      let writable: WritableStreamSink | undefined;
      let savedFileName: string | undefined;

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
        manifest.size > STREAM_TO_DISK_THRESHOLD_BYTES &&
        typeof pickerFn === 'function'
      ) {
        try {
          const handle = await pickerFn({ suggestedName: manifest.name });
          savedFileName = handle.name;
          writable = await handle.createWritable();
        } catch (pickerErr) {
          if (pickerErr instanceof Error && pickerErr.name === 'AbortError') {
            setLargeDecrypting(false);
            setLargeDecryptProgress(null);
            return;
          }
        }
      }

      const out = await decryptLargeFile({
        encryptedFile,
        manifest,
        writable,
        onProgress: (p) => {
          if (startGeneration === decryptGenerationRef.current) {
            setLargeDecryptProgress(p.percent);
          }
        },
      });

      if (startGeneration !== decryptGenerationRef.current) {
        return;
      }

      if (out.decryptedBlob) {
        const mediaInfo = inferAttachmentMedia(manifest.name, manifest.mimeType);
        const typedBlob =
          out.decryptedBlob.type === mediaInfo.mimeType
            ? out.decryptedBlob
            : new Blob([out.decryptedBlob], { type: mediaInfo.mimeType });
        const previewUrl = URL.createObjectURL(typedBlob);
        setDecryptedMediaPreview({
          url: previewUrl,
          kind: mediaInfo.kind,
          name: manifest.name || 'decrypted-attachment',
          mimeType: mediaInfo.mimeType,
          size: manifest.size,
        });
        if (triggerDownload) {
          const a = document.createElement('a');
          a.href = previewUrl;
          a.download = manifest.name || 'decrypted-attachment';
          document.body.appendChild(a);
          a.click();
          a.remove();
        }
        setLargeDecryptDoneName(manifest.name);
      } else {
        setLargeDecryptDoneName(savedFileName || manifest.name);
      }
    } catch (err) {
      if (startGeneration === decryptGenerationRef.current) {
        setLargeDecryptError(
          err instanceof Error ? err.message : 'Failed to decrypt .cpix companion attachment.',
        );
      }
    } finally {
      if (startGeneration === decryptGenerationRef.current) {
        setLargeDecrypting(false);
      }
    }
  }

  async function handleDecryptLargeCompanion() {
    if (!decrypted?.largeAttachment || !selectedCpixFile) return;
    await decryptCompanionBlobToPreview(selectedCpixFile, decrypted.largeAttachment, true);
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
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[var(--cp-border)] pb-6">
        <div>
          <p className="text-xs font-mono text-blue-700 dark:text-blue-400 mb-2">
            Client-Side Verification &amp; Decryption
          </p>
          <h1 className="font-display text-2xl sm:text-4xl font-bold tracking-[-0.025em] text-[var(--cp-ink)]">
            Decrypt a CipherPix File
          </h1>
          <p className="mt-2 text-sm sm:text-[15px] text-[var(--cp-ink-muted)] max-w-2xl">
            Drop an encrypted PNG, WAV audio, or MP4/WebM video below — parsing and decryption run
            solely in your browser.
          </p>
        </div>

        {lastGeneratedPng && (
          <button
            type="button"
            onClick={handleLoadLastGenerated}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] whitespace-nowrap shrink-0 transition-colors duration-150"
          >
            <FileCheck2 className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <span>Load Last Generated {lastGeneratedPng.fileExtension.toUpperCase()}</span>
          </button>
        )}
      </div>

      {loadingDrop && (
        <div className="cp-surface rounded-xl p-8 text-center text-sm text-[var(--cp-ink-muted)]">
          Fetching encrypted media from drop storage...
        </div>
      )}

      {dropLoadError && (
        <div
          role="alert"
          className="rounded-xl border border-rose-300 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/40 p-5 flex items-start gap-3 text-sm text-rose-900 dark:text-rose-200"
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
        <div className="lg:col-span-5 space-y-5">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            className={`relative rounded-xl border p-6 text-center transition-colors duration-150 ${
              dragging
                ? 'border-blue-700 dark:border-blue-500 bg-blue-50/60 dark:bg-blue-950/30'
                : 'border-[var(--cp-border)] bg-[var(--cp-surface)]'
            }`}
          >
            {/* Subtle optical viewfinder corner ticks */}
            <span aria-hidden="true" className="pointer-events-none absolute top-2.5 left-2.5 w-3 h-3 border-t-2 border-l-2 border-[var(--cp-border-strong)]" />
            <span aria-hidden="true" className="pointer-events-none absolute top-2.5 right-2.5 w-3 h-3 border-t-2 border-r-2 border-[var(--cp-border-strong)]" />
            <span aria-hidden="true" className="pointer-events-none absolute bottom-2.5 left-2.5 w-3 h-3 border-b-2 border-l-2 border-[var(--cp-border-strong)]" />
            <span aria-hidden="true" className="pointer-events-none absolute bottom-2.5 right-2.5 w-3 h-3 border-b-2 border-r-2 border-[var(--cp-border-strong)]" />

            {imagePreviewUrl ? (
              <div className="space-y-4">
                {previewMediaType === 'audio' ? (
                  <div className="cp-well rounded-lg p-4">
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
                  <div className="h-44 flex items-center justify-center cp-well rounded-lg p-2 overflow-hidden">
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
                  className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] cursor-pointer transition-colors duration-150"
                >
                  <Upload className="h-3.5 w-3.5" />
                  <span>Choose Another File</span>
                </label>
              </div>
            ) : (
              <div className="py-9 space-y-4">
                <Upload className="h-7 w-7 mx-auto text-[var(--cp-ink-subtle)]" />
                <div className="space-y-1">
                  <p className="font-display text-base font-semibold text-[var(--cp-ink)]">
                    Drag &amp; drop an encrypted PNG, WAV, or Video
                  </p>
                  <p className="text-xs text-[var(--cp-ink-muted)]">
                    Supports PNG pixels/LSB, 16-bit WAV audio, and MP4/WebM containers
                  </p>
                </div>
                <label
                  htmlFor="decrypt-file-input"
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer transition-colors duration-150"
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
              className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 p-4 flex items-start gap-3 text-xs text-amber-950 dark:text-amber-200"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <p className="font-semibold">Packet Verification Failed</p>
                <p className="leading-relaxed">{parseError}</p>
              </div>
            </div>
          )}

          {parsedPacket && (
            <div className="cp-surface rounded-xl p-5 space-y-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700 dark:text-emerald-400 pb-2.5 border-b border-[var(--cp-border)]">
                <ShieldCheck className="h-4 w-4" />
                <span>Valid CipherPix Header &amp; CRC32 Verified</span>
              </div>
              <dl className="divide-y divide-[var(--cp-border)] text-xs">
                <div className="flex justify-between gap-2 py-2">
                  <dt className="text-[var(--cp-ink-muted)]">Encryption</dt>
                  <dd className="font-medium text-[var(--cp-ink)] text-right">{modeLabel}</dd>
                </div>
                <div className="flex justify-between gap-2 py-2">
                  <dt className="text-[var(--cp-ink-muted)]">Carrier</dt>
                  <dd className="font-mono text-[var(--cp-ink)]">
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
                <div className="flex justify-between gap-2 py-2">
                  <dt className="text-[var(--cp-ink-muted)]">Ciphertext Size</dt>
                  <dd className="font-mono tabular-nums text-[var(--cp-ink)]">
                    {parsedPacket.ciphertext.length.toLocaleString()} B
                  </dd>
                </div>
              </dl>

              {dropMeta && (
                <div className="pt-2.5 border-t border-[var(--cp-border)] flex items-center justify-between text-xs text-[var(--cp-ink-muted)]">
                  <span className="inline-flex items-center gap-1.5">
                    <Flame className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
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
            <div className="cp-surface rounded-xl p-10 text-center space-y-3">
              <div className="mx-auto w-fit">
                <CipherPixMark size={32} className="text-[var(--cp-ink-subtle)]" />
              </div>
              <p className="font-display text-base font-semibold text-[var(--cp-ink)]">
                Waiting for an encrypted media file
              </p>
              <p className="text-xs text-[var(--cp-ink-muted)] max-w-md mx-auto leading-relaxed">
                Upload a CipherPix PNG, WAV, or MP4/WebM file — or open a secure link — to inspect
                its cryptographic header and unlock its contents locally.
              </p>
            </div>
          )}

          {parsedPacket && !decrypted && (
            <div className="cp-surface rounded-xl p-6 sm:p-7 space-y-5">
              <div className="flex items-center gap-2.5 pb-3 border-b border-[var(--cp-border)]">
                <Lock className="h-4 w-4 text-blue-700 dark:text-blue-400" />
                <h2 className="font-display text-base font-semibold text-[var(--cp-ink)]">
                  Unlock Message in Browser
                </h2>
              </div>

              {parsedPacket.mode === EncryptionMode.Passphrase && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="decrypt-passphrase"
                      className="block text-xs font-semibold text-[var(--cp-ink-muted)]"
                    >
                      Enter Shared Passphrase
                    </label>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void handlePasteUnlockInput(EncryptionMode.Passphrase)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[var(--cp-border)] bg-[var(--cp-surface)] text-[11px] font-semibold text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] transition-colors duration-150"
                      >
                        <ClipboardPaste className="h-3 w-3" />
                        <span>Paste</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => handleRemoveUnlockInput(EncryptionMode.Passphrase)}
                        disabled={!passphrase}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[var(--cp-border)] bg-[var(--cp-surface)] text-[11px] font-semibold text-[var(--cp-ink-muted)] hover:text-rose-600 dark:hover:text-rose-400 hover:border-rose-300 dark:hover:border-rose-800 disabled:opacity-40 disabled:pointer-events-none transition-colors duration-150"
                      >
                        <X className="h-3 w-3" />
                        <span>Remove</span>
                      </button>
                    </div>
                  </div>
                  <div className="relative">
                    <input
                      ref={passphraseInputRef}
                      id="decrypt-passphrase"
                      type={showPassphrase ? 'text' : 'password'}
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') void handleUnlockAndDecrypt();
                      }}
                      placeholder="Passphrase provided by sender..."
                      className="w-full rounded-lg cp-well pl-4 pr-11 py-2.5 text-sm text-[var(--cp-ink)]"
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
                </div>
              )}

              {parsedPacket.mode === EncryptionMode.LinkFragment && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="decrypt-fragment-key"
                      className="block text-xs font-semibold text-[var(--cp-ink-muted)]"
                    >
                      URL Fragment Key (<code className="font-mono text-[var(--cp-ink)]">#k=...</code>)
                    </label>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void handlePasteUnlockInput(EncryptionMode.LinkFragment)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[var(--cp-border)] bg-[var(--cp-surface)] text-[11px] font-semibold text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] transition-colors duration-150"
                      >
                        <ClipboardPaste className="h-3 w-3" />
                        <span>Paste</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => handleRemoveUnlockInput(EncryptionMode.LinkFragment)}
                        disabled={!fragmentKey}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[var(--cp-border)] bg-[var(--cp-surface)] text-[11px] font-semibold text-[var(--cp-ink-muted)] hover:text-rose-600 dark:hover:text-rose-400 hover:border-rose-300 dark:hover:border-rose-800 disabled:opacity-40 disabled:pointer-events-none transition-colors duration-150"
                      >
                        <X className="h-3 w-3" />
                        <span>Remove</span>
                      </button>
                    </div>
                  </div>
                  <input
                    ref={fragmentKeyInputRef}
                    id="decrypt-fragment-key"
                    type="text"
                    value={fragmentKey}
                    onChange={(e) => setFragmentKey(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handleUnlockAndDecrypt(fragmentKey);
                    }}
                    placeholder="Auto-filled from #k=... link fragment"
                    className="w-full rounded-lg cp-well px-3.5 py-2.5 text-xs font-mono text-[var(--cp-ink)]"
                  />
                </div>
              )}

              {parsedPacket.mode === EncryptionMode.ReceiverKey && (
                <div className="space-y-3">
                  {unlockedPrivateKey ? (
                    <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                      <KeyRound className="h-4 w-4" />
                      <span>Device ECDH private key is unlocked in browser memory.</span>
                    </div>
                  ) : hasDeviceVault ? (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <label
                          htmlFor="decrypt-vault-pw"
                          className="block text-xs font-semibold text-[var(--cp-ink-muted)]"
                        >
                          Device Keypair Vault Password
                        </label>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => void handlePasteUnlockInput(EncryptionMode.ReceiverKey)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[var(--cp-border)] bg-[var(--cp-surface)] text-[11px] font-semibold text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] transition-colors duration-150"
                          >
                            <ClipboardPaste className="h-3 w-3" />
                            <span>Paste</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => handleRemoveUnlockInput(EncryptionMode.ReceiverKey)}
                            disabled={!vaultPassword}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[var(--cp-border)] bg-[var(--cp-surface)] text-[11px] font-semibold text-[var(--cp-ink-muted)] hover:text-rose-600 dark:hover:text-rose-400 hover:border-rose-300 dark:hover:border-rose-800 disabled:opacity-40 disabled:pointer-events-none transition-colors duration-150"
                          >
                            <X className="h-3 w-3" />
                            <span>Remove</span>
                          </button>
                        </div>
                      </div>
                      <input
                        ref={vaultPasswordInputRef}
                        id="decrypt-vault-pw"
                        type="password"
                        value={vaultPassword}
                        onChange={(e) => setVaultPassword(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') void handleUnlockAndDecrypt();
                        }}
                        placeholder="Enter vault password to unwrap your private key..."
                        className="w-full rounded-lg cp-well px-3.5 py-2.5 text-sm text-[var(--cp-ink)]"
                      />
                    </div>
                  ) : (
                    <p className="text-xs text-amber-700 dark:text-amber-300">
                      No device keypair found in this browser. Open <strong>Vault &amp; Keys</strong> to
                      generate or import your encrypted key backup.
                    </p>
                  )}
                </div>
              )}

              {decryptError && (
                <div
                  role="alert"
                  className="rounded-lg border border-rose-300 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/40 px-4 py-3 text-xs font-medium text-rose-900 dark:text-rose-200 flex items-start gap-2.5"
                >
                  <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>{decryptError}</span>
                </div>
              )}

              <button
                type="button"
                onClick={() => void handleUnlockAndDecrypt(fragmentKey)}
                disabled={decrypting}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-blue-700 hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-semibold transition-colors duration-150 whitespace-nowrap"
              >
                <Unlock className="h-4 w-4" />
                <span>{decrypting ? 'Deriving Key & Decrypting...' : 'Decrypt Message'}</span>
              </button>
            </div>
          )}

          {decrypted && (
            <div className="cp-surface rounded-xl border-emerald-500/60 dark:border-emerald-700/70 p-6 sm:p-7 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--cp-border)] pb-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                  <ShieldCheck className="h-4 w-4" />
                  <span>Decrypted in Browser Only</span>
                </div>
                <div className="flex items-center gap-3 text-xs text-[var(--cp-ink-muted)]">
                  <span className="inline-flex items-center gap-1.5 font-mono tabular-nums">
                    <Clock className="h-3.5 w-3.5" />
                    Auto-hides in {autoHideSeconds}s
                  </span>
                  <button
                    type="button"
                    onClick={clearDecryptedOutput}
                    className="px-3 py-1.5 rounded-lg border border-[var(--cp-border)] font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] transition-colors duration-150"
                  >
                    Hide Now
                  </button>
                </div>
              </div>

              {(decrypted.message.trim().length > 0 ||
                (!decryptedMediaPreview && !decrypted.attachment && !decrypted.largeAttachment)) && (
                <div className="cp-well rounded-lg p-4 text-sm sm:text-[15px] text-[var(--cp-ink)] whitespace-pre-wrap break-words leading-relaxed">
                  {decrypted.message || '(Empty message)'}
                </div>
              )}

              {decryptedMediaPreview && (
                <div
                  data-testid="decrypted-attachment-preview"
                  className="rounded-xl border border-[var(--cp-border)] bg-[var(--cp-well)] p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2 font-semibold text-[var(--cp-ink)] min-w-0">
                      {decryptedMediaPreview.kind === 'video' ? (
                        <Film className="h-4 w-4 text-blue-700 dark:text-blue-400 shrink-0" />
                      ) : decryptedMediaPreview.kind === 'audio' ? (
                        <Music className="h-4 w-4 text-blue-700 dark:text-blue-400 shrink-0" />
                      ) : decryptedMediaPreview.kind === 'image' ? (
                        <ImageIcon className="h-4 w-4 text-blue-700 dark:text-blue-400 shrink-0" />
                      ) : (
                        <Paperclip className="h-4 w-4 text-blue-700 dark:text-blue-400 shrink-0" />
                      )}
                      <span className="truncate">{decryptedMediaPreview.name}</span>
                    </div>
                    <span className="font-mono tabular-nums text-[var(--cp-ink-muted)] shrink-0">
                      {decryptedMediaPreview.mimeType} · {formatByteSize(decryptedMediaPreview.size)}
                    </span>
                  </div>

                  {decryptedMediaPreview.kind === 'video' && (
                    <div className="rounded-lg bg-black overflow-hidden">
                      <video
                        controls
                        playsInline
                        src={decryptedMediaPreview.url}
                        aria-label={`Decrypted video attachment: ${decryptedMediaPreview.name}`}
                        className="w-full max-h-80"
                      />
                    </div>
                  )}

                  {decryptedMediaPreview.kind === 'audio' && (
                    <div className="rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] p-3">
                      <audio
                        controls
                        src={decryptedMediaPreview.url}
                        aria-label={`Decrypted audio attachment: ${decryptedMediaPreview.name}`}
                        className="w-full"
                      />
                    </div>
                  )}

                  {decryptedMediaPreview.kind === 'image' && (
                    <div className="rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] p-2 flex items-center justify-center max-h-80 overflow-hidden">
                      <img
                        src={decryptedMediaPreview.url}
                        alt={`Decrypted image attachment: ${decryptedMediaPreview.name}`}
                        className="max-h-72 max-w-full object-contain rounded"
                      />
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={handleDownloadPreviewMedia}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-blue-300 dark:border-blue-800 bg-blue-50 dark:bg-blue-950/40 text-blue-800 dark:text-blue-300 text-xs font-semibold whitespace-nowrap shrink-0 hover:bg-blue-100 dark:hover:bg-blue-950/60 transition-colors duration-150"
                    >
                      <Download className="h-3.5 w-3.5" />
                      <span>
                        Download {decryptedMediaPreview.name} (
                        {formatByteSize(decryptedMediaPreview.size)})
                      </span>
                    </button>
                  </div>
                </div>
              )}

              {decrypted.largeAttachment && !decryptedMediaPreview && (
                <div className="pt-4 border-t border-[var(--cp-border)] space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-[var(--cp-ink)]">
                      Large Encrypted Attachment: {decrypted.largeAttachment.name}
                    </span>
                    <span className="font-mono tabular-nums text-[var(--cp-ink-muted)]">
                      {formatByteSize(decrypted.largeAttachment.size)} ·{' '}
                      {decrypted.largeAttachment.totalChunks.toLocaleString()} chunks
                    </span>
                  </div>

                  {largeDecrypting ? (
                    <p className="text-xs font-medium text-blue-700 dark:text-blue-400">
                      Decrypting &amp; verifying attached media ({largeDecryptProgress ?? 0}%)...
                    </p>
                  ) : (
                    <div className="flex flex-wrap items-center gap-3">
                      <label
                        htmlFor="decrypt-large-cpix"
                        className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-well)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] cursor-pointer whitespace-nowrap shrink-0"
                      >
                        <Upload className="h-3.5 w-3.5" />
                        <span>
                          {selectedCpixFile
                            ? selectedCpixFile.name
                            : 'Select Encrypted .cpix File'}
                        </span>
                      </label>
                      <input
                        id="decrypt-large-cpix"
                        type="file"
                        accept=".cpix,application/octet-stream"
                        onChange={(e) => {
                          setSelectedCpixFile(e.target.files?.[0] ?? null);
                          setLargeDecryptError(null);
                          setLargeDecryptDoneName(null);
                        }}
                        className="sr-only"
                      />

                      {selectedCpixFile && (
                        <button
                          type="button"
                          onClick={() => void handleDecryptLargeCompanion()}
                          disabled={largeDecrypting}
                          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 text-white text-xs font-semibold whitespace-nowrap shrink-0"
                        >
                          <Download className="h-3.5 w-3.5" />
                          <span>Decrypt &amp; Preview Attachment</span>
                        </button>
                      )}
                    </div>
                  )}

                  {largeDecryptDoneName && (
                    <p className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
                      Authenticated &amp; saved decrypted file: {largeDecryptDoneName}
                    </p>
                  )}

                  {largeDecryptError && (
                    <p className="text-xs text-rose-700 dark:text-rose-400">
                      {largeDecryptError}
                    </p>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  {decrypted.message.trim().length > 0 && (
                    <button
                      type="button"
                      onClick={handleCopyDecrypted}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--cp-ink)] text-[var(--cp-bg)] text-xs font-semibold whitespace-nowrap shrink-0 hover:opacity-90 transition-opacity duration-150"
                    >
                      {copiedMsg ? (
                        <Check className="h-3.5 w-3.5" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      <span>{copiedMsg ? 'Copied Plaintext' : 'Copy Message'}</span>
                    </button>
                  )}
                </div>

                <span className="text-xs font-mono tabular-nums text-[var(--cp-ink-subtle)]">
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

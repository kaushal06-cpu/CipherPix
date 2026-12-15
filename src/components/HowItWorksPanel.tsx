import { AlertTriangle, CheckCircle2, Lock, Server, Shield, XCircle } from 'lucide-react';

export function HowItWorksPanel() {
  const packetFields = [
    { name: 'Magic', size: '4 B ("CPIX")', desc: 'Identifies container format' },
    { name: 'Version', size: '1 B (v1)', desc: 'Protocol version' },
    { name: 'Mode & Flags', size: '2 B', desc: 'Passphrase / ECDH / Link + attachment hint' },
    { name: 'Salt / Ephemeral Pub', size: '0–65 B', desc: 'PBKDF2 salt or sender ECDH P-256 point' },
    { name: 'Random IV', size: '12 B', desc: 'Unique AES-GCM nonce per message' },
    { name: 'Ciphertext', size: 'Variable', desc: 'Encrypted message + optional file bytes' },
      { name: 'Auth Tag', size: '16 B', desc: 'AES-GCM cryptographic authentication & wrong-key tag' },
    { name: 'Checksum', size: '4 B', desc: 'CRC32 accidental corruption check (not cryptographic auth)' },
  ];

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-5">
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
          How CipherPix Works & Threat Model
        </h1>
        <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
          Security comes from real browser cryptography — PNG images, WAV audio, and MP4/WebM videos
          are strictly lossless transport containers.
        </p>
      </div>

      {/* 4-Step Cryptographic Pipeline */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {[
          {
            step: '01. Browser Encryption',
            detail:
              'Web Crypto API derives a 256-bit key (PBKDF2-SHA256 at 600,000 iterations or ECDH P-256 + HKDF) and encrypts your message + attachment with AES-256-GCM, a fresh 12-byte IV, and the packet header bound as AAD.',
          },
          {
            step: '02. Binary Packet',
            detail:
              'Ciphertext, 16-byte AES-GCM authentication tag (cryptographic integrity over payload + header AAD), salt/ephemeral key, and 4-byte CRC32 (fast corruption check) are packed into a CPIX header.',
          },
          {
            step: '03. Lossless Media Packing',
            detail:
              'ChaCha20-whitens the packet with a 16-byte random nonce and embeds it into lossless PNG pixels (noise or Adaptive Edge LSB), 16-bit PCM WAV audio samples (direct or 1–2 bit LSB), or MP4 uuid / WebM EBML Void boxes.',
          },
          {
            step: '04. Zero-Knowledge Delivery',
            detail:
              'Share the PNG, WAV, or Video as an uncompressed file, deliver to a receiver inbox, or generate a one-time URL where the decryption key lives only in #fragment.',
          },
        ].map((card) => (
          <div
            key={card.step}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-2"
          >
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{card.step}</h2>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              {card.detail}
            </p>
          </div>
        ))}
      </div>

      {/* Binary Packet Structure */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-blue-600" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Binary Packet Specification
          </h2>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
          {packetFields.map((f) => (
            <div
              key={f.name}
              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 space-y-1"
            >
              <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">{f.name}</p>
              <p className="text-[11px] font-mono text-blue-600 dark:text-blue-400">{f.size}</p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
                {f.desc}
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Threat Model */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
          <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-400">
            <Shield className="h-4 w-4" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              What CipherPix Protects Against
            </h2>
          </div>
          <ul className="space-y-2.5 text-xs text-slate-600 dark:text-slate-300">
            {[
              'Server compromise or database leak: PostgreSQL only ever stores public keys, ciphertext PNG blobs, expiry dates, and read counters.',
              'Network eavesdropping or CDN inspection: AES-256-GCM ciphertext is computed client-side, and link keys stay inside URL #fragments (never sent in HTTP requests).',
              'Tampering & wrong-key guessing: The 128-bit AES-GCM authentication tag provides cryptographic authenticity for payloads, while CRC32 flags accidental corruption or recompression.',
              'Offline brute-force on passphrases: 600,000 PBKDF2-HMAC-SHA256 iterations with a unique 128-bit random salt per message.',
            ].map((item) => (
              <li key={item} className="flex items-start gap-2.5">
                <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0 mt-0.5" />
                <span className="leading-relaxed">{item}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
          <div className="flex items-center gap-2 text-rose-600 dark:text-rose-400">
            <AlertTriangle className="h-4 w-4" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              What CipherPix Does NOT Protect Against
            </h2>
          </div>
          <ul className="space-y-2.5 text-xs text-slate-600 dark:text-slate-300">
            {[
              'Compromised sender or receiver devices (malware, keyloggers, malicious browser extensions, or shoulder-surfing after decryption).',
              'Social-app lossy recompression: sending via WhatsApp/Instagram as a standard "Photo" strips LSB and pixel data — always send as a File/Document or Link.',
              'Traffic analysis metadata: server audit logs still observe timestamps, drop IDs, and sender/recipient user IDs for inbox delivery.',
              'Statistical steganalysis: adaptive edge embedding and statistical Pairs-of-Values analysis help keep smooth regions undisturbed, but LSB embedding is not automatically immune to dedicated forensic steganalysis.',
            ].map((item) => (
              <li key={item} className="flex items-start gap-2.5">
                <XCircle className="h-4 w-4 text-rose-500 shrink-0 mt-0.5" />
                <span className="leading-relaxed">{item}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Deployment & Architecture Notes */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-3">
        <div className="flex items-center gap-2">
          <Server className="h-4 w-4 text-slate-600 dark:text-slate-300" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Production Architecture & Self-Hosting
          </h2>
        </div>
        <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
          CipherPix runs on Node.js + Express with Drizzle ORM connected to Cloud SQL (PostgreSQL)
          and Firebase Auth for verified identities. Configure <code className="font-mono">.env</code>{' '}
          variables from <code className="font-mono">.env.example</code> (including optional
          S3-compatible object storage and zero-content notification webhooks), build with{' '}
          <code className="font-mono">npm run build</code>, and serve via{' '}
          <code className="font-mono">npm start</code>.
        </p>
      </div>
    </div>
  );
}

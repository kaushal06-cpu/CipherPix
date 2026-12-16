import { AlertTriangle, CheckCircle2, Lock, Server, Shield, XCircle } from 'lucide-react';

export function HowItWorksPanel() {
  const packetFields = [
    { name: 'Magic', size: '4 B', code: '"CPIX"', span: 'col-span-2 lg:col-span-1', desc: 'Identifies container format' },
    { name: 'Version', size: '1 B', code: '0x01', span: 'col-span-2 lg:col-span-1', desc: 'Protocol revision' },
    { name: 'Flags', size: '2 B', code: 'Mode', span: 'col-span-2 lg:col-span-1', desc: 'Key mode + payload hint' },
    { name: 'Salt / Pub', size: '0–65 B', code: 'KDF', span: 'col-span-2 lg:col-span-1', desc: 'PBKDF2 salt or ECDH P-256' },
    { name: 'Nonce', size: '12 B', code: 'IV', span: 'col-span-2 lg:col-span-1', desc: 'Unique AES-GCM nonce' },
    { name: 'Ciphertext', size: 'Variable', code: 'AES-GCM', span: 'col-span-4 lg:col-span-1', desc: 'Encrypted payload + attachment' },
    { name: 'Auth Tag', size: '16 B', code: 'MAC', span: 'col-span-2 lg:col-span-1', desc: '128-bit integrity tag' },
    { name: 'Checksum', size: '4 B', code: 'CRC32', span: 'col-span-2 lg:col-span-1', desc: 'Transport corruption check' },
  ];

  return (
    <div className="space-y-8">
      <div className="border-b border-[var(--cp-border)] pb-6">
        <p className="text-xs font-mono text-blue-700 dark:text-blue-400 mb-2">
          Architecture &amp; Cryptographic Specification
        </p>
        <h1 className="font-display text-2xl sm:text-4xl font-bold tracking-[-0.025em] text-[var(--cp-ink)]">
          How CipherPix Works &amp; Threat Model
        </h1>
        <p className="mt-2 text-sm sm:text-[15px] text-[var(--cp-ink-muted)] max-w-3xl leading-relaxed">
          Security comes from real browser cryptography — PNG images, WAV audio, and MP4/WebM videos
          are strictly lossless transport containers.
        </p>
      </div>

      {/* 4-Step Cryptographic Pipeline — single unified hairline surface with dividers */}
      <section className="cp-surface rounded-xl overflow-hidden">
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-[var(--cp-border)]">
          {[
            {
              num: '01',
              title: 'Browser Encryption',
              meta: 'Web Crypto API · AES-256-GCM',
              detail:
                'Derives a 256-bit key (PBKDF2-SHA256 at 600,000 iterations or ECDH P-256 + HKDF) and encrypts your message + attachment with a fresh 12-byte IV and header AAD.',
            },
            {
              num: '02',
              title: 'Binary Packet',
              meta: 'CPIX v1 · 128-bit GCM Tag',
              detail:
                'Ciphertext, 16-byte AES-GCM authentication tag (cryptographic integrity over payload + header AAD), salt/ephemeral key, and 4-byte CRC32 are packed into a CPIX header.',
            },
            {
              num: '03',
              title: 'Lossless Media Packing',
              meta: 'Whitened Formatting Carrier',
              detail:
                'Applies non-secret HChaCha20/ChaCha20 carrier whitening to mask magic bytes, then packs into lossless PNG pixels (noise or Adaptive Edge LSB), 16-bit PCM WAV samples, or MP4 uuid / WebM Void boxes.',
            },
            {
              num: '04',
              title: 'Zero-Knowledge Delivery',
              meta: 'Client #Fragment · Ephemeral',
              detail:
                'Share the PNG, WAV, or Video as an uncompressed file, deliver to a receiver inbox, or generate a one-time URL where the decryption key lives only in #fragment.',
            },
          ].map((stage) => (
            <div key={stage.num} className="p-6 space-y-3">
              <div className="flex items-baseline justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-blue-700 dark:text-blue-400 tabular-nums">
                  {stage.num}
                </span>
                <span className="font-mono text-[11px] text-[var(--cp-ink-subtle)] truncate">
                  {stage.meta}
                </span>
              </div>
              <h2 className="font-display text-base font-semibold tracking-tight text-[var(--cp-ink)]">
                {stage.title}
              </h2>
              <p className="text-xs leading-relaxed text-[var(--cp-ink-muted)]">
                {stage.detail}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Binary Packet Schematic */}
      <section className="cp-surface rounded-xl p-6 sm:p-7 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-4 border-b border-[var(--cp-border)]">
          <div className="flex items-center gap-2.5">
            <Lock className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="font-display text-base font-semibold text-[var(--cp-ink)]">
              Binary Packet Specification
            </h2>
          </div>
          <span className="text-xs font-mono text-[var(--cp-ink-subtle)]">
            Big-endian frame · AAD-bound header · Non-secret carrier formatting mask
          </span>
        </div>

        <div className="grid grid-cols-4 lg:grid-cols-8 border border-[var(--cp-border)] rounded-lg overflow-hidden divide-x divide-y lg:divide-y-0 divide-[var(--cp-border)] bg-[var(--cp-well)]">
          {packetFields.map((f) => (
            <div key={f.name} className={`${f.span} p-3.5 space-y-1.5`}>
              <div className="flex items-center justify-between gap-1">
                <span className="text-xs font-semibold text-[var(--cp-ink)]">{f.name}</span>
                <span className="text-[10px] font-mono text-[var(--cp-ink-subtle)]">{f.code}</span>
              </div>
              <p className="text-xs font-mono font-semibold text-blue-700 dark:text-blue-400 tabular-nums">
                {f.size}
              </p>
              <p className="text-[11px] text-[var(--cp-ink-muted)] leading-snug">
                {f.desc}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Threat Model */}
      <section className="cp-surface rounded-xl overflow-hidden">
        <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[var(--cp-border)]">
          <div className="p-6 sm:p-7 space-y-4">
            <div className="flex items-center gap-2.5 text-emerald-700 dark:text-emerald-400">
              <Shield className="h-4 w-4" />
              <h2 className="font-display text-base font-semibold text-[var(--cp-ink)]">
                What CipherPix Protects Against
              </h2>
            </div>
            <ul className="space-y-3 text-xs text-[var(--cp-ink-muted)]">
              {[
                'Server compromise or database leak: storage only ever holds public keys, ciphertext media blobs, expiry dates, and read counters.',
                'Network eavesdropping or CDN inspection: AES-256-GCM ciphertext is computed client-side, and link keys stay inside URL #fragments (never sent in HTTP requests).',
                'Tampering & wrong-key guessing: the 128-bit AES-GCM authentication tag enforces cryptographic authenticity, while CRC32 flags accidental corruption or recompression.',
                'Offline brute-force on passphrases: 600,000 PBKDF2-HMAC-SHA256 iterations with a unique 128-bit random salt per message.',
              ].map((item) => (
                <li key={item} className="flex items-start gap-2.5">
                  <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                  <span className="leading-relaxed">{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="p-6 sm:p-7 space-y-4">
            <div className="flex items-center gap-2.5 text-rose-600 dark:text-rose-400">
              <AlertTriangle className="h-4 w-4" />
              <h2 className="font-display text-base font-semibold text-[var(--cp-ink)]">
                What CipherPix Does NOT Protect Against
              </h2>
            </div>
            <ul className="space-y-3 text-xs text-[var(--cp-ink-muted)]">
              {[
                'Compromised sender or receiver devices (malware, keyloggers, malicious browser extensions, or shoulder-surfing after decryption).',
                'Social-app lossy recompression: sending via WhatsApp/Instagram as a standard "Photo" strips LSB and pixel data — always send as a File/Document or Link.',
                'Traffic analysis metadata: server audit logs still observe timestamps, drop IDs, and sender/recipient user IDs for inbox delivery.',
                'Statistical steganalysis: adaptive edge embedding and Pairs-of-Values analysis help keep smooth regions undisturbed, but LSB embedding is not immune to dedicated forensic steganalysis.',
              ].map((item) => (
                <li key={item} className="flex items-start gap-2.5">
                  <XCircle className="h-4 w-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
                  <span className="leading-relaxed">{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>

      {/* Deployment & Architecture Notes */}
      <section className="cp-surface rounded-xl p-6 sm:p-7 space-y-2.5">
        <div className="flex items-center gap-2.5">
          <Server className="h-4 w-4 text-[var(--cp-ink-muted)]" />
          <h2 className="font-display text-base font-semibold text-[var(--cp-ink)]">
            Architecture &amp; Self-Hosting
          </h2>
        </div>
        <p className="text-xs leading-relaxed text-[var(--cp-ink-muted)] max-w-4xl">
          CipherPix runs on Node.js + Express with Drizzle ORM (PostgreSQL required in production;
          in-memory fallback in local dev only), S3-compatible object storage for encrypted media
          containers, and Firebase Auth for verified identities. Configure{' '}
          <code className="font-mono text-[var(--cp-ink)]">.env</code> variables from{' '}
          <code className="font-mono text-[var(--cp-ink)]">.env.example</code>, build with{' '}
          <code className="font-mono text-[var(--cp-ink)]">npm run build</code>, and serve via{' '}
          <code className="font-mono text-[var(--cp-ink)]">npm start</code>.
        </p>
      </section>
    </div>
  );
}

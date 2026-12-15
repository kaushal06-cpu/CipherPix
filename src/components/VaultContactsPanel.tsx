import { useState, type ChangeEvent } from 'react';
import {
  CheckCircle2,
  Download,
  KeyRound,
  Lock,
  Plus,
  QrCode,
  ShieldCheck,
  Trash2,
  Unlock,
  Upload,
  UserPlus,
} from 'lucide-react';
import {
  computeKeyFingerprint,
  generateIdentityKeyPair,
  unwrapPrivateKeyWithPassword,
  wrapPrivateKeyWithPassword,
  type EncryptedPrivateKeyBackup,
} from '../crypto/cipher';
import { authFetch, setTotpSessionToken } from '../lib/firebase';
import {
  loadEncryptedVaultFromDevice,
  saveEncryptedVaultToDevice,
  type LocalContact,
} from '../lib/localVault';
import type { ServerContact } from './ComposeWizard';
import { QrCodeCanvas } from './QrCodeCanvas';

export interface ServerUserProfile {
  id: number;
  uid: string;
  email: string;
  username: string;
  displayName: string | null;
  emailVerified: boolean;
  publicKeySpki: string | null;
  keyFingerprint: string | null;
  totpEnabled: boolean;
  notifyOnReceive: boolean;
}

interface VaultContactsPanelProps {
  isAuthenticated: boolean;
  userProfile: ServerUserProfile | null;
  unlockedPrivateKey: CryptoKey | null;
  serverContacts: ServerContact[];
  localContacts: LocalContact[];
  onVaultUpdated: (backup: EncryptedPrivateKeyBackup, unlockedKey: CryptoKey | null) => void;
  onUnlockPrivateKey: (key: CryptoKey) => void;
  onLockPrivateKey: () => void;
  onProfileUpdated: (profile: ServerUserProfile) => void;
  onRefreshServerData: () => void;
  onLocalContactsUpdated: (contacts: LocalContact[]) => void;
  onSignIn: () => void;
}

export function VaultContactsPanel({
  isAuthenticated,
  userProfile,
  unlockedPrivateKey,
  serverContacts,
  localContacts,
  onVaultUpdated,
  onUnlockPrivateKey,
  onLockPrivateKey,
  onProfileUpdated,
  onRefreshServerData,
  onLocalContactsUpdated,
  onSignIn,
}: VaultContactsPanelProps) {
  const [vault, setVault] = useState<EncryptedPrivateKeyBackup | null>(() =>
    loadEncryptedVaultFromDevice(),
  );
  const [newVaultPassword, setNewVaultPassword] = useState('');
  const [unlockPassword, setUnlockPassword] = useState('');
  const [vaultBusy, setVaultBusy] = useState(false);
  const [vaultMsg, setVaultMsg] = useState<string | null>(null);
  const [vaultErr, setVaultErr] = useState<string | null>(null);

  // Account & 2FA state
  const [usernameInput, setUsernameInput] = useState(userProfile?.username ?? '');
  const [notifyToggle, setNotifyToggle] = useState(userProfile?.notifyOnReceive ?? true);
  const [totpSetup, setTotpSetup] = useState<{ secret: string; otpauthUri: string } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [showDisable2fa, setShowDisable2fa] = useState(false);
  const [disableTotpCode, setDisableTotpCode] = useState('');
  const [accountMsg, setAccountMsg] = useState<string | null>(null);

  // Contacts state
  const [contactLabel, setContactLabel] = useState('');
  const [contactHandle, setContactHandle] = useState('');
  const [contactSpki, setContactSpki] = useState('');
  const [contactErr, setContactErr] = useState<string | null>(null);
  const [expandedQrId, setExpandedQrId] = useState<string | null>(null);

  async function handleGenerateKeypair() {
    setVaultErr(null);
    setVaultMsg(null);
    if (newVaultPassword.length < 8) {
      setVaultErr('Choose a vault password of at least 8 characters to encrypt your private key.');
      return;
    }
    setVaultBusy(true);
    try {
      const pair = await generateIdentityKeyPair();
      const wrapped = await wrapPrivateKeyWithPassword(
        pair.privateKey,
        pair.publicKeySpki,
        newVaultPassword,
      );
      saveEncryptedVaultToDevice(wrapped);
      setVault(wrapped);
      setNewVaultPassword('');
      onVaultUpdated(wrapped, pair.privateKey);

      if (isAuthenticated) {
        const res = await authFetch('/api/me/public-key', {
          method: 'POST',
          body: JSON.stringify({
            publicKeySpki: wrapped.publicKeySpki,
            keyFingerprint: wrapped.fingerprint,
          }),
        });
        if (res.ok) {
          onRefreshServerData();
        }
      }
      setVaultMsg('ECDH P-256 keypair generated and encrypted on this device.');
    } catch (err) {
      setVaultErr(err instanceof Error ? err.message : 'Key generation failed.');
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleUnlockVault() {
    if (!vault) return;
    setVaultErr(null);
    setVaultBusy(true);
    try {
      const { privateKey } = await unwrapPrivateKeyWithPassword(vault, unlockPassword);
      setUnlockPassword('');
      onUnlockPrivateKey(privateKey);
      setVaultMsg('Private key unlocked in browser memory.');
    } catch (err) {
      setVaultErr(err instanceof Error ? err.message : 'Incorrect vault password.');
    } finally {
      setVaultBusy(false);
    }
  }

  function handleExportBackup() {
    if (!vault) return;
    const blob = new Blob([JSON.stringify(vault, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cipherpix-key-backup-${vault.fingerprint.slice(0, 9).replace(/\s+/g, '')}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function handleImportBackup(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setVaultErr(null);
    setVaultMsg(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as EncryptedPrivateKeyBackup;
      if (parsed.version !== 1 || !parsed.wrappedKey || !parsed.publicKeySpki) {
        throw new Error('Invalid CipherPix backup file.');
      }
      saveEncryptedVaultToDevice(parsed);
      setVault(parsed);
      onVaultUpdated(parsed, null);
      if (isAuthenticated) {
        await authFetch('/api/me/public-key', {
          method: 'POST',
          body: JSON.stringify({
            publicKeySpki: parsed.publicKeySpki,
            keyFingerprint: parsed.fingerprint,
          }),
        });
        onRefreshServerData();
      }
      setVaultMsg('Encrypted keypair backup imported. Enter its vault password to unlock.');
    } catch (err) {
      setVaultErr(err instanceof Error ? err.message : 'Failed to import key backup.');
    }
  }

  async function handlePublishPublicKey() {
    if (!vault || !isAuthenticated) return;
    setVaultErr(null);
    const res = await authFetch('/api/me/public-key', {
      method: 'POST',
      body: JSON.stringify({
        publicKeySpki: vault.publicKeySpki,
        keyFingerprint: vault.fingerprint,
      }),
    });
    if (res.ok) {
      setVaultMsg('Public key published to your CipherPix account.');
      onRefreshServerData();
    } else {
      setVaultErr('Failed to publish public key.');
    }
  }

  async function handleSaveAccountSettings() {
    if (!isAuthenticated) return;
    setAccountMsg(null);
    const res = await authFetch('/api/me', {
      method: 'PATCH',
      body: JSON.stringify({
        username: usernameInput || undefined,
        notifyOnReceive: notifyToggle,
      }),
    });
    const data = (await res.json()) as { error?: string; user?: ServerUserProfile };
    if (res.ok && data.user) {
      onProfileUpdated(data.user);
      setAccountMsg('Account preferences updated.');
    } else {
      setAccountMsg(data.error || 'Could not update preferences.');
    }
  }

  async function handleStart2fa() {
    const res = await authFetch('/api/2fa/setup', { method: 'POST' });
    const data = (await res.json()) as { secret: string; otpauthUri: string };
    if (res.ok) {
      setTotpSetup(data);
    }
  }

  async function handleVerify2fa() {
    setAccountMsg(null);
    const res = await authFetch('/api/2fa/verify', {
      method: 'POST',
      body: JSON.stringify({ code: totpCode }),
    });
    const data = (await res.json()) as {
      error?: string;
      totpEnabled?: boolean;
      totpSessionToken?: string;
    };
    if (res.ok && data.totpEnabled) {
      if (data.totpSessionToken) {
        setTotpSessionToken(data.totpSessionToken);
      }
      setTotpSetup(null);
      setTotpCode('');
      setAccountMsg('Two-factor authentication enabled.');
      onRefreshServerData();
    } else {
      setAccountMsg(data.error || 'Invalid 6-digit code.');
    }
  }

  async function handleDisable2fa() {
    setAccountMsg(null);
    if (!/^\d{6}$/.test(disableTotpCode.trim())) {
      setAccountMsg('Enter your current 6-digit authenticator code to disable 2FA.');
      return;
    }
    const res = await authFetch('/api/2fa/disable', {
      method: 'POST',
      body: JSON.stringify({ code: disableTotpCode.trim() }),
    });
    const data = (await res.json()) as { error?: string; totpEnabled?: boolean };
    if (res.ok && data.totpEnabled === false) {
      setTotpSessionToken(null);
      setShowDisable2fa(false);
      setDisableTotpCode('');
      setAccountMsg('Two-factor authentication disabled.');
      onRefreshServerData();
    } else {
      setAccountMsg(data.error || 'Could not disable 2FA.');
    }
  }

  async function handleAddContact() {
    setContactErr(null);
    if (!contactLabel.trim() || !contactHandle.trim() || !contactSpki.trim()) {
      setContactErr('Provide a name, handle/email, and Base64 SPKI public key.');
      return;
    }

    let fingerprint: string;
    try {
      fingerprint = await computeKeyFingerprint(contactSpki.trim());
    } catch {
      setContactErr('Invalid Base64 public key.');
      return;
    }

    if (isAuthenticated) {
      const res = await authFetch('/api/contacts', {
        method: 'POST',
        body: JSON.stringify({
          label: contactLabel.trim(),
          handleOrEmail: contactHandle.trim(),
          publicKeySpki: contactSpki.trim(),
          keyFingerprint: fingerprint,
        }),
      });
      if (res.ok) {
        setContactLabel('');
        setContactHandle('');
        setContactSpki('');
        onRefreshServerData();
      } else {
        setContactErr('Failed to save contact.');
      }
    } else {
      const next: LocalContact[] = [
        {
          id: `loc-${Date.now()}`,
          label: contactLabel.trim(),
          handleOrEmail: contactHandle.trim(),
          publicKeySpki: contactSpki.trim(),
          keyFingerprint: fingerprint,
          verified: false,
          createdAt: new Date().toISOString(),
        },
        ...localContacts,
      ];
      onLocalContactsUpdated(next);
      setContactLabel('');
      setContactHandle('');
      setContactSpki('');
    }
  }

  async function handleToggleVerifyServerContact(id: number, nextState: boolean) {
    const res = await authFetch(`/api/contacts/${id}/verify`, {
      method: 'PATCH',
      body: JSON.stringify({ verified: nextState }),
    });
    if (res.ok) onRefreshServerData();
  }

  async function handleDeleteServerContact(id: number) {
    const res = await authFetch(`/api/contacts/${id}`, { method: 'DELETE' });
    if (res.ok) onRefreshServerData();
  }

  function handleToggleVerifyLocalContact(id: string) {
    const next = localContacts.map((c) => (c.id === id ? { ...c, verified: !c.verified } : c));
    onLocalContactsUpdated(next);
  }

  function handleDeleteLocalContact(id: string) {
    const next = localContacts.filter((c) => c.id !== id);
    onLocalContactsUpdated(next);
  }

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-5">
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
          Keypair Vault & Contacts
        </h1>
        <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
          Private keys stay encrypted on your device with PBKDF2 + AES-256-GCM and never leave your
          browser.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Device Keypair Vault */}
        <div className="lg:col-span-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
          <div className="flex items-center justify-between gap-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Device ECDH P-256 Keypair
            </h2>
            {vault && (
              <span
                className={`text-xs font-semibold ${
                  unlockedPrivateKey
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400'
                }`}
              >
                {unlockedPrivateKey ? 'Unlocked in Memory' : 'Locked on Device'}
              </span>
            )}
          </div>

          {vaultErr && (
            <p className="text-xs font-medium text-rose-600 dark:text-rose-400">{vaultErr}</p>
          )}
          {vaultMsg && (
            <p className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
              {vaultMsg}
            </p>
          )}

          {vault ? (
            <div className="space-y-4">
              <div className="flex flex-col sm:flex-row gap-4 items-start sm:items-center">
                <QrCodeCanvas
                  value={`cipherpix:ecdh-p256:${vault.fingerprint}:${vault.publicKeySpki}`}
                  size={128}
                  alt="Your public key fingerprint QR code"
                />
                <div className="flex-1 min-w-0 space-y-2">
                  <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    Public Key SHA-256 Fingerprint
                  </p>
                  <p className="text-xs font-mono leading-relaxed text-slate-900 dark:text-slate-100 break-words">
                    {vault.fingerprint}
                  </p>
                  <div className="flex flex-wrap gap-2 pt-1">
                    <button
                      type="button"
                      onClick={handleExportBackup}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <Download className="h-3.5 w-3.5" />
                      <span>Export Backup</span>
                    </button>
                    {isAuthenticated && userProfile?.keyFingerprint !== vault.fingerprint && (
                      <button
                        type="button"
                        onClick={handlePublishPublicKey}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold"
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        <span>Sync Public Key</span>
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {unlockedPrivateKey ? (
                <button
                  type="button"
                  onClick={onLockPrivateKey}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <Lock className="h-3.5 w-3.5" />
                  <span>Lock Private Key in Memory</span>
                </button>
              ) : (
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="password"
                    aria-label="Unlock vault password"
                    value={unlockPassword}
                    onChange={(e) => setUnlockPassword(e.target.value)}
                    placeholder="Enter vault password to unlock..."
                    className="flex-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2 text-xs text-slate-900 dark:text-slate-100"
                  />
                  <button
                    type="button"
                    onClick={handleUnlockVault}
                    disabled={vaultBusy}
                    className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold whitespace-nowrap shrink-0"
                  >
                    <Unlock className="h-3.5 w-3.5" />
                    <span>Unlock</span>
                  </button>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-4">
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Generate a browser-only ECDH keypair so peers can encrypt PNGs exclusively for
                you. Your private key is wrapped with PBKDF2 (600,000 iterations) before touching
                local storage.
              </p>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="password"
                  aria-label="New vault password"
                  value={newVaultPassword}
                  onChange={(e) => setNewVaultPassword(e.target.value)}
                  placeholder="Create vault password (8+ chars)..."
                  className="flex-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2 text-xs text-slate-900 dark:text-slate-100"
                />
                <button
                  type="button"
                  onClick={handleGenerateKeypair}
                  disabled={vaultBusy}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold whitespace-nowrap shrink-0"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>{vaultBusy ? 'Generating...' : 'Generate Keypair'}</span>
                </button>
              </div>
            </div>
          )}

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Have an exported <code className="font-mono">.json</code> key backup?
            </span>
            <label
              htmlFor="import-backup-file"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Import Backup</span>
            </label>
            <input
              id="import-backup-file"
              type="file"
              accept="application/json,.json"
              onChange={handleImportBackup}
              className="sr-only"
            />
          </div>
        </div>

        {/* Right: Account, Verification & Optional 2FA */}
        <div className="lg:col-span-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Account, Email Verification & 2FA
          </h2>

          {!isAuthenticated || !userProfile ? (
            <div className="space-y-3">
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Sign in with Google to reserve a CipherPix <code className="font-mono">@handle</code>
                , publish your public key to the directory, enable optional TOTP 2FA, and sync
                verified contacts to Cloud SQL PostgreSQL.
              </p>
              <button
                type="button"
                onClick={onSignIn}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold"
              >
                <span>Sign In with Google</span>
              </button>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="text-slate-600 dark:text-slate-300">{userProfile.email}</span>
                <span
                  className={`font-semibold ${
                    userProfile.emailVerified
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-amber-600'
                  }`}
                >
                  {userProfile.emailVerified ? 'Email Verified' : 'Email Unverified'}
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="account-username"
                    className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1"
                  >
                    CipherPix Handle
                  </label>
                  <input
                    id="account-username"
                    type="text"
                    value={usernameInput}
                    onChange={(e) => setUsernameInput(e.target.value)}
                    className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="flex items-end">
                  <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer pb-2">
                    <input
                      type="checkbox"
                      checked={notifyToggle}
                      onChange={(e) => setNotifyToggle(e.target.checked)}
                      className="h-4 w-4 rounded border-slate-300 text-blue-600"
                    />
                    <span>Notify on new encrypted image</span>
                  </label>
                </div>
              </div>

              <button
                type="button"
                onClick={handleSaveAccountSettings}
                className="px-4 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Save Preferences
              </button>

              {accountMsg && (
                <p className="text-xs font-medium text-blue-600 dark:text-blue-400">{accountMsg}</p>
              )}

              {/* Optional TOTP 2FA */}
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="text-xs">
                    <span className="font-semibold text-slate-900 dark:text-slate-100 block">
                      Two-Factor Authentication (TOTP)
                    </span>
                    <span className="text-slate-500 dark:text-slate-400">
                      {userProfile.totpEnabled ? 'Active on account' : 'Optional authenticator app protection'}
                    </span>
                  </div>
                  {userProfile.totpEnabled ? (
                    <button
                      type="button"
                      onClick={() => setShowDisable2fa((v) => !v)}
                      className="px-3 py-1.5 rounded-lg border border-rose-200 dark:border-rose-800 text-xs font-semibold text-rose-600 dark:text-rose-400"
                    >
                      {showDisable2fa ? 'Cancel' : 'Disable 2FA'}
                    </button>
                  ) : (
                    !totpSetup && (
                      <button
                        type="button"
                        onClick={handleStart2fa}
                        className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-semibold"
                      >
                        Enable 2FA
                      </button>
                    )
                  )}
                </div>

                {userProfile.totpEnabled && showDisable2fa && (
                  <div className="rounded-lg border border-rose-200 dark:border-rose-900/70 bg-rose-50 dark:bg-rose-950/30 p-3 space-y-2">
                    <p className="text-xs text-rose-900 dark:text-rose-200">
                      Confirm your current 6-digit authenticator code to disable 2FA:
                    </p>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        value={disableTotpCode}
                        onChange={(e) => setDisableTotpCode(e.target.value)}
                        placeholder="6-digit code"
                        className="w-32 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-mono"
                      />
                      <button
                        type="button"
                        onClick={handleDisable2fa}
                        className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold"
                      >
                        Confirm Disable
                      </button>
                    </div>
                  </div>
                )}

                {totpSetup && (
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 flex flex-col sm:flex-row gap-4 items-center">
                    <QrCodeCanvas value={totpSetup.otpauthUri} size={116} alt="TOTP 2FA QR Code" />
                    <div className="flex-1 space-y-2 w-full">
                      <p className="text-xs text-slate-600 dark:text-slate-300">
                        Scan with Google Authenticator or 1Password, or enter secret:{' '}
                        <code className="font-mono font-semibold">{totpSetup.secret}</code>
                      </p>
                      <div className="flex gap-2">
                        <input
                          type="text"
                          inputMode="numeric"
                          maxLength={6}
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value)}
                          placeholder="6-digit code"
                          className="w-32 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-mono"
                        />
                        <button
                          type="button"
                          onClick={handleVerify2fa}
                          className="px-3 py-1.5 rounded-lg bg-blue-600 text-white text-xs font-semibold"
                        >
                          Verify
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Contacts & Fingerprint QR Verification */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Contacts & Public-Key Fingerprint Verification
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Verify a contact’s QR fingerprint out-of-band before sending sensitive messages.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            type="text"
            aria-label="Contact name"
            value={contactLabel}
            onChange={(e) => setContactLabel(e.target.value)}
            placeholder="Contact name (e.g. Alice)"
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
          />
          <input
            type="text"
            aria-label="Contact handle or email"
            value={contactHandle}
            onChange={(e) => setContactHandle(e.target.value)}
            placeholder="Handle or email"
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
          />
          <input
            type="text"
            aria-label="Contact public key SPKI"
            value={contactSpki}
            onChange={(e) => setContactSpki(e.target.value)}
            placeholder="Paste Base64 SPKI public key..."
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
          />
          <button
            type="button"
            onClick={handleAddContact}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold whitespace-nowrap"
          >
            <UserPlus className="h-3.5 w-3.5" />
            <span>Add Contact</span>
          </button>
        </div>

        {contactErr && (
          <p className="text-xs font-medium text-rose-600 dark:text-rose-400">{contactErr}</p>
        )}

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {serverContacts.length === 0 && localContacts.length === 0 && (
            <p className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">
              No saved contacts yet. Add a peer’s public key above or verify your own device key.
            </p>
          )}

          {serverContacts.map((c) => {
            const keyId = `srv-${c.id}`;
            const expanded = expandedQrId === keyId;
            return (
              <div key={keyId} className="py-4 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                      <span>{c.label}</span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                        ·
                      </span>
                      <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {c.handleOrEmail}
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                        ·
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 text-xs font-semibold ${
                          c.verified
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {c.verified && <CheckCircle2 className="h-3.5 w-3.5" />}
                        {c.verified ? 'Fingerprint Verified' : 'Unverified'}
                      </span>
                    </div>
                    <p className="mt-1 text-xs font-mono text-slate-500 dark:text-slate-400">
                      {c.keyFingerprint}
                    </p>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => setExpandedQrId(expanded ? null : keyId)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <QrCode className="h-3.5 w-3.5" />
                      <span>{expanded ? 'Hide QR' : 'Compare QR'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleToggleVerifyServerContact(c.id, !c.verified)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      <span>{c.verified ? 'Unverify' : 'Mark Verified'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteServerContact(c.id)}
                      aria-label={`Delete contact ${c.label}`}
                      className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-400 hover:text-rose-600"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </div>

                {expanded && (
                  <div className="pt-2 flex items-center gap-4">
                    <QrCodeCanvas
                      value={`cipherpix:ecdh-p256:${c.keyFingerprint}:${c.publicKeySpki}`}
                      size={112}
                      alt={`QR fingerprint for ${c.label}`}
                    />
                    <p className="text-xs text-slate-600 dark:text-slate-400 max-w-md">
                      Scan or compare this 256-bit SHA-256 fingerprint in person or over a trusted
                      call before clicking <strong>Mark Verified</strong>.
                    </p>
                  </div>
                )}
              </div>
            );
          })}

          {localContacts.map((c) => {
            const expanded = expandedQrId === c.id;
            return (
              <div key={c.id} className="py-4 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                      <span>{c.label}</span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                        ·
                      </span>
                      <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {c.handleOrEmail} (Local)
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                        ·
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 text-xs font-semibold ${
                          c.verified
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {c.verified ? 'Fingerprint Verified' : 'Unverified'}
                      </span>
                    </div>
                    <p className="mt-1 text-xs font-mono text-slate-500 dark:text-slate-400">
                      {c.keyFingerprint}
                    </p>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => setExpandedQrId(expanded ? null : c.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200"
                    >
                      <QrCode className="h-3.5 w-3.5" />
                      <span>{expanded ? 'Hide QR' : 'Compare QR'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleToggleVerifyLocalContact(c.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      <span>{c.verified ? 'Unverify' : 'Mark Verified'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteLocalContact(c.id)}
                      aria-label={`Delete local contact ${c.label}`}
                      className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-400 hover:text-rose-600"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </div>
                {expanded && (
                  <div className="pt-2 flex items-center gap-4">
                    <QrCodeCanvas
                      value={`cipherpix:ecdh-p256:${c.keyFingerprint}:${c.publicKeySpki}`}
                      size={112}
                      alt={`QR fingerprint for ${c.label}`}
                    />
                    <p className="text-xs text-slate-600 dark:text-slate-400 max-w-md">
                      Stored locally on this device. Compare the QR code or SHA-256 fingerprint
                      out-of-band.
                    </p>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

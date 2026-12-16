import { useCallback, useEffect, useState } from 'react';
import { LogOut, Moon, Sun, User as UserIcon } from 'lucide-react';
import { CipherPixLogo } from './components/CipherPixLogo';
import {
  ComposeWizard,
  type GeneratedPngResult,
  type ServerContact,
} from './components/ComposeWizard';
import { DecryptStudio } from './components/DecryptStudio';
import {
  InboxPanel,
  type AuditLogItem,
  type InboxDropItem,
  type NotificationItem,
} from './components/InboxPanel';
import {
  VaultContactsPanel,
  type ServerUserProfile,
} from './components/VaultContactsPanel';
import { HowItWorksPanel } from './components/HowItWorksPanel';
import {
  auth,
  authFetch,
  logOut,
  onAuthStateChanged,
  setTotpSessionToken,
  signInWithGoogle,
  type User,
} from './lib/firebase';
import {
  loadEncryptedVaultFromDevice,
  loadLocalContacts,
  saveLocalContacts,
  type LocalContact,
} from './lib/localVault';
import { extractFragmentKeyFromHash } from './lib/fragmentKey';

type AppView = 'compose' | 'decrypt' | 'inbox' | 'vault' | 'security';

function parseRouteFromLocation(): {
  view: AppView;
  dropId: string | null;
  fragmentKey: string | null;
} {
  const pathname = window.location.pathname;
  const fragmentKey = extractFragmentKeyFromHash(window.location.hash);

  const decryptMatch = pathname.match(/^\/decrypt\/([^/]+)\/?$/);
  if (decryptMatch) {
    return { view: 'decrypt', dropId: decodeURIComponent(decryptMatch[1]), fragmentKey };
  }
  if (pathname === '/decrypt' || pathname === '/decrypt/') {
    return { view: 'decrypt', dropId: null, fragmentKey };
  }
  if (pathname === '/inbox') return { view: 'inbox', dropId: null, fragmentKey: null };
  if (pathname === '/vault') return { view: 'vault', dropId: null, fragmentKey: null };
  if (pathname === '/security') return { view: 'security', dropId: null, fragmentKey: null };
  return { view: 'compose', dropId: null, fragmentKey: null };
}

export default function App() {
  const [initialRoute] = useState(() => parseRouteFromLocation());

  const [view, setView] = useState<AppView>(initialRoute.view);
  const [activeDropId, setActiveDropId] = useState<string | null>(initialRoute.dropId);
  const [fragmentKey, setFragmentKey] = useState<string | null>(initialRoute.fragmentKey);

  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      const isDark = localStorage.getItem('cipherpix_theme') === 'dark';
      if (isDark) {
        document.documentElement.classList.add('dark');
      } else {
        document.documentElement.classList.remove('dark');
      }
      return isDark;
    } catch {
      return false;
    }
  });

  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [userProfile, setUserProfile] = useState<ServerUserProfile | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  const [deviceVault, setDeviceVault] = useState(() => loadEncryptedVaultFromDevice());
  const [unlockedPrivateKey, setUnlockedPrivateKey] = useState<CryptoKey | null>(null);
  const [localContacts, setLocalContacts] = useState<LocalContact[]>(() => loadLocalContacts());

  const [serverContacts, setServerContacts] = useState<ServerContact[]>([]);
  const [inboxDrops, setInboxDrops] = useState<InboxDropItem[]>([]);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [loadingServerData, setLoadingServerData] = useState(false);

  const [totpChallengeRequired, setTotpChallengeRequired] = useState(false);
  const [totpChallengeCode, setTotpChallengeCode] = useState('');
  const [totpChallengeError, setTotpChallengeError] = useState<string | null>(null);
  const [totpChallengeBusy, setTotpChallengeBusy] = useState(false);

  const [lastGeneratedPng, setLastGeneratedPng] = useState<GeneratedPngResult | null>(null);
  const [preloadNonce, setPreloadNonce] = useState(0);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem('cipherpix_theme', darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage failures
    }
  }, [darkMode]);

  const fetchServerData = useCallback(async () => {
    if (!auth.currentUser) return;
    setLoadingServerData(true);
    try {
      const meRes = await authFetch('/api/me');
      if (meRes.ok) {
        const meData = (await meRes.json()) as {
          user: ServerUserProfile;
          totpVerified?: boolean;
        };
        setUserProfile(meData.user);
        if (meData.user.totpEnabled && !meData.totpVerified) {
          setTotpChallengeRequired(true);
          setServerContacts([]);
          setInboxDrops([]);
          setNotifications([]);
          setAuditLogs([]);
          return;
        }
        setTotpChallengeRequired(false);
      }

      const [contactsRes, inboxRes] = await Promise.all([
        authFetch('/api/contacts'),
        authFetch('/api/inbox'),
      ]);

      if (contactsRes.ok) {
        const cData = (await contactsRes.json()) as { contacts: ServerContact[] };
        setServerContacts(cData.contacts);
      }
      if (inboxRes.ok) {
        const iData = (await inboxRes.json()) as {
          drops: InboxDropItem[];
          notifications: NotificationItem[];
          auditLogs: AuditLogItem[];
        };
        setInboxDrops(iData.drops);
        setNotifications(iData.notifications);
        setAuditLogs(iData.auditLogs);
      }
    } catch {
      // Handled gracefully
    } finally {
      setLoadingServerData(false);
    }
  }, []);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (user) => {
      setFirebaseUser(user);
      setAuthReady(true);
      if (user) {
        void fetchServerData();
      } else {
        setUserProfile(null);
        setTotpChallengeRequired(false);
        setServerContacts([]);
        setInboxDrops([]);
        setNotifications([]);
        setAuditLogs([]);
      }
    });
    return () => unsubscribe();
  }, [fetchServerData]);

  useEffect(() => {
    const syncRoute = () => {
      const parsed = parseRouteFromLocation();
      setView(parsed.view);
      setActiveDropId(parsed.dropId);
      setFragmentKey(parsed.fragmentKey);
    };
    window.addEventListener('popstate', syncRoute);
    window.addEventListener('hashchange', syncRoute);
    return () => {
      window.removeEventListener('popstate', syncRoute);
      window.removeEventListener('hashchange', syncRoute);
    };
  }, []);

  function navigate(nextView: AppView, dropId: string | null = null) {
    setView(nextView);
    setActiveDropId(dropId);
    if (nextView !== 'decrypt') {
      setFragmentKey(null);
    }
    const targetPath =
      nextView === 'compose'
        ? '/'
        : nextView === 'decrypt' && dropId
          ? `/decrypt/${encodeURIComponent(dropId)}`
          : `/${nextView}`;
    window.history.pushState({}, '', targetPath);
  }

  async function handleSignIn() {
    setAuthError(null);
    try {
      await signInWithGoogle();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Google Sign-In was cancelled or blocked.');
    }
  }

  async function handleSignOut() {
    await logOut();
  }

  async function handleVerifyTotpChallenge() {
    setTotpChallengeError(null);
    if (!/^\d{6}$/.test(totpChallengeCode.trim())) {
      setTotpChallengeError('Enter a valid 6-digit code from your authenticator app.');
      return;
    }
    setTotpChallengeBusy(true);
    try {
      const res = await authFetch('/api/2fa/challenge', {
        method: 'POST',
        body: JSON.stringify({ code: totpChallengeCode.trim() }),
      });
      const data = (await res.json()) as { error?: string; totpSessionToken?: string };
      if (!res.ok || !data.totpSessionToken) {
        setTotpChallengeError(data.error || 'Invalid authenticator code.');
        return;
      }
      setTotpSessionToken(data.totpSessionToken);
      setTotpChallengeCode('');
      setTotpChallengeRequired(false);
      await fetchServerData();
    } catch {
      setTotpChallengeError('Network error verifying 2FA code.');
    } finally {
      setTotpChallengeBusy(false);
    }
  }

  const unreadCount = inboxDrops.filter((d) => d.status === 'unread').length;

  return (
    <div className="min-h-screen flex flex-col bg-[var(--cp-bg)] text-[var(--cp-ink)] cp-canvas-grid">
      {/* Top Bar strictly following 3-zone contract */}
      <header className="sticky top-0 z-30 border-b border-[var(--cp-border)] bg-[var(--cp-surface)]/92 backdrop-blur-md">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
          {/* Zone 1: Bespoke Wordmark */}
          <button
            type="button"
            onClick={() => navigate('compose')}
            className="whitespace-nowrap shrink-0 cursor-pointer focus-visible:rounded-md"
            aria-label="CipherPix Home"
          >
            <CipherPixLogo size={30} />
          </button>

          {/* Zone 2: Clean single-line text nav links */}
          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-7 text-[13.5px] font-medium"
          >
            {(
              [
                { id: 'compose', label: 'Compose' },
                { id: 'decrypt', label: 'Decrypt' },
                { id: 'inbox', label: unreadCount > 0 ? `Inbox (${unreadCount})` : 'Inbox' },
                { id: 'vault', label: 'Vault & Keys' },
                { id: 'security', label: 'How It Works' },
              ] as const
            ).map((item) => {
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => navigate(item.id)}
                  className={`relative py-5 transition-colors duration-150 whitespace-nowrap shrink-0 ${
                    active
                      ? 'text-[var(--cp-ink)] font-semibold'
                      : 'text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)]'
                  }`}
                >
                  <span>{item.label}</span>
                  {active && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-0 bottom-0 h-[2px] bg-blue-700 dark:bg-blue-500"
                    />
                  )}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Theme Switcher & Primary Account Action */}
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setDarkMode((v) => !v)}
              aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
              className="h-9 w-9 inline-flex items-center justify-center rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] transition-colors duration-150"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            {authReady && firebaseUser ? (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => navigate('vault')}
                  className="inline-flex items-center gap-2 px-3.5 h-9 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  <UserIcon className="h-3.5 w-3.5 text-blue-700 dark:text-blue-400" />
                  <span className="max-w-[110px] truncate">
                    {userProfile?.username ? `@${userProfile.username}` : 'Account'}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={handleSignOut}
                  aria-label="Sign out"
                  className="h-9 w-9 inline-flex items-center justify-center rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-[var(--cp-ink-muted)] hover:text-rose-600 dark:hover:text-rose-400 hover:border-rose-300 dark:hover:border-rose-800 transition-colors duration-150"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={handleSignIn}
                className="px-4 h-9 rounded-lg bg-[var(--cp-ink)] text-[var(--cp-bg)] text-xs font-semibold hover:opacity-90 transition-opacity duration-150 whitespace-nowrap shrink-0"
              >
                Sign In
              </button>
            )}
          </div>
        </div>

        {/* Compact mobile navigation row */}
        <nav
          aria-label="Mobile navigation"
          className="md:hidden border-t border-[var(--cp-border)] px-3 py-1.5 flex items-center justify-between gap-1 overflow-x-auto"
        >
          {(
            [
              { id: 'compose', label: 'Compose' },
              { id: 'decrypt', label: 'Decrypt' },
              { id: 'inbox', label: unreadCount > 0 ? `Inbox (${unreadCount})` : 'Inbox' },
              { id: 'vault', label: 'Vault' },
              { id: 'security', label: 'Security' },
            ] as const
          ).map((item) => {
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-semibold whitespace-nowrap shrink-0 transition-colors duration-150 ${
                  active
                    ? 'bg-blue-700 dark:bg-blue-600 text-white'
                    : 'text-[var(--cp-ink-muted)] hover:text-[var(--cp-ink)]'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8 sm:py-10">
        {authError && (
          <div
            role="alert"
            className="mb-6 rounded-xl border border-amber-300 dark:border-amber-800/80 bg-amber-50 dark:bg-amber-950/30 px-4 py-3 text-xs text-amber-950 dark:text-amber-200 flex items-center justify-between gap-3"
          >
            <span>{authError}</span>
            <button
              type="button"
              onClick={() => setAuthError(null)}
              className="font-semibold underline shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {firebaseUser && totpChallengeRequired && (
          <div
            role="region"
            aria-label="Two-factor authentication check"
            className="mb-6 rounded-xl cp-surface p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
          >
            <div className="space-y-1">
              <p className="text-xs font-semibold text-[var(--cp-ink)]">
                Two-Factor Authentication Required
              </p>
              <p className="text-xs text-[var(--cp-ink-muted)]">
                Enter your 6-digit TOTP authenticator code to unlock inbox, contacts, and account actions.
              </p>
              {totpChallengeError && (
                <p className="text-xs font-semibold text-rose-600 dark:text-rose-400">
                  {totpChallengeError}
                </p>
              )}
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                aria-label="2FA authenticator code"
                value={totpChallengeCode}
                onChange={(e) => setTotpChallengeCode(e.target.value)}
                placeholder="6-digit code"
                className="w-32 rounded-lg cp-well px-3 py-2 text-xs font-mono text-[var(--cp-ink)]"
              />
              <button
                type="button"
                onClick={handleVerifyTotpChallenge}
                disabled={totpChallengeBusy}
                className="px-4 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500 text-white text-xs font-semibold whitespace-nowrap transition-colors duration-150"
              >
                {totpChallengeBusy ? 'Verifying...' : 'Unlock Account'}
              </button>
            </div>
          </div>
        )}

        {view === 'compose' && (
          <ComposeWizard
            isAuthenticated={Boolean(firebaseUser)}
            devicePublicKeySpki={deviceVault?.publicKeySpki ?? null}
            deviceFingerprint={deviceVault?.fingerprint ?? null}
            serverContacts={serverContacts}
            localContacts={localContacts}
            onImageGenerated={(res) => setLastGeneratedPng(res)}
            onGoToDecryptWithResult={(res) => {
              setLastGeneratedPng(res);
              setFragmentKey(res.linkKeyFragment ?? null);
              setPreloadNonce((n) => n + 1);
              navigate('decrypt');
            }}
          />
        )}

        {view === 'decrypt' && (
          <DecryptStudio
            activeDropId={activeDropId}
            initialFragmentKey={fragmentKey}
            lastGeneratedPng={lastGeneratedPng}
            preloadNonce={preloadNonce}
            unlockedPrivateKey={unlockedPrivateKey}
            onUnlockDeviceKey={(k) => setUnlockedPrivateKey(k)}
            onClearDropSelection={() => {
              setActiveDropId(null);
              window.history.replaceState({}, '', '/decrypt');
            }}
          />
        )}

        {view === 'inbox' && (
          <InboxPanel
            isAuthenticated={Boolean(firebaseUser)}
            loading={loadingServerData}
            drops={inboxDrops}
            notifications={notifications}
            auditLogs={auditLogs}
            onSignIn={handleSignIn}
            onRefresh={() => void fetchServerData()}
            onOpenDrop={(dropId) => navigate('decrypt', dropId)}
          />
        )}

        {view === 'vault' && (
          <VaultContactsPanel
            isAuthenticated={Boolean(firebaseUser)}
            userProfile={userProfile}
            unlockedPrivateKey={unlockedPrivateKey}
            serverContacts={serverContacts}
            localContacts={localContacts}
            onVaultUpdated={(backup, key) => {
              setDeviceVault(backup);
              setUnlockedPrivateKey(key);
            }}
            onUnlockPrivateKey={(key) => setUnlockedPrivateKey(key)}
            onLockPrivateKey={() => setUnlockedPrivateKey(null)}
            onProfileUpdated={(profile) => setUserProfile(profile)}
            onRefreshServerData={() => void fetchServerData()}
            onLocalContactsUpdated={(next) => {
              saveLocalContacts(next);
              setLocalContacts(next);
            }}
            onSignIn={handleSignIn}
          />
        )}

        {view === 'security' && <HowItWorksPanel />}
      </main>

      <footer className="border-t border-[var(--cp-border)] bg-[var(--cp-surface)]/75 py-5 px-4 sm:px-6">
        <div className="max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-[var(--cp-ink-subtle)]">
          <span>CipherPix · End-to-end encrypted browser messaging</span>
          <div className="flex items-center gap-5">
            <button
              type="button"
              onClick={() => navigate('security')}
              className="hover:text-[var(--cp-ink)] transition-colors duration-150"
            >
              Threat Model
            </button>
            <button
              type="button"
              onClick={() => navigate('decrypt')}
              className="hover:text-[var(--cp-ink)] transition-colors duration-150"
            >
              Decrypt Media
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}

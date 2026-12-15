import { useCallback, useEffect, useState } from 'react';
import { LogOut, Moon, Shield, Sun, User as UserIcon } from 'lucide-react';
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
  signInWithGoogle,
  type User,
} from './lib/firebase';
import {
  loadEncryptedVaultFromDevice,
  loadLocalContacts,
  saveLocalContacts,
  type LocalContact,
} from './lib/localVault';

type AppView = 'compose' | 'decrypt' | 'inbox' | 'vault' | 'security';

function parseRouteFromLocation(): {
  view: AppView;
  dropId: string | null;
  fragmentKey: string | null;
} {
  const pathname = window.location.pathname;
  const hash = window.location.hash;

  let fragmentKey: string | null = null;
  if (hash && hash.includes('k=')) {
    const params = new URLSearchParams(hash.replace(/^#/, ''));
    fragmentKey = params.get('k');
  }

  const decryptMatch = pathname.match(/^\/decrypt\/([^/]+)$/);
  if (decryptMatch) {
    return { view: 'decrypt', dropId: decodeURIComponent(decryptMatch[1]), fragmentKey };
  }
  if (pathname === '/decrypt') {
    return { view: 'decrypt', dropId: null, fragmentKey };
  }
  if (pathname === '/inbox') return { view: 'inbox', dropId: null, fragmentKey: null };
  if (pathname === '/vault') return { view: 'vault', dropId: null, fragmentKey: null };
  if (pathname === '/security') return { view: 'security', dropId: null, fragmentKey: null };
  return { view: 'compose', dropId: null, fragmentKey: null };
}

export default function App() {
  const initialRoute = parseRouteFromLocation();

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
      const [meRes, contactsRes, inboxRes] = await Promise.all([
        authFetch('/api/me'),
        authFetch('/api/contacts'),
        authFetch('/api/inbox'),
      ]);

      if (meRes.ok) {
        const meData = (await meRes.json()) as { user: ServerUserProfile };
        setUserProfile(meData.user);
      }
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
        setServerContacts([]);
        setInboxDrops([]);
        setNotifications([]);
        setAuditLogs([]);
      }
    });
    return () => unsubscribe();
  }, [fetchServerData]);

  useEffect(() => {
    const onPopState = () => {
      const parsed = parseRouteFromLocation();
      setView(parsed.view);
      setActiveDropId(parsed.dropId);
      setFragmentKey(parsed.fragmentKey);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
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

  const unreadCount = inboxDrops.filter((d) => d.status === 'unread').length;

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Top Bar strictly following 3-zone contract */}
      <header className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-950/95 backdrop-blur-sm">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
          {/* Zone 1: Single text element wordmark */}
          <button
            type="button"
            onClick={() => navigate('compose')}
            className="inline-flex items-center gap-2 text-lg font-extrabold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Shield className="h-5 w-5 text-blue-600 shrink-0" />
            <span>CipherPix</span>
          </button>

          {/* Zone 2: Clean single-line text nav links */}
          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-6 text-sm font-medium"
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
                  className={`py-1 transition-colors whitespace-nowrap shrink-0 border-b-2 ${
                    active
                      ? 'border-blue-600 text-slate-900 dark:text-slate-50 font-semibold'
                      : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Primary Account / Theme Action */}
          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => setDarkMode((v) => !v)}
              aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-900 transition-colors"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            {authReady && firebaseUser ? (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => navigate('vault')}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-900 whitespace-nowrap shrink-0"
                >
                  <UserIcon className="h-3.5 w-3.5" />
                  <span className="max-w-[110px] truncate">
                    {userProfile?.username ? `@${userProfile.username}` : 'Account'}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={handleSignOut}
                  aria-label="Sign out"
                  className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-500 hover:text-rose-600"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={handleSignIn}
                className="px-4 py-2 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-semibold hover:bg-slate-800 dark:hover:bg-slate-200 transition-colors whitespace-nowrap shrink-0"
              >
                Sign In
              </button>
            )}
          </div>
        </div>

        {/* Compact mobile navigation row */}
        <nav
          aria-label="Mobile navigation"
          className="md:hidden border-t border-slate-200 dark:border-slate-800 px-3 py-2 flex items-center justify-between gap-1 overflow-x-auto"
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
                className={`px-2.5 py-1.5 rounded-md text-xs font-semibold whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8">
        {authError && (
          <div
            role="alert"
            className="mb-6 rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 px-4 py-3 text-xs text-amber-900 dark:text-amber-200 flex items-center justify-between gap-3"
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
              if (res.linkKeyFragment) setFragmentKey(res.linkKeyFragment);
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

      <footer className="border-t border-slate-200 dark:border-slate-800 py-5 px-4 sm:px-6">
        <div className="max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
          <span>CipherPix · End-to-end encrypted browser messaging</span>
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => navigate('security')}
              className="hover:text-slate-900 dark:hover:text-slate-100"
            >
              Threat Model
            </button>
            <button
              type="button"
              onClick={() => navigate('decrypt')}
              className="hover:text-slate-900 dark:hover:text-slate-100"
            >
              Decrypt PNG
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}

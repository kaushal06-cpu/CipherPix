import { Bell, Flame, Lock, Paperclip, RefreshCw, Trash2, Unlock } from 'lucide-react';
import { authFetch } from '../lib/firebase';
import { CipherPixMark } from './CipherPixLogo';

export interface InboxDropItem {
  id: string;
  mode: string;
  containerType?: 'image' | 'audio' | 'video';
  disguised: boolean;
  hasAttachment: boolean;
  byteSize: number;
  burnAfterReading: boolean;
  maxAttempts: number;
  attemptsUsed: number;
  status: string;
  expiresAt: string;
  decryptedAt: string | null;
  createdAt: string;
  senderUsername: string | null;
}

export interface NotificationItem {
  id: number;
  dropId: string | null;
  kind: string;
  read: boolean;
  createdAt: string;
}

export interface AuditLogItem {
  id: number;
  dropId: string | null;
  event: string;
  createdAt: string;
}

interface InboxPanelProps {
  isAuthenticated: boolean;
  loading: boolean;
  drops: InboxDropItem[];
  notifications: NotificationItem[];
  auditLogs: AuditLogItem[];
  onSignIn: () => void;
  onRefresh: () => void;
  onOpenDrop: (dropId: string) => void;
}

export function InboxPanel({
  isAuthenticated,
  loading,
  drops,
  notifications,
  auditLogs,
  onSignIn,
  onRefresh,
  onOpenDrop,
}: InboxPanelProps) {
  const unreadNotifs = notifications.filter((n) => !n.read);

  async function handleDeleteDrop(dropId: string) {
    const res = await authFetch(`/api/drops/${encodeURIComponent(dropId)}`, {
      method: 'DELETE',
    });
    if (res.ok) {
      onRefresh();
    }
  }

  async function handleMarkNotificationsRead() {
    const res = await authFetch('/api/notifications/read', { method: 'POST' });
    if (res.ok) {
      onRefresh();
    }
  }

  if (!isAuthenticated) {
    return (
      <div className="cp-surface rounded-xl p-10 sm:p-12 text-center space-y-5 max-w-xl mx-auto">
        <div className="mx-auto w-fit">
          <CipherPixMark size={38} className="text-[var(--cp-ink)]" />
        </div>
        <div className="space-y-2">
          <h1 className="font-display text-2xl font-bold tracking-tight text-[var(--cp-ink)]">
            Encrypted Inbox
          </h1>
          <p className="text-sm text-[var(--cp-ink-muted)] leading-relaxed">
            Sign in with Google to receive receiver-key encrypted containers from other CipherPix
            users and view metadata-only delivery notifications. Passphrase and link-fragment modes
            work without signing in.
          </p>
        </div>
        <button
          type="button"
          onClick={onSignIn}
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-blue-700 hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500 text-white text-sm font-semibold transition-colors duration-150"
        >
          <span>Sign In with Google</span>
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[var(--cp-border)] pb-6">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-[-0.025em] text-[var(--cp-ink)]">
            Encrypted Inbox
          </h1>
          <p className="mt-1.5 text-sm text-[var(--cp-ink-muted)]">
            Server stores only ciphertext containers (PNG, WAV, Video), expiry timestamps, and read
            state.
          </p>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-[var(--cp-border)] bg-[var(--cp-surface)] text-xs font-semibold text-[var(--cp-ink)] hover:border-[var(--cp-border-strong)] whitespace-nowrap shrink-0 transition-colors duration-150"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Inbox</span>
        </button>
      </div>

      {/* Zero-content metadata notifications */}
      {unreadNotifs.length > 0 && (
        <div className="rounded-xl border border-blue-300 dark:border-blue-800/80 bg-blue-50/80 dark:bg-blue-950/30 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-xs text-blue-950 dark:text-blue-200">
            <Bell className="h-4 w-4 text-blue-700 dark:text-blue-400 shrink-0" />
            <span>
              <strong>{unreadNotifs.length} new encrypted container(s)</strong> arrived in your
              inbox (notifications contain zero message content).
            </span>
          </div>
          <button
            type="button"
            onClick={handleMarkNotificationsRead}
            className="text-xs font-semibold text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
          >
            Mark All Read
          </button>
        </div>
      )}

      {/* Inbox Drops List */}
      <div className="cp-surface rounded-xl overflow-hidden">
        {drops.length === 0 ? (
          <div className="p-12 text-center space-y-2.5">
            <Lock className="h-7 w-7 mx-auto text-[var(--cp-ink-subtle)]" />
            <p className="font-display text-base font-semibold text-[var(--cp-ink)]">
              No encrypted containers in your inbox
            </p>
            <p className="text-xs text-[var(--cp-ink-muted)] max-w-md mx-auto leading-relaxed">
              Publish your ECDH public key in Vault &amp; Keys so contacts can send encrypted
              containers directly to your handle.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-[var(--cp-border)]">
            {drops.map((drop) => (
              <div
                key={drop.id}
                className="p-4 sm:px-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-[var(--cp-well)]/60 transition-colors duration-150"
              >
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-[var(--cp-ink)]">
                    <span>From: {drop.senderUsername ? `@${drop.senderUsername}` : 'Anonymous'}</span>
                    <span aria-hidden="true" className="text-[var(--cp-ink-subtle)]">
                      ·
                    </span>
                    <span
                      className={`text-xs font-semibold ${
                        drop.status === 'unread'
                          ? 'text-blue-700 dark:text-blue-400'
                          : drop.status === 'burned'
                            ? 'text-rose-600 dark:text-rose-400'
                            : 'text-emerald-700 dark:text-emerald-400'
                      }`}
                    >
                      {drop.status === 'unread'
                        ? 'Unread'
                        : drop.status === 'burned'
                          ? 'Burned'
                          : 'Decrypted'}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--cp-ink-muted)]">
                    <span className="font-mono tabular-nums">
                      {(drop.byteSize / 1024).toFixed(1)} KB
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>
                      {drop.containerType === 'audio'
                        ? drop.disguised
                          ? 'Cover Audio LSB (WAV)'
                          : 'Cipher Audio (WAV)'
                        : drop.containerType === 'video'
                          ? drop.disguised
                            ? 'Cover Video Box'
                            : 'Cipher Video'
                          : drop.disguised
                            ? 'LSB Cover Photo'
                            : 'Noise PNG'}
                    </span>
                    {drop.hasAttachment && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="inline-flex items-center gap-1">
                          <Paperclip className="h-3 w-3" />
                          Encrypted Attachment
                        </span>
                      </>
                    )}
                    {drop.burnAfterReading && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400">
                          <Flame className="h-3 w-3" />
                          Burn on read
                        </span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      Expires {new Date(drop.expiresAt).toLocaleString()}
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={drop.status === 'burned'}
                    onClick={() => onOpenDrop(drop.id)}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-40 text-white text-xs font-semibold whitespace-nowrap transition-colors duration-150"
                  >
                    <Unlock className="h-3.5 w-3.5" />
                    <span>{drop.status === 'burned' ? 'Burned' : 'Decrypt'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDeleteDrop(drop.id)}
                    aria-label={`Delete drop ${drop.id}`}
                    className="h-9 w-9 inline-flex items-center justify-center rounded-lg border border-[var(--cp-border)] text-[var(--cp-ink-muted)] hover:text-rose-600 dark:hover:text-rose-400 hover:border-rose-300 dark:hover:border-rose-800 transition-colors duration-150"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Audit-Safe Metadata Log */}
      <div className="cp-surface rounded-xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-[var(--cp-border)]">
          <div>
            <h2 className="font-display text-base font-semibold text-[var(--cp-ink)]">
              Audit-Safe Activity Log
            </h2>
            <p className="text-xs text-[var(--cp-ink-muted)]">
              Records only timestamps, event types, and drop IDs — never message plaintext or keys.
            </p>
          </div>
          <span className="text-xs font-mono text-[var(--cp-ink-subtle)]">Metadata Only</span>
        </div>

        {auditLogs.length === 0 ? (
          <p className="text-xs text-[var(--cp-ink-muted)]">No events recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--cp-border)] text-[var(--cp-ink-subtle)]">
                  <th className="py-2.5 pr-4 font-semibold">Event</th>
                  <th className="py-2.5 pr-4 font-semibold">Drop ID</th>
                  <th className="py-2.5 font-semibold text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--cp-border)]">
                {auditLogs.slice(0, 12).map((log) => (
                  <tr key={log.id} className="h-10">
                    <td className="py-2 pr-4 font-mono text-[var(--cp-ink)]">
                      {log.event}
                    </td>
                    <td className="py-2 pr-4 font-mono text-[var(--cp-ink-muted)]">
                      {log.dropId ?? '—'}
                    </td>
                    <td className="py-2 font-mono tabular-nums text-right text-[var(--cp-ink-muted)]">
                      {new Date(log.createdAt).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

import { Bell, Flame, Lock, Paperclip, RefreshCw, Shield, Trash2, Unlock } from 'lucide-react';
import { authFetch } from '../lib/firebase';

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
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-10 text-center space-y-4 max-w-xl mx-auto">
        <Shield className="h-9 w-9 mx-auto text-blue-600" />
        <div className="space-y-1.5">
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-50">
            Encrypted Inbox
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Sign in with Google to receive receiver-key encrypted PNGs from other CipherPix users
            and view metadata-only delivery notifications. Passphrase and link-fragment modes work
            without signing in.
          </p>
        </div>
        <button
          type="button"
          onClick={onSignIn}
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold transition-colors"
        >
          <span>Sign In with Google</span>
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            Encrypted Inbox
          </h1>
          <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
            Server stores only ciphertext containers (PNG/WAV/Video), expiry timestamps, and read
            state.
          </p>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Inbox</span>
        </button>
      </div>

      {/* Zero-content metadata notifications */}
      {unreadNotifs.length > 0 && (
        <div className="rounded-xl border border-blue-200 dark:border-blue-900/70 bg-blue-50 dark:bg-blue-950/30 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-xs text-blue-900 dark:text-blue-200">
            <Bell className="h-4 w-4 text-blue-600 shrink-0" />
            <span>
              <strong>{unreadNotifs.length} new encrypted image(s)</strong> arrived in your inbox
              (notifications contain zero message content).
            </span>
          </div>
          <button
            type="button"
            onClick={handleMarkNotificationsRead}
            className="text-xs font-semibold text-blue-700 dark:text-blue-300 hover:underline whitespace-nowrap shrink-0"
          >
            Mark All Read
          </button>
        </div>
      )}

      {/* Inbox Drops List */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        {drops.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <Lock className="h-7 w-7 mx-auto text-slate-400" />
            <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              No encrypted images in your inbox
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Publish your ECDH public key in Vault & Keys so contacts can send encrypted PNGs
              directly to your handle.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {drops.map((drop) => (
              <div
                key={drop.id}
                className="p-4 sm:px-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                    <span>From: {drop.senderUsername ? `@${drop.senderUsername}` : 'Anonymous'}</span>
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                      ·
                    </span>
                    <span
                      className={`text-xs font-semibold ${
                        drop.status === 'unread'
                          ? 'text-blue-600 dark:text-blue-400'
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

                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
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
                        <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400">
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
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-40 text-white text-xs font-semibold whitespace-nowrap"
                  >
                    <Unlock className="h-3.5 w-3.5" />
                    <span>{drop.status === 'burned' ? 'Burned' : 'Decrypt'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDeleteDrop(drop.id)}
                    aria-label={`Delete drop ${drop.id}`}
                    className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-rose-600 hover:border-rose-300 dark:hover:border-rose-800"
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
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Audit-Safe Activity Log (Metadata Only)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Records only timestamps, event types, and drop IDs — never message plaintext or keys.
          </p>
        </div>

        {auditLogs.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">No events recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2 pr-4 font-medium">Event</th>
                  <th className="py-2 pr-4 font-medium">Drop ID</th>
                  <th className="py-2 font-medium text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {auditLogs.slice(0, 12).map((log) => (
                  <tr key={log.id}>
                    <td className="py-2 pr-4 font-mono text-slate-800 dark:text-slate-200">
                      {log.event}
                    </td>
                    <td className="py-2 pr-4 font-mono text-slate-500 dark:text-slate-400">
                      {log.dropId ?? '—'}
                    </td>
                    <td className="py-2 font-mono tabular-nums text-right text-slate-500 dark:text-slate-400">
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

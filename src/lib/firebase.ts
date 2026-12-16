import { getApp, getApps, initializeApp } from 'firebase/app';
import {
  GoogleAuthProvider,
  getAuth,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const googleAuthProvider = new GoogleAuthProvider();

let memoryTotpToken: string | null = null;

export function getTotpSessionToken(): string | null {
  return memoryTotpToken;
}

export function setTotpSessionToken(token: string | null): void {
  memoryTotpToken = token;
}

export const signInWithGoogle = () => signInWithPopup(auth, googleAuthProvider);
export const logOut = async () => {
  setTotpSessionToken(null);
  return signOut(auth);
};
export { onAuthStateChanged, type User };

let cachedCsrfToken: string | null = null;

export function invalidateCsrfToken(): void {
  cachedCsrfToken = null;
}

export async function parseJsonSafe<T = Record<string, unknown>>(
  res: Response,
): Promise<{ data: T | null; rawText: string }> {
  const rawText = await res.text();
  if (!rawText) {
    return { data: null, rawText: '' };
  }
  try {
    return { data: JSON.parse(rawText) as T, rawText };
  } catch {
    return { data: null, rawText };
  }
}

async function getCsrfToken(forceRefresh = false): Promise<string> {
  if (cachedCsrfToken && !forceRefresh) return cachedCsrfToken;
  const res = await fetch('/api/csrf-token', { cache: 'no-store' });
  const { data } = await parseJsonSafe<{ csrfToken?: string; error?: string }>(res);
  if (!res.ok || !data?.csrfToken) {
    throw new Error(
      data?.error || `Unable to acquire CSRF token (HTTP ${res.status}).`,
    );
  }
  cachedCsrfToken = data.csrfToken;
  return cachedCsrfToken;
}

async function getOptionalIdToken(): Promise<string | null> {
  try {
    await Promise.race([
      auth.authStateReady(),
      new Promise<void>((resolve) => setTimeout(resolve, 1500)),
    ]);
    const user = auth.currentUser;
    if (!user) return null;
    return await user.getIdToken();
  } catch {
    return null;
  }
}

async function executeWithCsrfRetry(
  input: string,
  init: RequestInit,
  headers: Headers,
): Promise<Response> {
  const method = (init.method ?? 'GET').toUpperCase();
  const needsCsrf = method !== 'GET' && method !== 'HEAD';

  if (needsCsrf) {
    const csrf = await getCsrfToken(false);
    headers.set('X-CSRF-Token', csrf);
  }
  if (typeof init.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(input, { ...init, headers });
  if (needsCsrf && res.status === 403) {
    const clone = res.clone();
    const { data, rawText } = await parseJsonSafe<{ error?: string }>(clone);
    const errText = data?.error ?? rawText;
    if (/csrf/i.test(errText)) {
      invalidateCsrfToken();
      const freshCsrf = await getCsrfToken(true);
      const retryHeaders = new Headers(headers);
      retryHeaders.set('X-CSRF-Token', freshCsrf);
      return fetch(input, { ...init, headers: retryHeaders });
    }
  }
  return res;
}

export async function authFetch(input: string, init: RequestInit = {}): Promise<Response> {
  await auth.authStateReady();
  const user = auth.currentUser;
  if (!user) {
    throw new Error('Sign in required.');
  }
  const token = await user.getIdToken();
  const headers = new Headers(init.headers);
  headers.set('Authorization', `Bearer ${token}`);
  headers.set('X-Requested-With', 'CipherPix');

  const totpToken = getTotpSessionToken();
  if (totpToken) {
    headers.set('X-2FA-Token', totpToken);
  }

  return executeWithCsrfRetry(input, init, headers);
}

export async function csrfFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set('X-Requested-With', 'CipherPix');

  const token = await getOptionalIdToken();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
    const totpToken = getTotpSessionToken();
    if (totpToken) {
      headers.set('X-2FA-Token', totpToken);
    }
  }

  return executeWithCsrfRetry(input, init, headers);
}

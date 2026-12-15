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

const TOTP_SESSION_STORAGE_KEY = 'cipherpix_2fa_session_token';
let memoryTotpToken: string | null = null;

export function getTotpSessionToken(): string | null {
  if (memoryTotpToken) return memoryTotpToken;
  try {
    const stored = sessionStorage.getItem(TOTP_SESSION_STORAGE_KEY);
    if (stored) {
      memoryTotpToken = stored;
      return stored;
    }
  } catch {
    // Ignore storage access errors
  }
  return null;
}

export function setTotpSessionToken(token: string | null): void {
  memoryTotpToken = token;
  try {
    if (token) {
      sessionStorage.setItem(TOTP_SESSION_STORAGE_KEY, token);
    } else {
      sessionStorage.removeItem(TOTP_SESSION_STORAGE_KEY);
    }
  } catch {
    // Ignore storage access errors
  }
}

export const signInWithGoogle = () => signInWithPopup(auth, googleAuthProvider);
export const logOut = async () => {
  setTotpSessionToken(null);
  return signOut(auth);
};
export { onAuthStateChanged, type User };

let cachedCsrfToken: string | null = null;

async function getCsrfToken(): Promise<string> {
  if (cachedCsrfToken) return cachedCsrfToken;
  const res = await fetch('/api/csrf-token');
  if (!res.ok) throw new Error('Unable to acquire CSRF token.');
  const data = (await res.json()) as { csrfToken: string };
  cachedCsrfToken = data.csrfToken;
  return cachedCsrfToken;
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

  const method = (init.method ?? 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    const csrf = await getCsrfToken();
    headers.set('X-CSRF-Token', csrf);
  }
  if (typeof init.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  return fetch(input, { ...init, headers });
}

export async function csrfFetch(input: string, init: RequestInit = {}): Promise<Response> {
  await auth.authStateReady();
  const user = auth.currentUser;
  const headers = new Headers(init.headers);
  headers.set('X-Requested-With', 'CipherPix');

  if (user) {
    const token = await user.getIdToken();
    headers.set('Authorization', `Bearer ${token}`);
    const totpToken = getTotpSessionToken();
    if (totpToken) {
      headers.set('X-2FA-Token', totpToken);
    }
  }

  const method = (init.method ?? 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    const csrf = await getCsrfToken();
    headers.set('X-CSRF-Token', csrf);
  }
  if (typeof init.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  return fetch(input, { ...init, headers });
}

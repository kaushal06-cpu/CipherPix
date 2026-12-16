import { fromBase64Url } from '../crypto/cipher';

const BASE64URL_KEY_REGEX = /^[A-Za-z0-9\-_]+={0,2}$/;
const LINK_FRAGMENT_KEY_BYTES = 32;

/**
 * Extracts the `#k=...` secret key from a URL hash string using URLSearchParams,
 * without mutating the underlying cryptographic base64url bytes.
 */
export function extractFragmentKeyFromHash(hash: string): string | null {
  if (!hash) return null;
  const raw = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!raw) return null;
  const params = new URLSearchParams(raw);
  const key = params.get('k');
  if (!key) return null;
  const trimmed = key.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Normalizes manual or URL-copied fragment key input (e.g., trimming whitespace
 * or extracting `k` if the user pasted `#k=...`, `k=...`, or a full share URL)
 * without altering the key's actual cryptographic bytes.
 */
export function normalizeFragmentKeyInput(rawInput: string): string {
  const trimmed = rawInput.trim().replace(/^['"]|['"]$/g, '').trim();
  if (!trimmed) return '';

  const hashIdx = trimmed.indexOf('#');
  if (hashIdx !== -1) {
    const extracted = extractFragmentKeyFromHash(trimmed.slice(hashIdx));
    if (extracted) return extracted;
  }

  if (/^k=/i.test(trimmed)) {
    const params = new URLSearchParams(trimmed);
    const extracted = params.get('k');
    if (extracted) return extracted.trim();
  }

  return trimmed;
}

export type FragmentKeyValidationResult =
  | { valid: true; normalizedKey: string }
  | { valid: false; error: string };

/**
 * Normalizes and validates a link fragment key without changing its cryptographic bytes.
 */
export function validateLinkFragmentKey(rawInput: string): FragmentKeyValidationResult {
  const normalizedKey = normalizeFragmentKeyInput(rawInput);
  if (!normalizedKey) {
    return {
      valid: false,
      error: 'Missing #k fragment decryption key from the secure link.',
    };
  }

  if (!BASE64URL_KEY_REGEX.test(normalizedKey)) {
    return {
      valid: false,
      error: 'Invalid #k fragment key format. Expected a base64url decryption key.',
    };
  }

  try {
    const decoded = fromBase64Url(normalizedKey);
    const byteLength = decoded.length;
    decoded.fill(0);
    if (byteLength !== LINK_FRAGMENT_KEY_BYTES) {
      return {
        valid: false,
        error: 'Invalid link decryption key length.',
      };
    }
  } catch {
    return {
      valid: false,
      error: 'Invalid #k fragment decryption key.',
    };
  }

  return { valid: true, normalizedKey };
}

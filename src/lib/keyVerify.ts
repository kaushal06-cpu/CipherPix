import crypto from 'node:crypto';

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

export function verifySpkiAndFingerprint(
  publicKeySpkiBase64: string,
  claimedFingerprint?: string,
): { valid: true; canonicalFingerprint: string } | { valid: false; error: string } {
  if (
    typeof publicKeySpkiBase64 !== 'string' ||
    publicKeySpkiBase64.length < 40 ||
    publicKeySpkiBase64.length > 2048
  ) {
    return { valid: false, error: 'Public key SPKI payload has invalid length.' };
  }

  const cleanB64 = publicKeySpkiBase64.trim();
  if (!/^[A-Za-z0-9+/=]+$/.test(cleanB64)) {
    return { valid: false, error: 'Public key SPKI must be valid Base64.' };
  }

  const spkiBuf = Buffer.from(cleanB64, 'base64');
  // Validate that DER bytes represent a genuine EC P-256 SPKI public key
  try {
    const keyObj = crypto.createPublicKey({
      key: spkiBuf,
      format: 'der',
      type: 'spki',
    });
    const details = keyObj.asymmetricKeyDetails;
    if (keyObj.asymmetricKeyType !== 'ec' || details?.namedCurve !== 'prime256v1') {
      return { valid: false, error: 'Public key must be an ECDH P-256 (prime256v1) SPKI key.' };
    }
  } catch {
    return { valid: false, error: 'Invalid DER SPKI public key.' };
  }

  const hex = crypto.createHash('sha256').update(spkiBuf).digest('hex').toUpperCase();
  const canonicalFingerprint = hex.match(/.{1,4}/g)?.join(' ') ?? hex;

  if (claimedFingerprint !== undefined) {
    const normalizedClaim = claimedFingerprint.trim().toUpperCase().replace(/\s+/g, '');
    const normalizedCanonical = hex;
    if (normalizedClaim !== normalizedCanonical) {
      return {
        valid: false,
        error: 'Public key fingerprint does not match SHA-256 of the provided SPKI key.',
      };
    }
  }

  return { valid: true, canonicalFingerprint };
}

export function isValidPngBuffer(buf: Buffer): boolean {
  if (buf.length < 67) return false; // Minimum valid PNG size
  return buf.subarray(0, 8).equals(PNG_MAGIC);
}

export function isValidUsername(username: string): boolean {
  return /^[a-z0-9._-]{3,32}$/.test(username);
}

export function isSafeWebhookUrl(rawUrl: string, allowHttpInDev = false): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && !(allowHttpInDev && parsed.protocol === 'http:')) {
      return false;
    }

    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (
      host === 'localhost' ||
      host === '::1' ||
      host.endsWith('.local') ||
      host.endsWith('.internal')
    ) {
      return false;
    }

    // Block private/loopback/link-local IPv4 ranges
    const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4Match) {
      const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
      if (
        a === 127 ||
        a === 10 ||
        a === 0 ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168)
      ) {
        return false;
      }
    }

    return true;
  } catch {
    return false;
  }
}

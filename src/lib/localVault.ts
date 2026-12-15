import type { EncryptedPrivateKeyBackup } from '../crypto/cipher';

const VAULT_STORAGE_KEY = 'cipherpix_device_vault_v1';
const LOCAL_CONTACTS_KEY = 'cipherpix_local_contacts_v1';

export interface LocalContact {
  id: string;
  label: string;
  handleOrEmail: string;
  publicKeySpki: string;
  keyFingerprint: string;
  verified: boolean;
  createdAt: string;
}

export function loadEncryptedVaultFromDevice(): EncryptedPrivateKeyBackup | null {
  try {
    const raw = localStorage.getItem(VAULT_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as EncryptedPrivateKeyBackup;
    if (parsed.version !== 1 || !parsed.wrappedKey || !parsed.publicKeySpki) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function saveEncryptedVaultToDevice(backup: EncryptedPrivateKeyBackup): void {
  localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(backup));
}

export function clearDeviceVault(): void {
  localStorage.removeItem(VAULT_STORAGE_KEY);
}

export function loadLocalContacts(): LocalContact[] {
  try {
    const raw = localStorage.getItem(LOCAL_CONTACTS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as LocalContact[]) : [];
  } catch {
    return [];
  }
}

export function saveLocalContacts(contacts: LocalContact[]): void {
  localStorage.setItem(LOCAL_CONTACTS_KEY, JSON.stringify(contacts));
}

import { isValidEvent } from './ledger';
import type { KeyLifecycleEvent, LedgerEntry, PublicIdentity } from './types';

/**
 * Browser persistence. Only PUBLIC records are stored: identity public keys,
 * signed ledger entries, and key lifecycle (enrol/revoke) history.
 * Private keys are never passed to this module.
 */
export const IDENTITY_STORAGE_KEY = 'sih26237.public-identities.v1';
export const LEDGER_STORAGE_KEY = 'sih26237.ledger.v1';
export const KEY_EVENTS_STORAGE_KEY = 'sih26237.key-lifecycle.v1';

export type PersistedState = {
  identities: PublicIdentity[];
  ledger: LedgerEntry[];
  keyEvents: KeyLifecycleEvent[];
  error: string;
};

type KeyValueStore = Pick<Storage, 'getItem' | 'setItem'>;

const FORBIDDEN_KEYS = ['kemSecretKey', 'signatureSecretKey', 'secretKey', 'privateKey'];

export function isPublicIdentityRecord(value: unknown): value is PublicIdentity {
  if (!value || typeof value !== 'object') return false;
  const identity = value as Partial<PublicIdentity>;
  return typeof identity.id === 'string' &&
    typeof identity.label === 'string' &&
    typeof identity.keyId === 'string' && /^[a-f0-9]{24}$/.test(identity.keyId) &&
    typeof identity.kemPublicKey === 'string' &&
    typeof identity.signaturePublicKey === 'string' &&
    typeof identity.revoked === 'boolean' &&
    typeof identity.createdAt === 'string';
}

export function isLedgerEntryRecord(value: unknown): value is LedgerEntry {
  if (!value || typeof value !== 'object') return false;
  const entry = value as Partial<LedgerEntry>;
  return Number.isSafeInteger(entry.sequence) &&
    typeof entry.previousHash === 'string' && /^[a-f0-9]{64}$/.test(entry.previousHash) &&
    typeof entry.signature === 'string' &&
    typeof entry.signerPublicKey === 'string' &&
    typeof entry.entryHash === 'string' && /^[a-f0-9]{64}$/.test(entry.entryHash) &&
    isValidEvent(entry.event);
}

export function isKeyLifecycleEvent(value: unknown): value is KeyLifecycleEvent {
  if (!value || typeof value !== 'object') return false;
  const event = value as Partial<KeyLifecycleEvent>;
  return event.schema === 'sih26237.key-lifecycle.v1' &&
    typeof event.id === 'string' &&
    typeof event.keyId === 'string' && /^[a-f0-9]{24}$/.test(event.keyId) &&
    typeof event.label === 'string' &&
    (event.action === 'enrolled' || event.action === 'revoked' || event.action === 'reauthorized') &&
    typeof event.at === 'string';
}

export function loadPersistedState(store: KeyValueStore): PersistedState {
  try {
    const identities: unknown = JSON.parse(store.getItem(IDENTITY_STORAGE_KEY) ?? '[]');
    const ledger: unknown = JSON.parse(store.getItem(LEDGER_STORAGE_KEY) ?? '[]');
    const keyEvents: unknown = JSON.parse(store.getItem(KEY_EVENTS_STORAGE_KEY) ?? '[]');
    if (
      !Array.isArray(identities) || !identities.every(isPublicIdentityRecord) ||
      !Array.isArray(ledger) || !ledger.every(isLedgerEntryRecord) ||
      !Array.isArray(keyEvents) || !keyEvents.every(isKeyLifecycleEvent)
    ) throw new Error('Stored records are malformed; they were not overwritten.');
    return { identities, ledger, keyEvents, error: '' };
  } catch (error) {
    return {
      identities: [],
      ledger: [],
      keyEvents: [],
      error: `Local browser storage could not be read: ${error instanceof Error ? error.message : 'unknown error'}`,
    };
  }
}

/** Strips any private-key-shaped field defensively before serialising. */
export function toPublicRecord<T extends object>(value: T): T {
  const copy: Record<string, unknown> = { ...(value as Record<string, unknown>) };
  for (const key of FORBIDDEN_KEYS) delete copy[key];
  return copy as T;
}

export function savePersistedState(
  store: KeyValueStore,
  state: Omit<PersistedState, 'error'>,
): void {
  store.setItem(IDENTITY_STORAGE_KEY, JSON.stringify(state.identities.map(toPublicRecord)));
  store.setItem(LEDGER_STORAGE_KEY, JSON.stringify(state.ledger));
  store.setItem(KEY_EVENTS_STORAGE_KEY, JSON.stringify(state.keyEvents));
}

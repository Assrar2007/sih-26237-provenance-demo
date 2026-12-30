import { fromBase64 } from './encoding';
import { decodeSignature, verifyEventSignature } from './crypto';
import type { EntryVerificationState, LedgerEntry, PublicIdentity } from './types';
import { canonicalJson, encoder, sha256Hex } from './encoding';

export type LedgerFilters = {
  text: string;
  eventId: string;
  recipientKeyId: string;
  document: string;
  state: EntryVerificationState | 'all';
};

export const emptyFilters: LedgerFilters = { text: '', eventId: '', recipientKeyId: '', document: '', state: 'all' };

/**
 * Per-entry verification: signature against the enrolled key and the local
 * hash link to the previous entry. Chain-level validation is separate
 * (validateLedger); this lets the UI show exactly which entries need review.
 */
export async function assessEntries(entries: LedgerEntry[], identities: PublicIdentity[]): Promise<Map<string, EntryVerificationState>> {
  const byKey = new Map(identities.map((identity) => [identity.keyId, identity]));
  const result = new Map<string, EntryVerificationState>();
  let previous = '0'.repeat(64);
  for (const entry of entries) {
    const identity = byKey.get(entry.event.recipientKeyId);
    let state: EntryVerificationState;
    const unsigned = { sequence: entry.sequence, previousHash: entry.previousHash, event: entry.event, signature: entry.signature, signerPublicKey: entry.signerPublicKey };
    const hashOk = entry.previousHash === previous && (await sha256Hex(encoder.encode(canonicalJson(unsigned)))) === entry.entryHash;
    if (!identity || identity.signaturePublicKey !== entry.signerPublicKey) state = 'unknown-key';
    else {
      let valid = false;
      try {
        valid = verifyEventSignature(entry.event, decodeSignature(entry.signature), fromBase64(identity.signaturePublicKey));
      } catch {
        valid = false;
      }
      state = !valid ? 'invalid-signature' : hashOk ? 'verified' : 'chain-break';
    }
    result.set(entry.event.eventId, state);
    previous = entry.entryHash;
  }
  return result;
}

export function filterLedger(
  entries: LedgerEntry[],
  filters: LedgerFilters,
  states: Map<string, EntryVerificationState>,
  identities: PublicIdentity[] = [],
): LedgerEntry[] {
  const labels = new Map(identities.map((identity) => [identity.keyId, identity.label.toLowerCase()]));
  const text = filters.text.trim().toLowerCase();
  const eventId = filters.eventId.trim().toLowerCase();
  const keyId = filters.recipientKeyId.trim().toLowerCase();
  const doc = filters.document.trim().toLowerCase();
  return entries.filter((entry) => {
    const { event } = entry;
    if (eventId && !event.eventId.includes(eventId)) return false;
    if (keyId && !event.recipientKeyId.includes(keyId)) return false;
    if (doc && !event.documentId.includes(doc) && !event.documentDigest.includes(doc)) return false;
    if (filters.state !== 'all' && states.get(event.eventId) !== filters.state) return false;
    if (text) {
      const haystack = [
        event.eventId, event.documentId, event.documentDigest, event.recipientKeyId,
        event.sessionId, String(event.sequence), entry.entryHash, labels.get(event.recipientKeyId) ?? '',
      ].join(' ').toLowerCase();
      if (!haystack.includes(text)) return false;
    }
    return true;
  });
}

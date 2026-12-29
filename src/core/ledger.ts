import { canonicalJson, encoder, fromBase64, sha256Hex, toBase64 } from './encoding';
import { decodeSignature, fingerprintPublicIdentity, verifyEventSignature } from './crypto';
import type { DecryptionEvent, LedgerEntry, LedgerValidation, PublicIdentity } from './types';

const ZERO_HASH = '0'.repeat(64);

export async function appendSignedEvent(
  event: DecryptionEvent,
  signature: Uint8Array,
  signer: PublicIdentity,
  entries: LedgerEntry[],
  identities: PublicIdentity[] = [signer],
): Promise<LedgerEntry> {
  if (!isValidEvent(event)) throw new Error('Malformed decryption event; ledger append rejected.');
  if (signer.revoked) throw new Error('Revoked identities cannot append ledger events.');
  if (event.recipientKeyId !== signer.keyId) throw new Error('Event signer key does not match the recipient key ID.');
  if (await fingerprintPublicIdentity(signer) !== signer.keyId) throw new Error('Signer public-key fingerprint does not match its key ID.');
  const currentChain = await validateLedger(entries, identities);
  if (!currentChain.valid) throw new Error(`Existing ledger is invalid; append rejected. ${currentChain.error ?? ''}`.trim());
  if (event.sequence !== entries.length + 1) throw new Error('Event sequence does not match the next ledger position.');
  if (entries.some((entry) => entry.event.eventId === event.eventId)) throw new Error('Duplicate event ID; ledger append rejected.');
  if (!verifyEventSignature(event, signature, fromBase64(signer.signaturePublicKey))) {
    throw new Error('Invalid ML-DSA signature; ledger append rejected.');
  }
  const unsigned = {
    sequence: event.sequence,
    previousHash: entries.at(-1)?.entryHash ?? ZERO_HASH,
    event,
    signature: toBase64(signature),
    signerPublicKey: signer.signaturePublicKey,
  };
  return { ...unsigned, entryHash: await sha256Hex(encoder.encode(canonicalJson(unsigned))) };
}

export async function validateLedger(
  entries: LedgerEntry[],
  identities: PublicIdentity[],
): Promise<LedgerValidation> {
  let expectedPrevious = ZERO_HASH;
  const identityByKey = new Map(identities.map((identity) => [identity.keyId, identity]));
  if (identityByKey.size !== identities.length) return { valid: false, checkedEntries: 0, error: 'Duplicate key IDs in the public identity registry.' };
  const seenEvents = new Set<string>();
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    if (
      !entry ||
      !isValidEvent(entry.event) ||
      entry.sequence !== index + 1 ||
      entry.event.sequence !== entry.sequence ||
      entry.previousHash !== expectedPrevious
    ) {
      return { valid: false, checkedEntries: index, error: `Broken sequence or previous-hash link at entry ${index + 1}.` };
    }
    if (seenEvents.has(entry.event.eventId)) {
      return { valid: false, checkedEntries: index, error: `Duplicate event at entry ${index + 1}.` };
    }
    seenEvents.add(entry.event.eventId);
    const unsigned = {
      sequence: entry.sequence,
      previousHash: entry.previousHash,
      event: entry.event,
      signature: entry.signature,
      signerPublicKey: entry.signerPublicKey,
    };
    const computedHash = await sha256Hex(encoder.encode(canonicalJson(unsigned)));
    if (computedHash !== entry.entryHash) {
      return { valid: false, checkedEntries: index, error: `Entry hash mismatch at entry ${index + 1}.` };
    }
    const identity = identityByKey.get(entry.event.recipientKeyId);
    if (!identity || identity.signaturePublicKey !== entry.signerPublicKey) {
      return { valid: false, checkedEntries: index, error: `Unknown or mismatched signer key at entry ${index + 1}.` };
    }
    if (await fingerprintPublicIdentity(identity) !== identity.keyId) {
      return { valid: false, checkedEntries: index, error: `Public-key fingerprint mismatch at entry ${index + 1}.` };
    }
    let signatureValid = false;
    try {
      signatureValid = verifyEventSignature(entry.event, decodeSignature(entry.signature), fromBase64(identity.signaturePublicKey));
    } catch {
      signatureValid = false;
    }
    if (!signatureValid) {
      return { valid: false, checkedEntries: index, error: `Invalid event signature at entry ${index + 1}.` };
    }
    expectedPrevious = entry.entryHash;
  }
  return { valid: true, checkedEntries: entries.length };
}

export function isValidEvent(value: unknown): value is DecryptionEvent {
  if (!value || typeof value !== 'object') return false;
  const event = value as Partial<DecryptionEvent>;
  return event.schema === 'sih26237.decryption-event.v1' &&
    typeof event.eventId === 'string' && /^[a-f0-9]{32}$/.test(event.eventId) &&
    typeof event.documentId === 'string' && /^[a-f0-9]{32}$/.test(event.documentId) &&
    typeof event.documentDigest === 'string' && /^[a-f0-9]{64}$/.test(event.documentDigest) &&
    typeof event.sessionId === 'string' && /^[a-f0-9]{32}$/.test(event.sessionId) &&
    typeof event.watermarkCommitment === 'string' && /^[a-f0-9]{64}$/.test(event.watermarkCommitment) &&
    typeof event.recipientKeyId === 'string' && /^[a-f0-9]{24}$/.test(event.recipientKeyId) &&
    event.algorithms?.kem === 'ML-KEM-768' &&
    event.algorithms.signature === 'ML-DSA-65' &&
    event.algorithms.contentCipher === 'AES-256-GCM' &&
    event.algorithms.keyDerivation === 'HKDF-SHA-256' &&
    Number.isSafeInteger(event.sequence) &&
    (event.sequence ?? 0) > 0 &&
    typeof event.timestamp === 'string' &&
    !Number.isNaN(Date.parse(event.timestamp));
}

export async function verifyRecordedEvent(
  event: DecryptionEvent,
  entries: LedgerEntry[],
  identities: PublicIdentity[],
): Promise<{ status: 'verified' | 'invalid-signature' | 'unknown-key' | 'ledger-invalid' | 'no-match'; ledgerValid: boolean; signatureValid: boolean | null }> {
  const entry = entries.find((item) => item.event.eventId === event.eventId);
  if (!entry) return { status: 'no-match', ledgerValid: false, signatureValid: null };
  const signer = identities.find((identity) => identity.keyId === event.recipientKeyId);
  if (!signer || signer.signaturePublicKey !== entry.signerPublicKey) {
    return { status: 'unknown-key', ledgerValid: false, signatureValid: null };
  }
  let signatureValid = false;
  try {
    signatureValid = verifyEventSignature(event, decodeSignature(entry.signature), fromBase64(signer.signaturePublicKey));
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) return { status: 'invalid-signature', ledgerValid: false, signatureValid: false };
  const chain = await validateLedger(entries, identities);
  if (!chain.valid) return { status: 'ledger-invalid', ledgerValid: false, signatureValid: true };
  return {
    status: 'verified',
    ledgerValid: true,
    signatureValid,
  };
}

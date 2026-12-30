export type PublicIdentity = {
  id: string;
  label: string;
  keyId: string;
  kemPublicKey: string;
  signaturePublicKey: string;
  revoked: boolean;
  createdAt: string;
};

export type LocalIdentity = PublicIdentity & {
  kemSecretKey: Uint8Array;
  signatureSecretKey: Uint8Array;
};

export type RecipientEnvelope = {
  recipientKeyId: string;
  kemCiphertext: string;
  wrapSalt: string;
  wrapNonce: string;
  wrappedContentKey: string;
};

export type DistributionPackage = {
  version: 1;
  documentId: string;
  fileName: string;
  mediaType: 'application/pdf';
  originalDigest: string;
  algorithmProfile: {
    kem: 'ML-KEM-768';
    signature: 'ML-DSA-65';
    contentCipher: 'AES-256-GCM';
    keyDerivation: 'HKDF-SHA-256';
  };
  ciphertext: string;
  dataNonce: string;
  createdAt: string;
  envelopes: RecipientEnvelope[];
};

export type DecryptionEvent = {
  schema: 'sih26237.decryption-event.v1';
  eventId: string;
  documentId: string;
  documentDigest: string;
  sessionId: string;
  watermarkCommitment: string;
  recipientKeyId: string;
  algorithms: DistributionPackage['algorithmProfile'];
  sequence: number;
  timestamp: string;
};

export type LedgerEntry = {
  sequence: number;
  previousHash: string;
  event: DecryptionEvent;
  signature: string;
  signerPublicKey: string;
  entryHash: string;
};

export type VerificationReport = {
  status: 'verified' | 'invalid-signature' | 'unknown-key' | 'ledger-invalid' | 'no-match' | 'multiple-match';
  token: string | null;
  matchedEvent: DecryptionEvent | null;
  signatureValid: boolean | null;
  ledgerValid: boolean;
  warnings: string[];
};

export type LedgerValidation = {
  valid: boolean;
  checkedEntries: number;
  error?: string;
};

export type VerificationOutcome = {
  id: string;
  at: string;
  fileName: string;
  status: VerificationReport['status'];
};

export type KeyLifecycleEvent = {
  schema: 'sih26237.key-lifecycle.v1';
  id: string;
  keyId: string;
  label: string;
  action: 'enrolled' | 'revoked' | 'reauthorized';
  at: string;
};

export type SessionPackageRecord = {
  pkg: DistributionPackage;
  origin: 'created' | 'imported';
  sourceName: string;
  addedAt: string;
  exportedAt: string | null;
};

export type EntryVerificationState = 'verified' | 'invalid-signature' | 'unknown-key' | 'chain-break';

import type { DistributionPackage, PublicIdentity, SessionPackageRecord } from './types';

export type PackageStatus = 'created' | 'exported' | 'imported' | 'opened';

export type EnvelopeSummary = {
  recipientKeyId: string;
  recipientLabel: string | null;
  recipientRevoked: boolean | null;
  kemCiphertextBytes: number;
  wrappedKeyBytes: number;
  decryptedEvents: number;
};

export type PackageSummary = {
  documentId: string;
  fileName: string;
  digest: string;
  createdAt: string;
  ciphertextBytes: number;
  envelopeCount: number;
  algorithmProfile: DistributionPackage['algorithmProfile'];
  origin: SessionPackageRecord['origin'];
  status: PackageStatus;
  envelopes: EnvelopeSummary[];
};

/** Adds or refreshes a package in the session-only history (newest first). */
export function upsertPackage(
  history: SessionPackageRecord[],
  pkg: DistributionPackage,
  origin: SessionPackageRecord['origin'],
  sourceName: string,
  now = new Date().toISOString(),
): SessionPackageRecord[] {
  const existing = history.find((item) => item.pkg.documentId === pkg.documentId);
  const record: SessionPackageRecord = existing
    ? { ...existing, pkg }
    : { pkg, origin, sourceName, addedAt: now, exportedAt: null };
  return [record, ...history.filter((item) => item.pkg.documentId !== pkg.documentId)];
}

export function markExported(history: SessionPackageRecord[], documentId: string, now = new Date().toISOString()): SessionPackageRecord[] {
  return history.map((item) => item.pkg.documentId === documentId ? { ...item, exportedAt: now } : item);
}

function base64Length(value: string): number {
  const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  return Math.max(0, (value.length / 4) * 3 - padding);
}

/**
 * Public, display-safe summary. Contains key IDs and sizes only — never the
 * KEM ciphertext body, wrapped key, or anything private.
 */
export function summarizePackage(
  record: SessionPackageRecord,
  identities: PublicIdentity[],
  decryptionCounts: Map<string, number> = new Map(),
): PackageSummary {
  const { pkg } = record;
  const byKey = new Map(identities.map((identity) => [identity.keyId, identity]));
  const envelopes = pkg.envelopes.map((envelope) => {
    const identity = byKey.get(envelope.recipientKeyId);
    return {
      recipientKeyId: envelope.recipientKeyId,
      recipientLabel: identity?.label ?? null,
      recipientRevoked: identity ? identity.revoked : null,
      kemCiphertextBytes: base64Length(envelope.kemCiphertext),
      wrappedKeyBytes: base64Length(envelope.wrappedContentKey),
      decryptedEvents: decryptionCounts.get(`${pkg.documentId}:${envelope.recipientKeyId}`) ?? 0,
    };
  });
  const opened = envelopes.some((envelope) => envelope.decryptedEvents > 0);
  const status: PackageStatus = opened ? 'opened' : record.exportedAt ? 'exported' : record.origin === 'imported' ? 'imported' : 'created';
  return {
    documentId: pkg.documentId,
    fileName: pkg.fileName,
    digest: pkg.originalDigest,
    createdAt: pkg.createdAt,
    ciphertextBytes: base64Length(pkg.ciphertext),
    envelopeCount: pkg.envelopes.length,
    algorithmProfile: pkg.algorithmProfile,
    origin: record.origin,
    status,
    envelopes,
  };
}

export function decryptionCountsFromLedger(entries: { event: { documentId: string; recipientKeyId: string } }[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const { event } of entries) {
    const key = `${event.documentId}:${event.recipientKeyId}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}

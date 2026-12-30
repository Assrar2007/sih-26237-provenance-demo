import { ATTRIBUTION_CAVEAT, WATERMARK_CAVEAT, type ForensicResult } from './forensics';
import { toPublicRecord } from './storage';
import type { LedgerEntry, LedgerValidation, PublicIdentity } from './types';

export const REPORT_SCHEMA = 'sih26237.evidence-report.v2';

export type EvidenceReport = ReturnType<typeof buildEvidenceReport>;

export function buildEvidenceReport(input: {
  result: ForensicResult;
  inspectedFile: string | null;
  ledger: LedgerEntry[];
  identities: PublicIdentity[];
  chain: LedgerValidation | null;
  providerName: string;
  includeToken?: boolean;
  generatedAt?: string;
}) {
  const { result } = input;
  const entry = result.matchedEvent ? input.ledger.find((item) => item.event.eventId === result.matchedEvent?.eventId) ?? null : null;
  const signer = entry ? input.identities.find((identity) => identity.keyId === entry.event.recipientKeyId) ?? null : null;
  return {
    schemaVersion: REPORT_SCHEMA,
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    inspectedFile: { name: input.inspectedFile, sha256: result.fileDigest },
    outcome: {
      status: result.status,
      markerExtraction: result.extraction,
      signatureValid: result.signatureValid,
      ledgerValidForMatch: result.ledgerValid,
      warnings: result.warnings,
    },
    marker: {
      present: Boolean(result.token),
      kind: 'visible PDF footer + PDF Keywords metadata token (not invisible, not robust)',
      // The full token is sensitive correlation data; only included on explicit request.
      token: input.includeToken ? result.token : null,
      tokenRedacted: !input.includeToken,
    },
    matchedEvent: entry ? {
      event: entry.event,
      sequence: entry.sequence,
      previousHash: entry.previousHash,
      entryHash: entry.entryHash,
      signature: entry.signature,
      signatureAlgorithm: entry.event.algorithms.signature,
    } : null,
    signerPublicKey: signer ? toPublicRecord({
      keyId: signer.keyId,
      label: signer.label,
      revoked: signer.revoked,
      createdAt: signer.createdAt,
      signaturePublicKey: signer.signaturePublicKey,
      kemPublicKey: signer.kemPublicKey,
    }) : null,
    ledgerValidation: {
      valid: input.chain?.valid ?? false,
      checkedEntries: input.chain?.checkedEntries ?? 0,
      totalEntries: input.ledger.length,
      error: input.chain?.error ?? null,
      headHash: input.ledger.at(-1)?.entryHash ?? null,
      trustModel: 'single-browser localStorage hash chain; tamper-evident against a trusted copy, not immutable, no independent validators',
    },
    provider: { name: input.providerName, fipsValidated: false, audited: false },
    trustCaveats: [
      ATTRIBUTION_CAVEAT,
      WATERMARK_CAVEAT,
      'The ledger lives in one browser profile. A device administrator can rewrite it and the public key registry; compare against an independently held copy.',
      'Enrolled public identity records do not prove real-world identity; this demo provides no identity binding or attestation.',
      'Demo-only PQC provider: not FIPS-validated, not audited. Synthetic data only.',
      'This report contains no private keys.',
    ],
  };
}

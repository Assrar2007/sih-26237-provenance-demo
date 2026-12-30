import type { LedgerEntry, LedgerValidation, PublicIdentity, SessionPackageRecord, VerificationOutcome } from './types';

export type IntegrityState = 'checking' | 'valid' | 'needs-review';
export type StepState = 'done' | 'current' | 'todo';

export type DashboardData = {
  identities: { total: number; active: number; revoked: number; privateLoaded: number };
  distributions: number;
  ledgerEntries: number;
  integrity: IntegrityState;
  integrityDetail: string;
  verifications: { total: number; verified: number; noMatch: number; problems: number; recent: VerificationOutcome[] };
  steps: { id: string; title: string; detail: string; state: StepState; target: string }[];
  attention: { tone: 'warn' | 'info'; text: string; target: string }[];
};

export function computeDashboard(input: {
  identities: PublicIdentity[];
  privateKeyIds: Set<string>;
  packages: SessionPackageRecord[];
  ledger: LedgerEntry[];
  chain: LedgerValidation | null;
  verifications: VerificationOutcome[];
  storageError?: string;
}): DashboardData {
  const { identities, privateKeyIds, packages, ledger, chain, verifications } = input;
  const active = identities.filter((identity) => !identity.revoked);
  const privateLoaded = active.filter((identity) => privateKeyIds.has(identity.keyId)).length;
  const integrity: IntegrityState = chain === null ? 'checking' : chain.valid ? 'valid' : 'needs-review';
  const verified = verifications.filter((item) => item.status === 'verified').length;
  const noMatch = verifications.filter((item) => item.status === 'no-match').length;

  const sessionDecryptions = ledger.filter((entry) => packages.some((record) => record.pkg.documentId === entry.event.documentId));
  const done = [
    privateLoaded > 0,
    packages.length > 0,
    sessionDecryptions.length > 0,
    sessionDecryptions.length > 0 && integrity === 'valid',
    verifications.length > 0,
  ];
  const firstOpen = done.indexOf(false);
  const meta = [
    ['identities', 'Enroll identities', 'Generate ML-KEM + ML-DSA key pairs held in page memory.', 'keys'],
    ['distribute', 'Create a distribution', 'Encrypt a synthetic PDF once, one envelope per recipient.', 'distributions'],
    ['decrypt', 'Decrypt at the recipient desk', 'Open an envelope, add the session marker, sign the receipt.', 'recipient'],
    ['ledger', 'Review the ledger', 'Confirm the signed event and validate the hash chain.', 'ledger'],
    ['verify', 'Forensic verification', 'Extract the marker from the marked copy and match it.', 'verify'],
  ] as const;
  const steps = meta.map(([id, title, detail, target], index) => ({
    id, title, detail, target,
    state: (done[index] ? 'done' : index === firstOpen ? 'current' : 'todo') as StepState,
  }));

  const attention: DashboardData['attention'] = [];
  if (input.storageError) attention.push({ tone: 'warn', text: input.storageError, target: 'overview' });
  if (integrity === 'needs-review') attention.push({ tone: 'warn', text: `Ledger chain needs review: ${chain?.error ?? 'validation failed'}`, target: 'ledger' });
  const orphaned = active.filter((identity) => !privateKeyIds.has(identity.keyId)).length;
  if (orphaned > 0) attention.push({ tone: 'info', text: `${orphaned} active identit${orphaned === 1 ? 'y has' : 'ies have'} no private key in this session (cleared on reload). They can receive packages but not decrypt here.`, target: 'keys' });
  const problems = verifications.filter((item) => item.status !== 'verified' && item.status !== 'no-match').length;
  if (problems > 0) attention.push({ tone: 'warn', text: `${problems} forensic check${problems === 1 ? '' : 's'} returned a signature, key, ledger, or ambiguity problem.`, target: 'verify' });
  const unexported = packages.filter((record) => record.origin === 'created' && !record.exportedAt).length;
  if (unexported > 0) attention.push({ tone: 'info', text: `${unexported} session package${unexported === 1 ? ' has' : 's have'} not been exported; session packages are lost on reload.`, target: 'distributions' });

  return {
    identities: { total: identities.length, active: active.length, revoked: identities.length - active.length, privateLoaded },
    distributions: packages.filter((record) => record.origin === 'created').length,
    ledgerEntries: ledger.length,
    integrity,
    integrityDetail: chain === null ? 'Validating signatures and hash links…' : chain.valid ? `${chain.checkedEntries} entr${chain.checkedEntries === 1 ? 'y' : 'ies'} checked` : chain.error ?? 'Validation failed',
    verifications: { total: verifications.length, verified, noMatch, problems, recent: verifications.slice(0, 5) },
    steps,
    attention,
  };
}

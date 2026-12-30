import { beforeAll, describe, expect, it } from 'vitest';
import { createDecryptionEvent, createDistribution, createIdentity, publicIdentity, signEvent } from './crypto';
import { toBase64 } from './encoding';
import { appendSignedEvent, validateLedger } from './ledger';
import { applySessionWatermark, createSamplePdf } from './watermark';
import { computeDashboard } from './dashboard';
import { decryptionCountsFromLedger, markExported, summarizePackage, upsertPackage } from './packageHistory';
import { assessEntries, emptyFilters, filterLedger } from './ledgerQuery';
import { inspectPdf, maskToken } from './forensics';
import { buildEvidenceReport, REPORT_SCHEMA } from './report';
import { LAB_CASES, runAllLabCases, describeEmbedding } from './watermarkLab';
import { lifecycleEvent, wasRevokedAt } from './keyLifecycle';
import { loadPersistedState, savePersistedState, KEY_EVENTS_STORAGE_KEY, IDENTITY_STORAGE_KEY } from './storage';
import type { DistributionPackage, LedgerEntry, LocalIdentity, PublicIdentity, SessionPackageRecord } from './types';

let alice: LocalIdentity;
let bob: LocalIdentity;
let registry: PublicIdentity[];
let pkg: DistributionPackage;
let ledger: LedgerEntry[];
let marked: { bytes: Uint8Array; token: string; commitment: string };

beforeAll(async () => {
  [alice, bob] = await Promise.all([createIdentity('Synthetic Alice'), createIdentity('Synthetic Bob')]);
  registry = [publicIdentity(alice), publicIdentity(bob)];
  pkg = await createDistribution('synthetic.pdf', await createSamplePdf(), registry);
  marked = await applySessionWatermark(await createSamplePdf());
  const e1 = createDecryptionEvent(pkg, alice, marked.commitment, 1);
  const entry1 = await appendSignedEvent(e1, signEvent(e1, alice), registry[0], [], registry);
  const other = await applySessionWatermark(await createSamplePdf());
  const e2 = createDecryptionEvent(pkg, bob, other.commitment, 2);
  const entry2 = await appendSignedEvent(e2, signEvent(e2, bob), registry[1], [entry1], registry);
  ledger = [entry1, entry2];
});

function memoryStore() {
  const data = new Map<string, string>();
  return { getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => void data.set(k, v), data };
}

describe('dashboard data', () => {
  it('counts identities, keys, packages, ledger and verification outcomes accurately', () => {
    const revokedRegistry = [registry[0], { ...registry[1], revoked: true }];
    const packages = upsertPackage([], pkg, 'created', 'synthetic.pdf');
    const data = computeDashboard({
      identities: revokedRegistry,
      privateKeyIds: new Set([alice.keyId]),
      packages,
      ledger,
      chain: { valid: true, checkedEntries: 2 },
      verifications: [
        { id: '1', at: 'x', fileName: 'a.pdf', status: 'verified' },
        { id: '2', at: 'y', fileName: 'b.pdf', status: 'no-match' },
        { id: '3', at: 'z', fileName: 'c.pdf', status: 'invalid-signature' },
      ],
    });
    expect(data.identities).toEqual({ total: 2, active: 1, revoked: 1, privateLoaded: 1 });
    expect(data.distributions).toBe(1);
    expect(data.ledgerEntries).toBe(2);
    expect(data.integrity).toBe('valid');
    expect(data.verifications).toMatchObject({ total: 3, verified: 1, noMatch: 1, problems: 1 });
    expect(data.steps.map((s) => s.state)).toEqual(['done', 'done', 'done', 'done', 'done']);
    expect(data.attention.some((a) => a.target === 'verify')).toBe(true);
    expect(data.attention.some((a) => a.target === 'distributions')).toBe(true);
  });

  it('reports checking/needs-review integrity and the first open step', () => {
    const empty = computeDashboard({ identities: [], privateKeyIds: new Set(), packages: [], ledger: [], chain: null, verifications: [] });
    expect(empty.integrity).toBe('checking');
    expect(empty.steps[0].state).toBe('current');
    expect(empty.steps.slice(1).every((s) => s.state === 'todo')).toBe(true);
    const broken = computeDashboard({ identities: registry, privateKeyIds: new Set(), packages: [], ledger, chain: { valid: false, checkedEntries: 1, error: 'Entry hash mismatch at entry 2.' }, verifications: [] });
    expect(broken.integrity).toBe('needs-review');
    expect(broken.attention[0].text).toContain('Entry hash mismatch');
  });
});

describe('session package history', () => {
  it('keeps newest first, dedupes by document, tracks export and opened status', () => {
    let history: SessionPackageRecord[] = upsertPackage([], pkg, 'created', 'one.pdf', '2026-01-01T00:00:00Z');
    const second = { ...pkg, documentId: 'b'.repeat(32) };
    history = upsertPackage(history, second, 'imported', 'two.json', '2026-01-02T00:00:00Z');
    history = upsertPackage(history, pkg, 'created', 'one.pdf');
    expect(history.map((r) => r.pkg.documentId)).toEqual([pkg.documentId, second.documentId]);
    expect(summarizePackage(history[1], registry).status).toBe('imported');
    expect(summarizePackage(history[0], registry).status).toBe('created');
    history = markExported(history, pkg.documentId);
    expect(summarizePackage(history[0], registry).status).toBe('exported');
    const opened = summarizePackage(history[0], registry, decryptionCountsFromLedger(ledger));
    expect(opened.status).toBe('opened');
    expect(opened.envelopes.map((e) => e.decryptedEvents)).toEqual([1, 1]);
  });

  it('summaries expose envelope metadata but no key material', () => {
    const summary = summarizePackage(upsertPackage([], pkg, 'created', 'x')[0], registry);
    expect(summary.envelopeCount).toBe(2);
    expect(summary.envelopes[0]).toMatchObject({ recipientKeyId: alice.keyId, recipientLabel: 'Synthetic Alice', kemCiphertextBytes: 1088, wrappedKeyBytes: 48 });
    const text = JSON.stringify(summary);
    expect(text).not.toContain(pkg.envelopes[0].kemCiphertext);
    expect(text).not.toContain(pkg.envelopes[0].wrappedContentKey);
    expect(text).not.toContain(toBase64(alice.kemSecretKey.subarray(0, 60)));
  });
});

describe('ledger search and filtering', () => {
  it('assesses each entry and filters by text, ids, document and state', async () => {
    const states = await assessEntries(ledger, registry);
    expect([...states.values()]).toEqual(['verified', 'verified']);
    expect(filterLedger(ledger, emptyFilters, states)).toHaveLength(2);
    expect(filterLedger(ledger, { ...emptyFilters, recipientKeyId: bob.keyId.slice(0, 6) }, states)).toEqual([ledger[1]]);
    expect(filterLedger(ledger, { ...emptyFilters, eventId: ledger[0].event.eventId.slice(4, 12) }, states)).toEqual([ledger[0]]);
    expect(filterLedger(ledger, { ...emptyFilters, document: pkg.originalDigest.slice(0, 10) }, states)).toHaveLength(2);
    expect(filterLedger(ledger, { ...emptyFilters, text: 'synthetic bob' }, states, registry)).toEqual([ledger[1]]);
    expect(filterLedger(ledger, { ...emptyFilters, state: 'invalid-signature' }, states)).toHaveLength(0);
  });

  it('flags a tampered signature and an unknown key per entry', async () => {
    const bad = [ledger[0], { ...ledger[1], signature: toBase64(new Uint8Array(3309)) }];
    const states = await assessEntries(bad, registry);
    expect(states.get(ledger[1].event.eventId)).toBe('invalid-signature');
    expect(filterLedger(bad, { ...emptyFilters, state: 'invalid-signature' }, states)).toHaveLength(1);
    const unknown = await assessEntries(ledger, [registry[0]]);
    expect(unknown.get(ledger[1].event.eventId)).toBe('unknown-key');
  });
});

describe('forensic report contents', () => {
  it('builds a versioned report with digest, event, public key and caveats but no private keys', async () => {
    const chain = await validateLedger(ledger, registry);
    const result = await inspectPdf(marked.bytes, ledger, registry, chain.valid);
    expect(result.status).toBe('verified');
    expect(result.matchedEvent?.eventId).toBe(ledger[0].event.eventId);
    const report = buildEvidenceReport({ result, inspectedFile: 'leak.pdf', ledger, identities: registry, chain, providerName: 'demo' });
    expect(report.schemaVersion).toBe(REPORT_SCHEMA);
    expect(report.inspectedFile.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(report.matchedEvent?.entryHash).toBe(ledger[0].entryHash);
    expect(report.signerPublicKey?.signaturePublicKey).toBe(alice.signaturePublicKey);
    expect(report.ledgerValidation).toMatchObject({ valid: true, checkedEntries: 2, totalEntries: 2 });
    expect(report.provider.fipsValidated).toBe(false);
    expect(report.trustCaveats.join(' ')).toMatch(/does not identify the person/);
    expect(report.marker.token).toBeNull();
    const text = JSON.stringify(report);
    expect(text).not.toMatch(/SecretKey|secretKey|privateKey/);
    expect(text).not.toContain(toBase64(alice.signatureSecretKey.subarray(129, 189)));
    expect(text).not.toContain(marked.token);
    const withToken = buildEvidenceReport({ result, inspectedFile: 'leak.pdf', ledger, identities: registry, chain, providerName: 'demo', includeToken: true });
    expect(withToken.marker.token).toBe(marked.token);
  });

  it('masks tokens and reports missing / unreadable files honestly', async () => {
    expect(maskToken(marked.token)).not.toContain(marked.token.slice(13, 30));
    const plain = await inspectPdf(await createSamplePdf(), ledger, registry, true);
    expect(plain).toMatchObject({ status: 'no-match', extraction: 'missing' });
    const junk = await inspectPdf(new TextEncoder().encode('nope'), ledger, registry, true);
    expect(junk).toMatchObject({ status: 'no-match', extraction: 'unreadable' });
  });
});

describe('watermark lab', () => {
  it('reports each test case truthfully', async () => {
    const results = await runAllLabCases(marked.bytes, marked.token);
    const byId = Object.fromEntries(results.map((r) => [r.id, r]));
    expect(results).toHaveLength(LAB_CASES.length);
    expect(byId.present).toMatchObject({ outcome: 'extracted', matchesOriginal: true });
    expect(byId.resaved).toMatchObject({ outcome: 'extracted', matchesOriginal: true });
    expect(byId['metadata-stripped']).toMatchObject({ outcome: 'missing', footerUntouched: true, matchesOriginal: false });
    expect(byId.ambiguous).toMatchObject({ outcome: 'ambiguous', extractedToken: null });
    expect(byId['invalid-pdf']).toMatchObject({ outcome: 'error', footerUntouched: false });
    const embed = await describeEmbedding(marked.bytes);
    expect(embed.pages).toBe(1);
    expect(embed.keywords).toContain(marked.token);
  });
});

describe('key lifecycle and storage', () => {
  it('records revocation history without touching signed events', () => {
    const events = [
      lifecycleEvent(registry[0], 'enrolled', '2026-01-01T00:00:00Z'),
      lifecycleEvent(registry[0], 'revoked', '2026-01-03T00:00:00Z'),
      lifecycleEvent(registry[0], 'reauthorized', '2026-01-05T00:00:00Z'),
    ];
    expect(wasRevokedAt(events, alice.keyId, '2026-01-02T00:00:00Z')).toBe(false);
    expect(wasRevokedAt(events, alice.keyId, '2026-01-04T00:00:00Z')).toBe(true);
    expect(wasRevokedAt(events, alice.keyId, '2026-01-06T00:00:00Z')).toBe(false);
  });

  it('persists public records only and never private keys', () => {
    const store = memoryStore();
    savePersistedState(store, { identities: [alice as unknown as PublicIdentity], ledger, keyEvents: [lifecycleEvent(alice, 'enrolled')] });
    const raw = [...store.data.values()].join('');
    expect(raw).not.toMatch(/SecretKey/);
    expect(store.data.get(KEY_EVENTS_STORAGE_KEY)).toContain('enrolled');
    const loaded = loadPersistedState(store);
    expect(loaded.error).toBe('');
    expect(loaded.ledger).toHaveLength(2);
    store.setItem(IDENTITY_STORAGE_KEY, '{bad');
    expect(loadPersistedState(store).error).toContain('could not be read');
  });
});

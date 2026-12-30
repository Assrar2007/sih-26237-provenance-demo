import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  createDecryptionEvent,
  createDistribution,
  createIdentity,
  decryptDistribution,
  parseDistribution,
  publicIdentity,
  signEvent,
} from '../../core/crypto';
import { randomId } from '../../core/encoding';
import { computeDashboard } from '../../core/dashboard';
import { inspectPdf, type ForensicResult } from '../../core/forensics';
import { lifecycleEvent } from '../../core/keyLifecycle';
import { appendSignedEvent, validateLedger } from '../../core/ledger';
import { assessEntries } from '../../core/ledgerQuery';
import { markExported, upsertPackage } from '../../core/packageHistory';
import { pqcProvider } from '../../core/pqc/demoProvider';
import { buildEvidenceReport } from '../../core/report';
import { loadPersistedState, savePersistedState } from '../../core/storage';
import { applySessionWatermark, createSamplePdf, isPdfFile } from '../../core/watermark';
import type {
  EntryVerificationState,
  KeyLifecycleEvent,
  LedgerEntry,
  LedgerValidation,
  LocalIdentity,
  PublicIdentity,
  SessionPackageRecord,
  VerificationOutcome,
} from '../../core/types';
import { downloadFile, messageOf, safeFileStem } from '../download';
import type { Screen } from '../routes';

export const MAX_FILE_BYTES = 20 * 1024 * 1024;
export type Notice = { tone: 'success' | 'error' | 'info'; title: string; detail?: string };

export type MarkedCopy = {
  bytes: Uint8Array;
  fileName: string;
  token: string;
  commitment: string;
  eventId: string;
  sequence: number;
  recipientKeyId: string;
};

export type ForensicRun = { result: ForensicResult; fileName: string; at: string };

function memoryStore() {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function useSentinel(navigate: (screen: Screen) => void) {
  const store = memoryStore();
  const [initial] = useState(() => store ? loadPersistedState(store) : { identities: [], ledger: [], keyEvents: [], error: 'Browser storage is unavailable; records will not persist.' });
  const [persistenceEnabled] = useState(!initial.error && Boolean(store));
  const [identities, setIdentities] = useState<PublicIdentity[]>(initial.identities);
  const [ledger, setLedger] = useState<LedgerEntry[]>(initial.ledger);
  const [keyEvents, setKeyEvents] = useState<KeyLifecycleEvent[]>(initial.keyEvents);
  const [storageError, setStorageError] = useState(initial.error);
  const [localIdentities, setLocalIdentities] = useState<LocalIdentity[]>([]);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  // Distribution draft + session history (memory only).
  const [draftFileName, setDraftFileName] = useState<string | null>(null);
  const [draftBytes, setDraftBytes] = useState<Uint8Array | null>(null);
  const [draftRecipients, setDraftRecipients] = useState<string[]>([]);
  const [packages, setPackages] = useState<SessionPackageRecord[]>([]);
  const [selectedPackageId, setSelectedPackageId] = useState<string | null>(null);
  const [importStatus, setImportStatus] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);

  // Recipient desk.
  const [deskPackageId, setDeskPackageId] = useState<string>('');
  const [deskKeyId, setDeskKeyId] = useState('');
  const [markedCopies, setMarkedCopies] = useState<MarkedCopy[]>([]);

  // Forensics.
  const [forensicRun, setForensicRun] = useState<ForensicRun | null>(null);
  const [verifications, setVerifications] = useState<VerificationOutcome[]>([]);

  // Ledger.
  const [chain, setChain] = useState<LedgerValidation | null>(null);
  const [entryStates, setEntryStates] = useState<Map<string, EntryVerificationState>>(new Map());
  const [chainCheckedAt, setChainCheckedAt] = useState<string | null>(null);
  const [ledgerFocus, setLedgerFocus] = useState<string | null>(null);

  const [walkthrough, setWalkthrough] = useState(false);

  const privateKeys = useMemo(() => new Map(localIdentities.map((identity) => [identity.keyId, identity])), [localIdentities]);
  const privateKeyIds = useMemo(() => new Set(privateKeys.keys()), [privateKeys]);

  useEffect(() => {
    if (!persistenceEnabled || !store) return;
    try {
      savePersistedState(store, { identities, ledger, keyEvents });
      setStorageError('');
    } catch (error) {
      setStorageError(`Could not persist local public records: ${messageOf(error)}`);
    }
  }, [identities, ledger, keyEvents, persistenceEnabled, store]);

  const runChainCheck = useCallback(async (entries: LedgerEntry[], registry: PublicIdentity[]) => {
    setChain(null);
    try {
      const [result, states] = await Promise.all([validateLedger(entries, registry), assessEntries(entries, registry)]);
      setChain(result);
      setEntryStates(states);
    } catch (error) {
      setChain({ valid: false, checkedEntries: 0, error: messageOf(error) });
    }
    setChainCheckedAt(new Date().toISOString());
  }, []);

  useEffect(() => {
    void runChainCheck(ledger, identities);
  }, [identities, ledger, runChainCheck]);

  async function run(label: string, action: () => Promise<void>): Promise<boolean> {
    setBusy(label);
    setNotice(null);
    try {
      await action();
      return true;
    } catch (error) {
      setNotice({ tone: 'error', title: 'Action could not be completed', detail: messageOf(error) });
      return false;
    } finally {
      setBusy(null);
    }
  }

  // ---------- Keys ----------
  function addIdentities(created: LocalIdentity[]) {
    setLocalIdentities((items) => [...items, ...created]);
    setIdentities((items) => [...created.map(publicIdentity), ...items.filter((item) => !created.some((c) => c.keyId === item.keyId))]);
    setKeyEvents((items) => [...items, ...created.map((identity) => lifecycleEvent(identity, 'enrolled'))]);
  }

  const enrollIdentity = (label: string) => run('enroll', async () => {
    const identity = await createIdentity(label);
    addIdentities([identity]);
    setNotice({ tone: 'success', title: 'Identity enrolled', detail: `${identity.label} · key ${identity.keyId}. Private keys exist only in this page's memory.` });
  });

  const createDemoIdentities = () => run('demo-keys', async () => {
    const created = [await createIdentity('Demo recipient A'), await createIdentity('Demo recipient B')];
    addIdentities(created);
    setDraftRecipients(created.map((identity) => identity.keyId));
    setDeskKeyId(created[0].keyId);
    setNotice({ tone: 'success', title: 'Two demo identities ready', detail: 'Public keys are registered locally; private keys are held only in page memory.' });
  });

  function toggleRevocation(identity: PublicIdentity) {
    const revoked = !identity.revoked;
    setIdentities((items) => items.map((item) => item.keyId === identity.keyId ? { ...item, revoked } : item));
    setLocalIdentities((items) => items.map((item) => item.keyId === identity.keyId ? { ...item, revoked } : item));
    setKeyEvents((items) => [...items, lifecycleEvent(identity, revoked ? 'revoked' : 'reauthorized')]);
    setDraftRecipients((items) => revoked ? items.filter((key) => key !== identity.keyId) : items);
    setNotice({ tone: 'info', title: revoked ? 'Identity revoked' : 'Identity re-authorized', detail: 'Recorded in key history. Revocation blocks future distribution and decryption; prior signed events are unchanged.' });
  }

  function discardPrivateKeys() {
    for (const identity of localIdentities) {
      identity.kemSecretKey.fill(0);
      identity.signatureSecretKey.fill(0);
    }
    setLocalIdentities([]);
    setDeskKeyId('');
    setNotice({ tone: 'info', title: 'Session private keys discarded', detail: 'This is what a reload does. Public records remain; these identities can no longer decrypt or sign in this browser.' });
  }

  function exportPublicRegistry() {
    downloadFile('sih26237-public-registry.json', JSON.stringify({
      schema: 'sih26237.public-registry.v1',
      exportedAt: new Date().toISOString(),
      note: 'Public keys only. Records do not prove real-world identity.',
      identities,
      keyLifecycle: keyEvents,
    }, null, 2), 'application/json');
  }

  // ---------- Distributions ----------
  async function loadDraftFile(file: File | null) {
    setDraftBytes(null);
    setDraftFileName(null);
    if (!file) return;
    if (!isPdfFile(file)) {
      setNotice({ tone: 'error', title: 'Unsupported file', detail: 'Choose a PDF document. Other formats are not accepted.' });
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setNotice({ tone: 'error', title: 'File is too large', detail: 'The PDF limit is 20 MiB.' });
      return;
    }
    await run('load-pdf', async () => {
      setDraftBytes(new Uint8Array(await file.arrayBuffer()));
      setDraftFileName(file.name);
      setNotice({ tone: 'success', title: 'PDF ready', detail: `${file.name} is loaded locally and has not been uploaded.` });
    });
  }

  const createSyntheticDraft = () => run('sample', async () => {
    setDraftBytes(await createSamplePdf());
    setDraftFileName('sentinel-synthetic-sample.pdf');
    setNotice({ tone: 'success', title: 'Synthetic PDF created', detail: 'A local one-page test document is ready for encryption.' });
  });

  function resetDraft() {
    setDraftBytes(null);
    setDraftFileName(null);
    setSelectedPackageId(null);
    setNotice({ tone: 'info', title: 'New distribution started', detail: 'The session package list is unchanged.' });
  }

  const encryptDraft = () => run('encrypt', async () => {
    if (!draftBytes || !draftFileName) throw new Error('Choose a PDF or create the synthetic sample first.');
    const recipients = identities.filter((identity) => draftRecipients.includes(identity.keyId));
    const pkg = await createDistribution(draftFileName, draftBytes, recipients);
    setPackages((items) => upsertPackage(items, pkg, 'created', draftFileName));
    setSelectedPackageId(pkg.documentId);
    setDeskPackageId(pkg.documentId);
    setNotice({ tone: 'success', title: 'Document encrypted once', detail: `AES-256-GCM ciphertext with ${pkg.envelopes.length} ML-KEM-768 recipient envelope(s). Added to this session's package list.` });
  });

  function exportPackage(documentId: string) {
    const record = packages.find((item) => item.pkg.documentId === documentId);
    if (!record) return;
    downloadFile(`${safeFileStem(record.pkg.fileName)}.sih-package.json`, JSON.stringify(record.pkg, null, 2), 'application/json');
    setPackages((items) => markExported(items, documentId));
    setNotice({ tone: 'success', title: 'Package exported', detail: 'The encrypted package file contains ciphertext and per-recipient envelopes only — no private keys.' });
  }

  async function importPackage(file: File | null): Promise<string | null> {
    setImportStatus(null);
    if (!file) return null;
    if (file.size > 32 * 1024 * 1024) {
      setImportStatus({ tone: 'error', text: `${file.name}: packages must be under 32 MiB.` });
      return null;
    }
    try {
      const pkg = parseDistribution(await file.text());
      setPackages((items) => upsertPackage(items, pkg, 'imported', file.name));
      setSelectedPackageId(pkg.documentId);
      setImportStatus({ tone: 'success', text: `${file.name}: valid package for ${pkg.fileName}, ${pkg.envelopes.length} envelope(s).` });
      return pkg.documentId;
    } catch (error) {
      setImportStatus({ tone: 'error', text: `${file.name} was rejected: ${messageOf(error)}` });
      return null;
    }
  }

  function openAtDesk(documentId: string) {
    const record = packages.find((item) => item.pkg.documentId === documentId);
    setDeskPackageId(documentId);
    const key = record?.pkg.envelopes.find((envelope) => privateKeys.has(envelope.recipientKeyId) && !identities.find((i) => i.keyId === envelope.recipientKeyId)?.revoked)?.recipientKeyId ?? '';
    setDeskKeyId(key);
    navigate('recipient');
  }

  // ---------- Recipient ----------
  const decryptAtDesk = () => run('decrypt', async () => {
    const record = packages.find((item) => item.pkg.documentId === deskPackageId);
    if (!record) throw new Error('Choose a package first.');
    const identity = privateKeys.get(deskKeyId);
    if (!identity) throw new Error('Select an enrolled identity whose private keys are loaded in this session.');
    const plaintext = await decryptDistribution(record.pkg, identity);
    const watermark = await applySessionWatermark(plaintext);
    const event = createDecryptionEvent(record.pkg, identity, watermark.commitment, ledger.length + 1);
    const signature = signEvent(event, identity);
    const entry = await appendSignedEvent(event, signature, publicIdentity(identity), ledger, identities);
    setLedger((entries) => [...entries, entry]);
    const copy: MarkedCopy = {
      bytes: watermark.bytes,
      fileName: `${safeFileStem(record.pkg.fileName)}-${identity.keyId.slice(0, 8)}-marked.pdf`,
      token: watermark.token,
      commitment: watermark.commitment,
      eventId: event.eventId,
      sequence: entry.sequence,
      recipientKeyId: identity.keyId,
    };
    setMarkedCopies((items) => [copy, ...items]);
    setNotice({ tone: 'success', title: 'Decryption recorded', detail: `Session marker applied. ML-DSA-65 receipt appended at ledger sequence #${entry.sequence}. Download the marked copy below.` });
  });

  function downloadMarked(copy: MarkedCopy) {
    downloadFile(copy.fileName, copy.bytes.slice().buffer as ArrayBuffer, 'application/pdf');
  }

  // ---------- Forensics ----------
  async function verifyBytes(bytes: Uint8Array, fileName: string) {
    return run('verify', async () => {
      const result = await inspectPdf(bytes, ledger, identities, chain?.valid ?? false);
      const at = new Date().toISOString();
      setForensicRun({ result, fileName, at });
      setVerifications((items) => [{ id: randomId(6), at, fileName, status: result.status }, ...items]);
    });
  }

  async function verifyFile(file: File | null) {
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      setNotice({ tone: 'error', title: 'File is too large', detail: 'Forensic extraction accepts PDF files up to 20 MiB.' });
      return;
    }
    await verifyBytes(new Uint8Array(await file.arrayBuffer()), file.name);
  }

  function exportEvidence(includeToken: boolean) {
    if (!forensicRun) return;
    const report = buildEvidenceReport({
      result: forensicRun.result,
      inspectedFile: forensicRun.fileName,
      ledger,
      identities,
      chain,
      providerName: pqcProvider.name,
      includeToken,
    });
    downloadFile(`sih26237-evidence-${forensicRun.result.fileDigest.slice(0, 12)}.json`, JSON.stringify(report, null, 2), 'application/json');
  }

  function inspectInLedger(eventId: string) {
    setLedgerFocus(eventId);
    navigate('ledger');
  }

  // ---------- Walkthrough ----------
  const startWalkthrough = () => run('walkthrough', async () => {
    const created = [await createIdentity('Walkthrough recipient A'), await createIdentity('Walkthrough recipient B')];
    addIdentities(created);
    setDraftRecipients(created.map((identity) => identity.keyId));
    setDraftBytes(await createSamplePdf());
    setDraftFileName('walkthrough-synthetic.pdf');
    setDeskKeyId(created[0].keyId);
    setWalkthrough(true);
    navigate('distributions');
    setNotice({ tone: 'info', title: 'Walkthrough prepared', detail: 'Two test identities were generated and a synthetic PDF is loaded with both selected. Nothing has been encrypted yet — press “Encrypt & add to session”.' });
  });

  const dashboard = useMemo(() => computeDashboard({
    identities, privateKeyIds, packages, ledger, chain, verifications, storageError,
  }), [identities, privateKeyIds, packages, ledger, chain, verifications, storageError]);

  return {
    // data
    identities, ledger, keyEvents, localIdentities, privateKeys, storageError, notice, busy,
    draftFileName, draftBytes, draftRecipients, packages, selectedPackageId, importStatus,
    deskPackageId, deskKeyId, markedCopies, forensicRun, verifications,
    chain, entryStates, chainCheckedAt, ledgerFocus, walkthrough, dashboard,
    // setters
    setNotice, setDraftRecipients, setSelectedPackageId, setDeskPackageId, setDeskKeyId, setLedgerFocus, setWalkthrough, setImportStatus,
    // actions
    enrollIdentity, createDemoIdentities, toggleRevocation, discardPrivateKeys, exportPublicRegistry,
    loadDraftFile, createSyntheticDraft, resetDraft, encryptDraft, exportPackage, importPackage, openAtDesk,
    decryptAtDesk, downloadMarked, verifyBytes, verifyFile, exportEvidence, inspectInLedger,
    validateChain: () => runChainCheck(ledger, identities),
    startWalkthrough,
  };
}

export type Sentinel = ReturnType<typeof useSentinel>;

import { useEffect, useMemo, useState, type ChangeEvent, type ReactNode } from 'react';
import {
  createIdentity,
  createDistribution,
  createDecryptionEvent,
  decryptDistribution,
  parseDistribution,
  publicIdentity,
  signEvent,
} from '../core/crypto';
import { sha256Hex, toArrayBuffer } from '../core/encoding';
import { appendSignedEvent, isValidEvent, validateLedger, verifyRecordedEvent } from '../core/ledger';
import { applySessionWatermark, createSamplePdf, extractSessionWatermark, isPdfFile } from '../core/watermark';
import type {
  DistributionPackage,
  LedgerEntry,
  LocalIdentity,
  PublicIdentity,
  VerificationReport,
} from '../core/types';

type Screen = 'sender' | 'recipient' | 'ledger' | 'verify' | 'keys';
type Notice = { tone: 'success' | 'error' | 'info'; title: string; detail?: string };
type PersistedState = { identities: PublicIdentity[]; ledger: LedgerEntry[]; error: string };

const IDENTITY_STORAGE_KEY = 'sih26237.public-identities.v1';
const LEDGER_STORAGE_KEY = 'sih26237.ledger.v1';
const MAX_FILE_BYTES = 20 * 1024 * 1024;

function loadPersistedState(): PersistedState {
  try {
    const identities: unknown = JSON.parse(localStorage.getItem(IDENTITY_STORAGE_KEY) ?? '[]');
    const ledger: unknown = JSON.parse(localStorage.getItem(LEDGER_STORAGE_KEY) ?? '[]');
    if (
      !Array.isArray(identities) ||
      !identities.every(isPublicIdentityRecord) ||
      !Array.isArray(ledger) ||
      !ledger.every(isLedgerEntryRecord)
    ) throw new Error('Stored records are malformed; they were not overwritten.');
    return { identities, ledger, error: '' };
  } catch (error) {
    return {
      identities: [],
      ledger: [],
      error: `Local browser storage could not be read: ${messageOf(error)}`,
    };
  }
}

function isPublicIdentityRecord(value: unknown): value is PublicIdentity {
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

function isLedgerEntryRecord(value: unknown): value is LedgerEntry {
  if (!value || typeof value !== 'object') return false;
  const entry = value as Partial<LedgerEntry>;
  return Number.isSafeInteger(entry.sequence) &&
    typeof entry.previousHash === 'string' && /^[a-f0-9]{64}$/.test(entry.previousHash) &&
    typeof entry.signature === 'string' &&
    typeof entry.signerPublicKey === 'string' &&
    typeof entry.entryHash === 'string' && /^[a-f0-9]{64}$/.test(entry.entryHash) &&
    isValidEvent(entry.event);
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : 'Unexpected local error.';
}

function downloadFile(name: string, content: BlobPart, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name.replace(/[<>:"/\\|?*\x00-\x1f]/g, '_');
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function safeFileStem(name: string): string {
  return name.replace(/\.pdf$/i, '').replace(/[<>:"/\\|?*\x00-\x1f]/g, '_').slice(0, 100) || 'document';
}

const screens: { id: Screen; label: string; number: string; glyph: string }[] = [
  { id: 'sender', label: 'Distribution', number: '01', glyph: '↗' },
  { id: 'recipient', label: 'Recipient desk', number: '02', glyph: '⌄' },
  { id: 'ledger', label: 'Event ledger', number: '03', glyph: '▤' },
  { id: 'verify', label: 'Forensic check', number: '04', glyph: '⌕' },
  { id: 'keys', label: 'Key registry', number: '05', glyph: '◇' },
];

export default function App() {
  const [initial] = useState(loadPersistedState);
  const [screen, setScreen] = useState<Screen>('sender');
  const [identities, setIdentities] = useState<PublicIdentity[]>(initial.identities);
  const [localIdentities, setLocalIdentities] = useState<LocalIdentity[]>([]);
  const [ledger, setLedger] = useState<LedgerEntry[]>(initial.ledger);
  const [storageError, setStorageError] = useState(initial.error);
  const [persistenceEnabled] = useState(!initial.error);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);
  const [keyLabel, setKeyLabel] = useState('');
  const [sourceFile, setSourceFile] = useState<File | null>(null);
  const [sourceBytes, setSourceBytes] = useState<Uint8Array | null>(null);
  const [selectedRecipients, setSelectedRecipients] = useState<string[]>([]);
  const [distribution, setDistribution] = useState<DistributionPackage | null>(null);
  const [distributionFileName, setDistributionFileName] = useState('');
  const [incomingPackage, setIncomingPackage] = useState<DistributionPackage | null>(null);
  const [incomingPackageName, setIncomingPackageName] = useState('');
  const [selectedRecipientKey, setSelectedRecipientKey] = useState('');
  const [latestMarkedPdf, setLatestMarkedPdf] = useState<Uint8Array | null>(null);
  const [latestMarkedName, setLatestMarkedName] = useState('');
  const [selectedVerifyFile, setSelectedVerifyFile] = useState<File | null>(null);
  const [verification, setVerification] = useState<VerificationReport | null>(null);
  const [ledgerCheck, setLedgerCheck] = useState<{ valid: boolean; checkedEntries: number; error?: string } | null>(null);

  const activePrivateIdentities = useMemo(
    () => localIdentities.filter((identity) => !identities.find((record) => record.keyId === identity.keyId)?.revoked),
    [identities, localIdentities],
  );
  const privateKeys = useMemo(() => new Map(localIdentities.map((identity) => [identity.keyId, identity])), [localIdentities]);

  useEffect(() => {
    if (!persistenceEnabled) return;
    try {
      localStorage.setItem(IDENTITY_STORAGE_KEY, JSON.stringify(identities));
      localStorage.setItem(LEDGER_STORAGE_KEY, JSON.stringify(ledger));
      setStorageError('');
    } catch (error) {
      setStorageError(`Could not persist local public records: ${messageOf(error)}`);
    }
  }, [identities, ledger, persistenceEnabled]);

  useEffect(() => {
    let cancelled = false;
    validateLedger(ledger, identities).then((result) => {
      if (!cancelled) setLedgerCheck(result);
    }).catch((error: unknown) => {
      if (!cancelled) setLedgerCheck({ valid: false, checkedEntries: 0, error: messageOf(error) });
    });
    return () => {
      cancelled = true;
    };
  }, [identities, ledger]);

  async function runAction(action: () => Promise<void>): Promise<void> {
    setBusy(true);
    setNotice(null);
    try {
      await action();
    } catch (error) {
      setNotice({ tone: 'error', title: 'Action could not be completed', detail: messageOf(error) });
    } finally {
      setBusy(false);
    }
  }

  async function onSourceChange(event: ChangeEvent<HTMLInputElement>): Promise<void> {
    const file = event.target.files?.[0];
    setDistribution(null);
    setSourceBytes(null);
    setSourceFile(null);
    if (!file) return;
    if (!isPdfFile(file)) {
      setNotice({ tone: 'error', title: 'Unsupported file', detail: 'Choose a PDF document. Other formats are not accepted.' });
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setNotice({ tone: 'error', title: 'File is too large', detail: 'The PDF limit is 20 MiB.' });
      return;
    }
    await runAction(async () => {
      setSourceFile(file);
      setSourceBytes(new Uint8Array(await file.arrayBuffer()));
      setNotice({ tone: 'success', title: 'PDF ready', detail: `${file.name} is loaded locally and has not been uploaded.` });
    });
  }

  async function createSyntheticSample(): Promise<void> {
    await runAction(async () => {
      const bytes = await createSamplePdf();
      setSourceBytes(bytes);
      setSourceFile(null);
      setDistribution(null);
      setNotice({ tone: 'success', title: 'Synthetic PDF created', detail: 'A local one-page test document is ready for encryption.' });
    });
  }

  async function makeDistribution(): Promise<void> {
    await runAction(async () => {
      if (!sourceBytes) throw new Error('Choose a PDF or create the synthetic sample first.');
      const recipients = identities.filter((identity) => selectedRecipients.includes(identity.keyId));
      const result = await createDistribution(sourceFile?.name ?? 'sentinel-sample.pdf', sourceBytes, recipients);
      setDistribution(result);
      setDistributionFileName(`${safeFileStem(result.fileName)}.sih-package.json`);
      setNotice({
        tone: 'success',
        title: 'Document encrypted once',
        detail: `AES-256-GCM ciphertext created with ${result.envelopes.length} independent ML-KEM recipient envelope(s).`,
      });
    });
  }

  function exportDistribution(): void {
    if (!distribution) {
      setNotice({ tone: 'error', title: 'No distribution package', detail: 'Encrypt a document before exporting the package.' });
      return;
    }
    downloadFile(
      distributionFileName || `${safeFileStem(distribution.fileName)}.sih-package.json`,
      JSON.stringify(distribution, null, 2),
      'application/json',
    );
  }

  function continueWithLocalPackage(): void {
    if (!distribution) {
      setNotice({ tone: 'error', title: 'No distribution package', detail: 'Encrypt a document before opening the recipient desk.' });
      return;
    }
    setIncomingPackage(distribution);
    setIncomingPackageName('Same-device demo package');
    const recipientKey = distribution.envelopes.find((envelope) => privateKeys.has(envelope.recipientKeyId))?.recipientKeyId ?? '';
    setSelectedRecipientKey(recipientKey);
    setScreen('recipient');
    setNotice({ tone: 'info', title: 'Package passed to local recipient desk', detail: 'This same-device shortcut keeps the package in memory; the exported package remains available for offline transfer.' });
  }

  async function onPackageChange(event: ChangeEvent<HTMLInputElement>): Promise<void> {
    const file = event.target.files?.[0];
    setIncomingPackage(null);
    setIncomingPackageName('');
    if (!file) return;
    if (file.size > 32 * 1024 * 1024) {
      setNotice({ tone: 'error', title: 'Package is too large', detail: 'Distribution packages must be under 32 MiB.' });
      return;
    }
    await runAction(async () => {
      const parsed = parseDistribution(await file.text());
      setIncomingPackage(parsed);
      setIncomingPackageName(file.name);
      setSelectedRecipientKey('');
      setNotice({ tone: 'success', title: 'Distribution package loaded', detail: `${parsed.fileName} • ${parsed.envelopes.length} recipient envelope(s).` });
    });
  }

  async function decryptAndRecord(): Promise<void> {
    await runAction(async () => {
      if (!incomingPackage) throw new Error('Load a distribution package first.');
      const identity = privateKeys.get(selectedRecipientKey);
      if (!identity) throw new Error('Select an enrolled identity with its local private keys loaded in this session.');
      const plaintext = await decryptDistribution(incomingPackage, identity);
      const watermark = await applySessionWatermark(plaintext);
      const event = createDecryptionEvent(incomingPackage, identity, watermark.commitment, ledger.length + 1);
      const signature = signEvent(event, identity);
      const chain = await validateLedger(ledger, identities);
      if (!chain.valid) throw new Error(`Ledger validation failed; event not appended. ${chain.error ?? ''}`.trim());
      const entry = await appendSignedEvent(event, signature, publicIdentity(identity), ledger, identities);
      setLedger((entries) => [...entries, entry]);
      const outputName = `${safeFileStem(incomingPackage.fileName)}-${identity.keyId.slice(0, 8)}-marked.pdf`;
      setLatestMarkedPdf(watermark.bytes);
      setLatestMarkedName(outputName);
      downloadFile(outputName, toArrayBuffer(watermark.bytes), 'application/pdf');
      setNotice({
        tone: 'success',
        title: 'Decryption recorded',
        detail: `Watermark ${watermark.token} added. ML-DSA-65 receipt appended at ledger sequence ${entry.sequence}.`,
      });
    });
  }

  async function onVerifyFileChange(event: ChangeEvent<HTMLInputElement>): Promise<void> {
    const file = event.target.files?.[0] ?? null;
    setSelectedVerifyFile(file);
    setVerification(null);
    setNotice(null);
    if (file && (!isPdfFile(file) || file.size > MAX_FILE_BYTES)) {
      setSelectedVerifyFile(null);
      setNotice({
        tone: 'error',
        title: file.size > MAX_FILE_BYTES ? 'File is too large' : 'Unsupported file',
        detail: 'Forensic extraction accepts PDF files up to 20 MiB.',
      });
    }
  }

  async function verifyPdfBytes(pdfBytes: Uint8Array): Promise<void> {
    const token = await extractSessionWatermark(pdfBytes);
    if (!token) {
      setVerification({
        status: 'no-match',
        token: null,
        matchedEvent: null,
        signatureValid: null,
        ledgerValid: ledgerCheck?.valid ?? false,
        warnings: ['No supported session marker was found. It may be missing, stripped, or the PDF may not have been produced by this prototype.'],
      });
      return;
    }
    const commitment = await sha256Hex(new TextEncoder().encode(token));
    const matches = ledger.filter((item) => item.event.watermarkCommitment === commitment);
    if (matches.length > 1) {
      setVerification({
        status: 'multiple-match',
        token,
        matchedEvent: null,
        signatureValid: null,
        ledgerValid: false,
        warnings: [`The same marker commitment appears in ${matches.length} ledger events. The match is ambiguous and must not be attributed to one event.`],
      });
      return;
    }
    const entry = matches[0];
    if (!entry) {
      setVerification({
        status: 'no-match',
        token,
        matchedEvent: null,
        signatureValid: null,
        ledgerValid: ledgerCheck?.valid ?? false,
        warnings: ['A marker was extracted, but no matching commitment exists in this local ledger.'],
      });
      return;
    }
    const result = await verifyRecordedEvent(entry.event, ledger, identities);
    const warnings = [
      'A valid key signature associates this event with the enrolled public key; it does not identify the person who used the key or caused a leak.',
      'Watermarks can be damaged, removed, transferred, or copied. Interpret this association with chain-of-custody and key-custody evidence.',
    ];
    if (result.status !== 'verified') warnings.unshift(`Verification status: ${result.status.replaceAll('-', ' ')}.`);
    setVerification({
      status: result.status,
      token,
      matchedEvent: entry.event,
      signatureValid: result.signatureValid,
      ledgerValid: result.ledgerValid,
      warnings,
    });
  }

  async function verifyLeakedFile(): Promise<void> {
    await runAction(async () => {
      if (!selectedVerifyFile) throw new Error('Choose a PDF to inspect.');
      await verifyPdfBytes(new Uint8Array(await selectedVerifyFile.arrayBuffer()));
    });
  }

  async function verifyLatestMarkedCopy(): Promise<void> {
    await runAction(async () => {
      if (!latestMarkedPdf) throw new Error('There is no locally generated marked copy to check.');
      await verifyPdfBytes(latestMarkedPdf);
    });
  }

  function exportVerification(): void {
    if (!verification) {
      setNotice({ tone: 'error', title: 'No verification report', detail: 'Run a forensic check before exporting evidence.' });
      return;
    }
    const eventEntry = verification.matchedEvent
      ? ledger.find((entry) => entry.event.eventId === verification.matchedEvent?.eventId) ?? null
      : null;
    const signer = eventEntry
      ? identities.find((identity) => identity.keyId === eventEntry.event.recipientKeyId) ?? null
      : null;
    downloadFile(
      'sih26237-verification-report.json',
      JSON.stringify({
        generatedAt: new Date().toISOString(),
        inspectedFile: selectedVerifyFile?.name ?? null,
        report: verification,
        ledgerEntry: eventEntry,
        ledgerSnapshot: ledger,
        publicRegistry: identities,
        signerPublicIdentity: signer,
        trustNote: 'This report proves neither human identity nor who caused a leak. Verify the included public key identity binding and evidence chain independently.',
      }, null, 2),
      'application/json',
    );
  }

  async function enrollIdentity(): Promise<void> {
    await runAction(async () => {
      const identity = await createIdentity(keyLabel);
      setLocalIdentities((items) => [...items, identity]);
      setIdentities((items) => [publicIdentity(identity), ...items.filter((item) => item.keyId !== identity.keyId)]);
      setKeyLabel('');
      setNotice({ tone: 'success', title: 'Recipient key enrolled', detail: `${identity.label} • key ${identity.keyId}. Private keys remain in memory for this browser session only.` });
    });
  }

  async function createDemoIdentities(): Promise<void> {
    await runAction(async () => {
      const additions: LocalIdentity[] = [];
      for (const label of ['Demo recipient A', 'Demo recipient B']) additions.push(await createIdentity(label));
      setLocalIdentities((items) => [...items, ...additions]);
      setIdentities((items) => [...additions.map(publicIdentity), ...items]);
      setSelectedRecipients(additions.map((identity) => identity.keyId));
      setSelectedRecipientKey(additions[0].keyId);
      setNotice({ tone: 'success', title: 'Two demo identities ready', detail: 'Their public keys are registered. Private signing and decapsulation keys are held only in page memory.' });
    });
  }

  function toggleRevocation(identity: PublicIdentity): void {
    const revoked = !identity.revoked;
    setIdentities((items) => items.map((item) => item.keyId === identity.keyId ? { ...item, revoked } : item));
    setLocalIdentities((items) => items.map((item) => item.keyId === identity.keyId ? { ...item, revoked } : item));
    setNotice({ tone: revoked ? 'info' : 'success', title: revoked ? 'Identity revoked' : 'Identity re-authorized', detail: 'Revocation affects future distribution and decryption; it does not erase prior signed ledger events.' });
  }

  function exportPublicRegistry(): void {
    downloadFile('sih26237-public-registry.json', JSON.stringify({
      schema: 'sih26237.public-registry.v1',
      exportedAt: new Date().toISOString(),
      identities,
    }, null, 2), 'application/json');
  }

  const activeScreen = screens.find((item) => item.id === screen)!;
  const chainLabel = ledgerCheck?.valid ? 'Chain verified' : ledgerCheck ? 'Chain needs review' : 'Checking ledger';

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><span>◈</span></div>
          <div><strong>Sentinel</strong><small>SECURE DISTRIBUTION</small></div>
        </div>
        <div className="workspace-label">WORKSPACE <span>OFFLINE DEMO</span></div>
        <nav className="nav-list" aria-label="Main navigation">
          {screens.map((item) => (
            <button className={`nav-item ${screen === item.id ? 'active' : ''}`} key={item.id} onClick={() => setScreen(item.id)}>
              <span className="nav-number">{item.number}</span><span className="nav-glyph" aria-hidden="true">{item.glyph}</span><span>{item.label}</span>
              {screen === item.id && <span className="nav-active-dot" />}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="offline-card"><span className="live-dot" /><div><strong>Local-only mode</strong><small>No external services</small></div></div>
          <div className="problem-id">SIH / 26237 <span>WESEE · INDIAN NAVY</span></div>
        </div>
      </aside>

      <main className="main-panel">
        <header className="topbar">
          <div className="breadcrumb">WORKSPACE <span>/</span> {activeScreen.label.toUpperCase()}</div>
          <div className="top-meta"><span className="top-status"><span className="live-dot" /> AIR-GAPPED DEMO</span><span className="avatar">S</span></div>
        </header>

        <div className="page-content">
          <div className="page-heading">
            <div><p className="eyebrow">DOCUMENT PROVENANCE SYSTEM <span className="eyebrow-line" /></p><h1>{screen === 'sender' ? 'Controlled distribution.' : activeScreen.label + '.'}</h1>
              <p className="page-subtitle">{screen === 'sender'
                ? 'Encrypt once. Deliver independently. Record each authorized decryption.'
                : screen === 'recipient'
                  ? 'Open a recipient package, apply a session marker, and sign a local receipt.'
                  : screen === 'ledger'
                    ? 'Inspect signed decryption receipts and the local hash-linked event chain.'
                    : screen === 'verify'
                      ? 'Match an extracted PDF marker to its signed event and ledger evidence.'
                      : 'Enroll synthetic recipients and manage this session’s local keys.'}</p></div>
            <div className="heading-id"><span>PROJECT</span><strong>SIH 26237</strong><span className="heading-shield">◆</span></div>
          </div>

          {(notice || storageError) && <div className={`notice ${storageError ? 'error' : notice?.tone ?? ''}`} role="status" aria-live="polite">
            <span className="notice-icon" aria-hidden="true">{storageError || notice?.tone === 'error' ? '!' : notice?.tone === 'success' ? '✓' : 'i'}</span>
            <div><strong>{storageError ? 'Local persistence warning' : notice?.title}</strong><p>{storageError || notice?.detail}</p></div>
            {!storageError && <button className="notice-close" aria-label="Dismiss message" onClick={() => setNotice(null)}>×</button>}
          </div>}

          {screen === 'sender' && <SenderScreen
            busy={busy}
            sourceFile={sourceFile}
            sourceBytes={sourceBytes}
            identities={identities}
            selectedRecipients={selectedRecipients}
            distribution={distribution}
            onSourceChange={onSourceChange}
            onSample={createSyntheticSample}
            onRecipientsChange={setSelectedRecipients}
            onEncrypt={makeDistribution}
            onExport={exportDistribution}
            onContinueLocally={continueWithLocalPackage}
          />}
          {screen === 'recipient' && <RecipientScreen
            busy={busy}
            packageName={incomingPackageName}
            distribution={incomingPackage}
            identities={activePrivateIdentities}
            selectedKey={selectedRecipientKey}
            onPackageChange={onPackageChange}
            onKeyChange={setSelectedRecipientKey}
            onDecrypt={decryptAndRecord}
          />}
          {screen === 'ledger' && <LedgerScreen ledger={ledger} check={ledgerCheck} onNavigate={() => setScreen('recipient')} />}
          {screen === 'verify' && <VerifyScreen
            busy={busy}
            file={selectedVerifyFile}
            report={verification}
            identities={identities}
            onFileChange={onVerifyFileChange}
            onVerify={verifyLeakedFile}
            latestMarkedName={latestMarkedName}
            onVerifyLatest={verifyLatestMarkedCopy}
            onExport={exportVerification}
          />}
          {screen === 'keys' && <KeysScreen
            busy={busy}
            identities={identities}
            privateKeys={privateKeys}
            keyLabel={keyLabel}
            onLabelChange={setKeyLabel}
            onEnroll={enrollIdentity}
            onCreateDemo={createDemoIdentities}
            onToggleRevocation={toggleRevocation}
            onExport={exportPublicRegistry}
          />}

          <footer className="page-footer">
            <span><span className="footer-lock">◈</span> LOCAL PROCESSING ONLY</span>
            <span>{ledger.length} LEDGER {ledger.length === 1 ? 'ENTRY' : 'ENTRIES'} <i /> {chainLabel.toUpperCase()}</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function Panel({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <section className={`panel ${className}`}>{children}</section>;
}

function PanelHeader({ index, title, subtitle, right }: { index: string; title: string; subtitle: string; right?: ReactNode }) {
  return <div className="panel-header"><div className="panel-heading"><span className="panel-index">{index}</span><div><h2>{title}</h2><p>{subtitle}</p></div></div>{right}</div>;
}

function SenderScreen(props: {
  busy: boolean;
  sourceFile: File | null;
  sourceBytes: Uint8Array | null;
  identities: PublicIdentity[];
  selectedRecipients: string[];
  distribution: DistributionPackage | null;
  onSourceChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onSample: () => void;
  onRecipientsChange: (recipients: string[]) => void;
  onEncrypt: () => void;
  onExport: () => void;
  onContinueLocally: () => void;
}) {
  const recipients = props.identities.filter((identity) => !identity.revoked);
  return <div className="content-grid">
    <div className="primary-column">
      <Panel>
        <PanelHeader index="01" title="Source document" subtitle="Choose a PDF to protect." right={<span className="step-chip">PDF ONLY</span>} />
        <div className={`file-drop ${props.sourceBytes ? 'has-file' : ''}`}>
          <input id="source-pdf" type="file" accept="application/pdf,.pdf" onChange={props.onSourceChange} aria-label="Choose PDF document" />
          <label htmlFor="source-pdf" className="file-drop-inner">
            <span className="upload-icon">↑</span><strong>{props.sourceFile?.name ?? (props.sourceBytes ? 'Synthetic test document.pdf' : 'Drop a PDF or browse files')}</strong>
            <small>{props.sourceBytes ? `${(props.sourceBytes.length / 1024).toFixed(1)} KB · ready to encrypt` : 'PDF · maximum 20 MiB · stays on this device'}</small>
            <span className="browse-link">{props.sourceBytes ? 'Choose a different PDF' : 'Browse files'}</span>
          </label>
        </div>
        <div className="file-actions"><span className="muted">No document selected?</span><button className="text-button" onClick={props.onSample}>Generate synthetic sample <span>↗</span></button></div>
      </Panel>

      <Panel>
        <PanelHeader index="02" title="Authorized recipients" subtitle="Each receives a separate ML-KEM key envelope." right={<span className="count-chip">{props.selectedRecipients.length} SELECTED</span>} />
        {recipients.length === 0 ? <div className="empty-inline">No enrolled recipients yet. Add demo identities in the <strong>Key registry</strong>.</div> :
          <div className="recipient-list">{recipients.map((identity) => {
            const checked = props.selectedRecipients.includes(identity.keyId);
            return <label className={`recipient-row ${checked ? 'selected' : ''}`} key={identity.keyId}>
              <input type="checkbox" checked={checked} onChange={() => props.onRecipientsChange(checked ? props.selectedRecipients.filter((key) => key !== identity.keyId) : [...props.selectedRecipients, identity.keyId])} />
              <span className="recipient-avatar">{identity.label.slice(0, 1).toUpperCase()}</span>
              <span className="recipient-info"><strong>{identity.label}</strong><small>KEY ID · {identity.keyId}</small></span>
              <span className={`key-state ${checked ? 'authorized' : ''}`}>{checked ? 'AUTHORIZED' : 'AVAILABLE'}</span>
            </label>;
          })}</div>}
        <div className="crypto-note"><span>◈</span><p><strong>One content encryption.</strong> The file is encrypted once using AES-256-GCM. ML-KEM-768 creates a distinct wrapped key for each selected recipient.</p></div>
      </Panel>

      <div className="action-row"><span className="action-hint">Recipients need their locally held private keys to decrypt.</span><button className="button-primary" disabled={props.busy || !props.sourceBytes || props.selectedRecipients.length === 0} onClick={props.onEncrypt}>{props.busy ? 'Encrypting…' : 'Encrypt & prepare package'} <span>→</span></button></div>
    </div>
    <aside className="side-column">
      <Panel className="profile-panel">
        <span className="side-overline">ENCRYPTION PROFILE</span><h3>Post-quantum<br />distribution</h3>
        <div className="profile-item"><span className="profile-icon">⌁</span><div><strong>ML-KEM-768</strong><small>Recipient key establishment</small></div><span className="profile-dot" /></div>
        <div className="profile-item"><span className="profile-icon">▧</span><div><strong>AES-256-GCM</strong><small>Authenticated file encryption</small></div><span className="profile-dot" /></div>
        <div className="profile-item"><span className="profile-icon">⌑</span><div><strong>ML-DSA-65</strong><small>Signed decryption receipts</small></div><span className="profile-dot" /></div>
        <div className="profile-footnote">STANDARDIZED ALGORITHMS · DEMO PROVIDER</div>
      </Panel>
      <Panel className="export-panel">
        <div className="export-top"><span className="export-icon">↓</span><span className={`export-status ${props.distribution ? 'ready' : ''}`}>{props.distribution ? 'PACKAGE READY' : 'AWAITING INPUT'}</span></div>
        <h3>Distribution package</h3><p>{props.distribution ? 'Encrypted file and individual recipient envelopes are ready for offline transfer.' : 'Your encrypted package will be prepared here.'}</p>
        {props.distribution && <>
          <div className="package-facts"><span>FILE DIGEST</span><code>{props.distribution.originalDigest.slice(0, 18)}…</code></div>
          <div className="package-facts"><span>KEY ENVELOPES</span><code>{props.distribution.envelopes.length} RECIPIENT{props.distribution.envelopes.length === 1 ? '' : 'S'}</code></div>
          <button className="button-secondary full-button" onClick={props.onExport}>Export encrypted package <span>↓</span></button>
          <button className="text-button local-demo-button" onClick={props.onContinueLocally}>Continue as local recipient <span>→</span></button>
        </>}
      </Panel>
      <div className="assumption-note"><span>i</span><p>Keep the exported package on approved removable media. Do not include private keys in a transfer bundle.</p></div>
    </aside>
  </div>;
}

function RecipientScreen(props: {
  busy: boolean;
  packageName: string;
  distribution: DistributionPackage | null;
  identities: LocalIdentity[];
  selectedKey: string;
  onPackageChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onKeyChange: (key: string) => void;
  onDecrypt: () => void;
}) {
  return <div className="single-column">
    <Panel>
      <PanelHeader index="01" title="Load distribution package" subtitle="Import the sender’s encrypted JSON package from approved media." />
      <label className="package-picker">
        <span className="upload-icon">↑</span><strong>{props.packageName || 'Choose a .sih-package.json file'}</strong><small>{props.distribution ? `${props.distribution.envelopes.length} recipient envelope(s) · ${props.distribution.fileName}` : 'Encrypted payload · maximum 32 MiB'}</small>
        <input type="file" accept=".json,application/json" onChange={props.onPackageChange} aria-label="Choose encrypted distribution package" />
        <span className="browse-link">Browse package</span>
      </label>
    </Panel>
    <Panel>
      <PanelHeader index="02" title="Select local recipient key" subtitle="Only identities with this session’s private keys can decrypt." />
      {props.identities.length === 0 ? <div className="empty-inline">No private keys are loaded. Create synthetic identities in the <strong>Key registry</strong> or reload them in this browser session.</div> :
        <div className="key-select-wrap"><label htmlFor="recipient-key">LOCAL IDENTITY</label><select id="recipient-key" value={props.selectedKey} onChange={(event) => props.onKeyChange(event.target.value)}>
          <option value="">Choose a recipient identity</option>
          {props.identities.map((identity) => <option key={identity.keyId} value={identity.keyId}>{identity.label} · {identity.keyId.slice(0, 12)}</option>)}
        </select></div>}
      {props.distribution && <div className="crypto-note"><span>✓</span><p>Package loaded. The selected key will be checked against its recipient envelope before plaintext is released.</p></div>}
      <div className="action-row"><span className="action-hint">Successful decryption creates a new marked copy and signed receipt.</span><button className="button-primary" disabled={props.busy || !props.distribution || !props.selectedKey} onClick={props.onDecrypt}>{props.busy ? 'Decrypting & signing…' : 'Decrypt, watermark & sign'} <span>→</span></button></div>
    </Panel>
    <div className="workflow-strip"><WorkflowStep number="1" title="Decapsulate" text="Recipient-only key envelope" /><span className="workflow-arrow">→</span><WorkflowStep number="2" title="Watermark" text="Random session token" /><span className="workflow-arrow">→</span><WorkflowStep number="3" title="Commit" text="ML-DSA receipt to ledger" /></div>
  </div>;
}

function WorkflowStep({ number, title, text }: { number: string; title: string; text: string }) {
  return <div className="workflow-step"><span>{number}</span><div><strong>{title}</strong><small>{text}</small></div></div>;
}

function LedgerScreen({ ledger, check, onNavigate }: { ledger: LedgerEntry[]; check: { valid: boolean; checkedEntries: number; error?: string } | null; onNavigate: () => void }) {
  return <div className="single-column">
    <div className="ledger-summary">
      <Panel className="metric-card"><span className="metric-label">SIGNED EVENTS</span><strong>{String(ledger.length).padStart(2, '0')}</strong><small>Locally recorded receipts</small></Panel>
      <Panel className="metric-card"><span className="metric-label">CHAIN STATUS</span><strong className={check?.valid ? 'green-text' : 'amber-text'}>{check?.valid ? 'VALID' : check ? 'REVIEW' : '…'}</strong><small>{check?.error ?? 'Hash links and signatures'}</small></Panel>
      <Panel className="metric-card"><span className="metric-label">TRUST MODEL</span><strong className="metric-text">SINGLE NODE</strong><small>Tamper-evident, not immutable</small></Panel>
    </div>
    <Panel>
      <PanelHeader index="03" title="Decryption event ledger" subtitle="Sequence-linked entries signed by the recipient’s ML-DSA key." right={<span className={`step-chip ${check?.valid ? 'green-chip' : 'amber-chip'}`}>{check?.valid ? '✓ CHAIN VALID' : '⚠ REVIEW'}</span>} />
      {ledger.length === 0 ? <div className="empty-state"><span>▤</span><strong>No decryption events yet</strong><p>After a recipient decrypts a package, their signed receipt appears here.</p><button className="button-secondary" onClick={onNavigate}>Open recipient desk <span>→</span></button></div> :
        <div className="table-wrap"><table><thead><tr><th>SEQ</th><th>DOCUMENT / EVENT</th><th>RECIPIENT KEY</th><th>RECORDED</th><th>PROOF</th></tr></thead><tbody>
          {[...ledger].reverse().map((entry) => <tr key={entry.event.eventId}><td><span className="sequence-cell">#{String(entry.sequence).padStart(3, '0')}</span></td><td><strong>{entry.event.documentId.slice(0, 14)}</strong><small className="table-sub">{entry.event.eventId.slice(0, 16)}</small></td><td><code>{entry.event.recipientKeyId.slice(0, 12)}…</code></td><td>{new Date(entry.event.timestamp).toLocaleString()}</td><td><span className="proof-badge">SIGNED · LINKED</span></td></tr>)}
        </tbody></table></div>}
      <div className="ledger-disclaimer"><span>!</span><p><strong>Local hash-chain prototype.</strong> Hash links and signatures reveal accidental or unsophisticated edits when checked against a trusted copy. A machine administrator can rewrite this browser’s storage and keys; there are no independent validators or quorum in this demo.</p></div>
    </Panel>
    {ledger.length > 0 && <Panel className="ledger-last"><span className="side-overline">LATEST ENTRY HASH</span><code>{ledger[ledger.length - 1].entryHash}</code><span className="side-overline">PREVIOUS LINK</span><code>{ledger[ledger.length - 1].previousHash}</code></Panel>}
  </div>;
}

function VerifyScreen(props: {
  busy: boolean;
  file: File | null;
  report: VerificationReport | null;
  identities: PublicIdentity[];
  latestMarkedName: string;
  onFileChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onVerify: () => void;
  onVerifyLatest: () => void;
  onExport: () => void;
}) {
  const status = props.report?.status;
  const statusLabel = status === 'verified' ? 'Evidence verified' : status === 'no-match' ? 'No matching event' : status?.replaceAll('-', ' ') ?? '';
  const matchedIdentity = props.report?.matchedEvent
    ? props.identities.find((identity) => identity.keyId === props.report?.matchedEvent?.recipientKeyId)
    : undefined;
  return <div className="content-grid verify-grid">
    <div className="primary-column">
      <Panel>
        <PanelHeader index="01" title="Inspect leaked document" subtitle="Select the PDF copy to check for a supported session marker." />
        <label className={`verify-drop ${props.file ? 'has-file' : ''}`}>
          <span className="verify-target">PDF</span><strong>{props.file?.name ?? 'Choose a leaked PDF document'}</strong><small>PDF · maximum 20 MiB · parsed locally in this browser</small>
          <input type="file" accept="application/pdf,.pdf" onChange={props.onFileChange} aria-label="Choose PDF for forensic verification" />
          <span className="browse-link">Browse files</span>
        </label>
        <div className="action-row"><span className="action-hint">Marker extraction uses supported PDF metadata.</span><div className="verify-actions"><button className="button-primary" disabled={props.busy || !props.file} onClick={props.onVerify}>{props.busy ? 'Checking…' : 'Extract & verify'} <span>⌕</span></button>{props.latestMarkedName && <button className="text-button" disabled={props.busy} onClick={props.onVerifyLatest}>Check latest marked copy <span>→</span></button>}</div></div>
      </Panel>
      {props.report && <Panel className="report-panel">
        <div className={`report-status ${status === 'verified' ? 'verified' : status === 'no-match' ? 'not-found' : 'warning'}`}><span>{status === 'verified' ? '✓' : status === 'no-match' ? '–' : '!'}</span><div><strong>{statusLabel}</strong><small>{props.report.matchedEvent ? `Event ${props.report.matchedEvent.eventId.slice(0, 16)}` : 'No event matched this document.'}</small></div></div>
        <div className="proof-checks"><ProofCheck label="Marker extracted" value={props.report.token ? 'FOUND' : 'MISSING'} valid={Boolean(props.report.token)} /><ProofCheck label="ML-DSA signature" value={props.report.signatureValid === true ? 'VALID' : props.report.signatureValid === false ? 'INVALID' : props.report.status === 'unknown-key' ? 'UNKNOWN KEY' : 'NOT CHECKED'} valid={props.report.signatureValid === true} /><ProofCheck label="Ledger evidence" value={props.report.ledgerValid ? 'VALID' : 'UNVERIFIED'} valid={props.report.ledgerValid} /></div>
        {props.report.matchedEvent && <div className="event-detail"><span>EVENT</span><code>{props.report.matchedEvent.eventId}</code><span>ENROLLED KEY LABEL</span><code>{matchedIdentity?.label ?? 'UNKNOWN KEY'}</code><span>KEY ID</span><code>{props.report.matchedEvent.recipientKeyId}</code><span>SEQUENCE / TIME</span><code>#{props.report.matchedEvent.sequence} · {new Date(props.report.matchedEvent.timestamp).toLocaleString()}</code><span>TOKEN COMMITMENT</span><code>{props.report.matchedEvent.watermarkCommitment}</code></div>}
        <div className="caveat-box"><strong>Association is not proof of a leak.</strong><ul>{props.report.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul></div>
        <button className="button-secondary" onClick={props.onExport}>Export verification evidence <span>↓</span></button>
      </Panel>}
    </div>
    <aside className="side-column">
      <Panel className="profile-panel verify-method">
        <span className="side-overline">VERIFICATION METHOD</span><h3>Follow the<br />evidence chain.</h3>
        <WorkflowStep number="1" title="Extract" text="Read PDF session marker" />
        <WorkflowStep number="2" title="Match" text="Hash token and find event" />
        <WorkflowStep number="3" title="Verify" text="Check signature and links" />
      </Panel>
      <div className="assumption-note"><span>!</span><p>Supported scope: PDFs watermarked by this prototype. Metadata loss, edits, conversion, or printing/scanning can remove the marker.</p></div>
    </aside>
  </div>;
}

function ProofCheck({ label, value, valid }: { label: string; value: string; valid: boolean }) {
  return <div className="proof-check"><span className={valid ? 'check-ok' : 'check-pending'}>{valid ? '✓' : '!'}</span><div><small>{label}</small><strong className={valid ? 'green-text' : 'amber-text'}>{value}</strong></div></div>;
}

function KeysScreen(props: {
  busy: boolean;
  identities: PublicIdentity[];
  privateKeys: Map<string, LocalIdentity>;
  keyLabel: string;
  onLabelChange: (value: string) => void;
  onEnroll: () => void;
  onCreateDemo: () => void;
  onToggleRevocation: (identity: PublicIdentity) => void;
  onExport: () => void;
}) {
  return <div className="content-grid keys-grid">
    <div className="primary-column">
      <Panel>
        <PanelHeader index="01" title="Enroll local recipient" subtitle="Generate ML-KEM-768 and ML-DSA-65 key pairs in this browser session." />
        <div className="field-row"><label htmlFor="identity-label">PSEUDONYMOUS LABEL</label><input id="identity-label" value={props.keyLabel} maxLength={64} onChange={(event) => props.onLabelChange(event.target.value)} placeholder="e.g. Demo recipient C" /><small className="field-hint">Use an alias; this label is stored with the local public registry.</small></div>
        <div className="key-actions"><button className="button-primary" disabled={props.busy || !props.keyLabel.trim()} onClick={props.onEnroll}>{props.busy ? 'Generating keys…' : 'Generate & enroll key'} <span>→</span></button><button className="button-secondary" disabled={props.busy} onClick={props.onCreateDemo}>Create two demo identities <span>＋</span></button></div>
        <div className="crypto-note"><span>◈</span><p>Private keys are held in page memory only and are discarded on reload. This prototype does not offer encrypted key backup.</p></div>
      </Panel>
      <Panel>
        <PanelHeader index="02" title="Enrolled identities" subtitle="Public keys persist locally. Revocation blocks future access but does not erase history." right={<span className="count-chip">{props.identities.length} KEYS</span>} />
        {props.identities.length === 0 ? <div className="empty-inline">No identities enrolled. Create the synthetic demo identities to try the full workflow.</div> :
          <div className="identity-list">{props.identities.map((identity) => <div className="identity-row" key={identity.keyId}>
            <span className={`identity-avatar ${identity.revoked ? 'revoked' : ''}`}>{identity.label.slice(0, 1).toUpperCase()}</span>
            <div className="identity-details"><strong>{identity.label}</strong><code>{identity.keyId}</code><small>{props.privateKeys.has(identity.keyId) ? 'PRIVATE KEYS LOADED · SESSION ONLY' : 'PUBLIC KEY ONLY · PRIVATE KEY NOT LOADED'}</small></div>
            <span className={`identity-status ${identity.revoked ? 'revoked' : ''}`}>{identity.revoked ? 'REVOKED' : 'ACTIVE'}</span>
            <button className="text-button revoke-button" onClick={() => props.onToggleRevocation(identity)}>{identity.revoked ? 'Re-authorize' : 'Revoke'}</button>
          </div>)}</div>}
        <button className="button-secondary registry-export" onClick={props.onExport}>Export public key registry <span>↓</span></button>
      </Panel>
    </div>
    <aside className="side-column">
      <Panel className="profile-panel">
        <span className="side-overline">KEY MATERIAL</span><h3>Separate keys.<br />Clear purpose.</h3>
        <div className="profile-item"><span className="profile-icon">⌁</span><div><strong>ML-KEM-768</strong><small>Envelope decapsulation key</small></div></div>
        <div className="profile-item"><span className="profile-icon">⌑</span><div><strong>ML-DSA-65</strong><small>Receipt signing key</small></div></div>
        <div className="profile-footnote">PUBLIC KEYS MAY BE EXPORTED<br />PRIVATE KEYS ARE NEVER EXPORTED</div>
      </Panel>
      <div className="assumption-note"><span>!</span><p>A signature shows that an enrolled key signed an event. It does not prove which person controlled the key or used it.</p></div>
    </aside>
  </div>;
}

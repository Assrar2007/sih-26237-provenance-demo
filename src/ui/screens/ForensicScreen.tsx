import { useState, type ReactNode } from 'react';
import { maskToken } from '../../core/forensics';
import { Button, Caveat, Code, EmptyState, FilePicker, KeyValue, Panel, PanelHeader, Pill, type Tone } from '../components';
import { formatTime, short } from '../download';
import type { Screen } from '../routes';
import type { Sentinel } from '../state/useSentinel';

const STATUS: Record<string, { label: string; tone: Tone }> = {
  verified: { label: 'Matched a verified ledger event', tone: 'good' },
  'no-match': { label: 'No matching event', tone: 'neutral' },
  'multiple-match': { label: 'Ambiguous — not attributable', tone: 'warn' },
  'invalid-signature': { label: 'Signature invalid', tone: 'bad' },
  'unknown-key': { label: 'Unknown or mismatched signer key', tone: 'bad' },
  'ledger-invalid': { label: 'Ledger chain invalid', tone: 'bad' },
};

export function ForensicScreen({ app, navigate }: { app: Sentinel; navigate: (screen: Screen) => void }) {
  const [reveal, setReveal] = useState(false);
  const [includeToken, setIncludeToken] = useState(false);
  const run = app.forensicRun;
  const r = run?.result;
  const status = r ? STATUS[r.status] : null;
  const signer = r?.matchedEvent ? app.identities.find((identity) => identity.keyId === r.matchedEvent?.recipientKeyId) : undefined;
  const entry = r?.matchedEvent ? app.ledger.find((item) => item.event.eventId === r.matchedEvent?.eventId) : undefined;
  const latest = app.markedCopies[0];

  return <div className="grid-2-1">
    <div className="stack">
      <Panel labelledBy="in-h">
        <PanelHeader id="in-h" title="Inspect a PDF" subtitle="Parsed locally. Reads the PDF Keywords marker; the visible footer is not machine-read." />
        <FilePicker label="Choose PDF to inspect" accept="application/pdf,.pdf" fileName={run?.fileName ?? null} hint="PDF up to 20 MiB"
          disabled={Boolean(app.busy)} onFile={(file) => void app.verifyFile(file)} />
        <div className="inline-actions">
          <Button kind="ghost" disabled={!latest || Boolean(app.busy)} onClick={() => latest && void app.verifyBytes(latest.bytes, latest.fileName)}>
            {latest ? `Check latest marked copy (#${latest.sequence})` : 'No marked copy in this session'}
          </Button>
        </div>
        {app.busy === 'verify' && <p className="status-line" role="status"><span className="spinner" aria-hidden="true" /> Extracting marker and checking signatures…</p>}
      </Panel>

      {!r ? <Panel><EmptyState glyph="⌕" title="No inspection yet">Choose a PDF, or check the latest marked copy from the recipient desk.</EmptyState></Panel> :
        <Panel labelledBy="res-h" className="result-panel">
          <PanelHeader id="res-h" title="Verification result" subtitle={`${run.fileName} · ${formatTime(run.at)}`} right={<Pill tone={status!.tone}>{status!.label}</Pill>} />
          <div className="check-grid">
            <Check label="Marker extraction" value={{ found: 'Found', missing: 'Not found', ambiguous: 'Ambiguous', unreadable: 'Unreadable PDF' }[r.extraction]} ok={r.extraction === 'found'} />
            <Check label="Matching event" value={r.matchedEvent ? `#${r.matchedEvent.sequence}` : r.status === 'multiple-match' ? 'Multiple' : 'None'} ok={Boolean(r.matchedEvent)} />
            <Check label="ML-DSA signature" value={r.signatureValid === true ? 'Valid' : r.signatureValid === false ? 'Invalid' : 'Not checked'} ok={r.signatureValid === true} />
            <Check label="Ledger chain" value={r.ledgerValid ? 'Valid' : 'Not valid / not checked'} ok={r.ledgerValid} />
          </div>
          <h3 className="sub">Evidence details</h3>
          <KeyValue items={[
            ['File SHA-256', <Code key="f" wrap>{r.fileDigest}</Code>],
            ['Extracted marker', <span key="t"><Code>{reveal ? r.token ?? '—' : maskToken(r.token)}</Code> {r.token && <Pill tone="warn">sensitive correlation data</Pill>}</span>],
            ...(r.matchedEvent ? [
              ['Event ID', <Code key="e">{r.matchedEvent.eventId}</Code>],
              ['Enrolled key label', signer?.label ?? 'unknown'],
              ['Signer key ID', <Code key="k">{r.matchedEvent.recipientKeyId}</Code>],
              ['Document ID / digest', <Code key="d" wrap>{r.matchedEvent.documentId} / {short(r.matchedEvent.documentDigest, 20)}</Code>],
              ['Sequence / time', `#${r.matchedEvent.sequence} · ${formatTime(r.matchedEvent.timestamp)}`],
              ['Entry hash', <Code key="h">{short(entry?.entryHash ?? '', 24)}</Code>],
            ] as [string, ReactNode][] : []),
          ]} />
          <div className="inline-actions">
            {r.token && <Button kind="ghost" aria-pressed={reveal} onClick={() => setReveal(!reveal)}>{reveal ? 'Hide marker' : 'Reveal marker'}</Button>}
            {r.matchedEvent && <Button onClick={() => app.inspectInLedger(r.matchedEvent!.eventId)}>Inspect signed event in ledger</Button>}
          </div>
          <Caveat title="Warnings and limits">
            <ul>{r.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>
          </Caveat>
          <div className="action-bar">
            <label className="checkbox-inline"><input type="checkbox" checked={includeToken} onChange={(event) => setIncludeToken(event.target.checked)} /> Include full marker in report (sensitive)</label>
            <Button kind="primary" onClick={() => app.exportEvidence(includeToken)}>Export evidence report (JSON)</Button>
          </div>
        </Panel>}
    </div>
    <div className="stack">
      <Panel labelledBy="m-h">
        <PanelHeader id="m-h" title="Method" />
        <ol className="mini-steps">
          <li>Hash the file (SHA-256) for the report.</li>
          <li>Read <code>SIH26237-…</code> tokens from PDF Keywords; refuse if more than one.</li>
          <li>Hash the token; find the ledger event with that commitment.</li>
          <li>Verify the event's ML-DSA signature against the enrolled public key and validate the full chain.</li>
        </ol>
        <Button kind="ghost" onClick={() => navigate('lab')}>See failure cases in the watermark lab</Button>
      </Panel>
      <Caveat title="A match is an association, not proof">A verified match links the file to a signed event from an enrolled key. It does not prove who leaked the document: markers can be copied, removed, or transferred, and keys can be shared or stolen.</Caveat>
    </div>
  </div>;
}

function Check({ label, value, ok }: { label: string; value: string; ok: boolean }) {
  return <div className={`check ${ok ? 'check-ok' : 'check-no'}`}><span aria-hidden="true">{ok ? '✓' : '–'}</span><div><small>{label}</small><strong>{value}</strong></div></div>;
}

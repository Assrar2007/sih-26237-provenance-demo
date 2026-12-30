import { useState } from 'react';
import { maskToken } from '../../core/forensics';
import { Button, Caveat, Code, EmptyState, FilePicker, KeyValue, Panel, PanelHeader, Pill } from '../components';
import { short } from '../download';
import type { Screen } from '../routes';
import type { Sentinel } from '../state/useSentinel';

export function RecipientScreen({ app, navigate }: { app: Sentinel; navigate: (screen: Screen) => void }) {
  const [reveal, setReveal] = useState(false);
  const record = app.packages.find((item) => item.pkg.documentId === app.deskPackageId) ?? null;
  const usable = app.localIdentities.filter((identity) => !app.identities.find((record) => record.keyId === identity.keyId)?.revoked);
  const hasEnvelope = (keyId: string) => Boolean(record?.pkg.envelopes.some((envelope) => envelope.recipientKeyId === keyId));
  const latest = app.markedCopies[0];

  return <div className="grid-2-1">
    <div className="stack">
      <Panel labelledBy="pkg-h">
        <PanelHeader id="pkg-h" title="1 · Load package" subtitle="Pick a package from this session or import an exported file." />
        {app.packages.length > 0 && <div className="field">
          <label htmlFor="desk-pkg">Session package</label>
          <select id="desk-pkg" value={app.deskPackageId} onChange={(event) => app.setDeskPackageId(event.target.value)}>
            <option value="">Choose a package…</option>
            {app.packages.map((item) => <option key={item.pkg.documentId} value={item.pkg.documentId}>{item.pkg.fileName} · {item.pkg.envelopes.length} envelope(s) · {short(item.pkg.documentId, 8)}</option>)}
          </select>
        </div>}
        <FilePicker label="Import package file" accept=".json,application/json" fileName={null} hint="Malformed packages are rejected with a reason."
          onFile={async (file) => { const id = await app.importPackage(file); if (id) app.setDeskPackageId(id); }} />
        {app.importStatus && <p className={`status-line status-${app.importStatus.tone}`} role={app.importStatus.tone === 'error' ? 'alert' : 'status'}>{app.importStatus.text}</p>}
        {record && <KeyValue items={[['Document', record.pkg.fileName], ['Digest', <Code key="d">{short(record.pkg.originalDigest, 24)}</Code>], ['Envelopes', String(record.pkg.envelopes.length)]]} />}
      </Panel>

      <Panel labelledBy="key-h">
        <PanelHeader id="key-h" title="2 · Choose local key" subtitle="Only identities whose private keys are in this page's memory can decrypt." />
        {usable.length === 0
          ? <EmptyState glyph="◇" title="No private keys loaded" action={<Button onClick={() => navigate('keys')}>Open key registry</Button>}>Private keys are cleared on reload. Enroll or create demo identities first.</EmptyState>
          : <div className="field">
            <label htmlFor="desk-key">Enrolled local identity</label>
            <select id="desk-key" value={app.deskKeyId} onChange={(event) => app.setDeskKeyId(event.target.value)}>
              <option value="">Choose an identity…</option>
              {usable.map((identity) => <option key={identity.keyId} value={identity.keyId}>{identity.label} · {short(identity.keyId, 10)}{record ? hasEnvelope(identity.keyId) ? ' · has envelope' : ' · no envelope' : ''}</option>)}
            </select>
            {record && app.deskKeyId && !hasEnvelope(app.deskKeyId) && <p className="status-line status-error">This package has no envelope for the selected key; decryption will be refused.</p>}
          </div>}
      </Panel>

      <Panel labelledBy="run-h">
        <PanelHeader id="run-h" title="3 · Decrypt, mark, and sign" />
        <ol className="mini-steps">
          <li>ML-KEM decapsulation → HKDF → unwrap content key → AES-GCM decrypt → digest check</li>
          <li>Generate a random 128-bit session marker; add a visible footer and PDF Keywords token</li>
          <li>Sign the receipt (ML-DSA-65) with the marker's SHA-256 commitment; append to the local ledger</li>
        </ol>
        <div className="action-bar">
          <span className="fine">Each decryption creates a new marked copy and a new signed event.</span>
          <Button kind="primary" busy={app.busy === 'decrypt'} disabled={!record || !app.deskKeyId || Boolean(app.busy)} onClick={() => void app.decryptAtDesk()}>Decrypt, mark &amp; sign</Button>
        </div>
      </Panel>
    </div>

    <div className="stack">
      <Panel labelledBy="out-h">
        <PanelHeader id="out-h" title="Marked copy" />
        {!latest ? <EmptyState glyph="⇣" title="No marked copy yet">After decryption, the marked PDF and its receipt appear here.</EmptyState> : <>
          <KeyValue items={[
            ['File', latest.fileName],
            ['Ledger sequence', `#${latest.sequence}`],
            ['Event ID', <Code key="e">{short(latest.eventId, 16)}</Code>],
            ['Signer key', <Code key="k">{short(latest.recipientKeyId, 16)}</Code>],
            ['Marker', <span key="m"><Code>{reveal ? latest.token : maskToken(latest.token)}</Code> <Pill tone="warn">sensitive correlation data</Pill></span>],
            ['Commitment (in ledger)', <Code key="c">{short(latest.commitment, 24)}</Code>],
          ]} />
          <div className="inline-actions">
            <Button kind="primary" onClick={() => app.downloadMarked(latest)}>Download marked copy</Button>
            <Button kind="ghost" aria-pressed={reveal} onClick={() => setReveal(!reveal)}>{reveal ? 'Hide marker' : 'Reveal marker'}</Button>
          </div>
          <div className="inline-actions">
            <Button onClick={() => { void app.verifyBytes(latest.bytes, latest.fileName); navigate('verify'); }}>Verify this copy</Button>
            <Button onClick={() => app.inspectInLedger(latest.eventId)}>View signed event</Button>
          </div>
        </>}
        {app.markedCopies.length > 1 && <>
          <h3 className="sub">Earlier copies this session</h3>
          <ul className="row-list">{app.markedCopies.slice(1).map((copy) => <li key={copy.eventId} className="row-static">
            <span className="row-main"><strong>{copy.fileName}</strong><small>sequence #{copy.sequence}</small></span>
            <Button kind="ghost" onClick={() => app.downloadMarked(copy)}>Download</Button>
          </li>)}</ul>
        </>}
      </Panel>
      <Caveat title="Recipient accountability limits">The receipt shows that this enrolled key signed the event. Anyone controlling the key in this browser could do the same; it does not identify a person.</Caveat>
    </div>
  </div>;
}

import { useMemo } from 'react';
import { decryptionCountsFromLedger, summarizePackage } from '../../core/packageHistory';
import { Button, Caveat, Code, EmptyState, FilePicker, KeyValue, Panel, PanelHeader, Pill } from '../components';
import { formatBytes, formatTime, short } from '../download';
import type { Screen } from '../routes';
import type { Sentinel } from '../state/useSentinel';

export function DistributionsScreen({ app, navigate }: { app: Sentinel; navigate: (screen: Screen) => void }) {
  const available = app.identities.filter((identity) => !identity.revoked);
  const counts = useMemo(() => decryptionCountsFromLedger(app.ledger), [app.ledger]);
  const selected = app.packages.find((record) => record.pkg.documentId === app.selectedPackageId) ?? null;
  const summary = selected ? summarizePackage(selected, app.identities, counts) : null;
  const toggle = (keyId: string) => app.setDraftRecipients(app.draftRecipients.includes(keyId)
    ? app.draftRecipients.filter((key) => key !== keyId)
    : [...app.draftRecipients, keyId]);

  return <div className="grid-1-1">
    <div className="stack">
      <Panel labelledBy="new-h">
        <PanelHeader id="new-h" title="New distribution" subtitle="Encrypt the PDF once with AES-256-GCM, then wrap the content key per recipient with ML-KEM-768."
          right={(app.draftBytes || app.selectedPackageId) && <Button kind="ghost" onClick={app.resetDraft}>Start another</Button>} />
        <h3 className="sub">1 · Source document</h3>
        <FilePicker label="Choose PDF" accept="application/pdf,.pdf" fileName={app.draftFileName}
          hint={app.draftBytes ? `${formatBytes(app.draftBytes.length)} · stays on this device` : 'PDF up to 20 MiB · synthetic data only'}
          onFile={(file) => void app.loadDraftFile(file)} />
        <div className="inline-actions"><Button kind="ghost" busy={app.busy === 'sample'} onClick={() => void app.createSyntheticDraft()}>Generate synthetic sample PDF</Button></div>

        <h3 className="sub">2 · Authorized recipients <Pill>{app.draftRecipients.length} selected</Pill></h3>
        {available.length === 0
          ? <EmptyState glyph="◇" title="No active identities" action={<Button onClick={() => navigate('keys')}>Open key registry</Button>}>Enroll demo identities before creating a package.</EmptyState>
          : <fieldset className="checklist"><legend className="visually-hidden">Recipients</legend>
            {available.map((identity) => <label key={identity.keyId} className={app.draftRecipients.includes(identity.keyId) ? 'checked' : ''}>
              <input type="checkbox" checked={app.draftRecipients.includes(identity.keyId)} onChange={() => toggle(identity.keyId)} />
              <span><strong>{identity.label}</strong><small>key {identity.keyId}</small></span>
              {!app.privateKeys.has(identity.keyId) && <Pill tone="warn">no local private key</Pill>}
            </label>)}
          </fieldset>}

        <div className="action-bar">
          <span className="fine">The package holds ciphertext and one envelope per recipient. No private keys.</span>
          <Button kind="primary" busy={app.busy === 'encrypt'} disabled={!app.draftBytes || app.draftRecipients.length === 0 || Boolean(app.busy)} onClick={() => void app.encryptDraft()}>Encrypt &amp; add to session</Button>
        </div>
      </Panel>

      <Panel labelledBy="import-h">
        <PanelHeader id="import-h" title="Import package" subtitle="Validate a .sih-package.json file and add it to this session's list." />
        <FilePicker label="Import package" accept=".json,application/json" hint="Encrypted package · up to 32 MiB" fileName={null}
          onFile={(file) => void app.importPackage(file)} />
        {app.importStatus && <p className={`status-line status-${app.importStatus.tone}`} role={app.importStatus.tone === 'error' ? 'alert' : 'status'}>
          {app.importStatus.tone === 'error' ? '✕ Malformed package — ' : '✓ '}{app.importStatus.text}
        </p>}
      </Panel>
    </div>

    <div className="stack">
      <Panel labelledBy="hist-h">
        <PanelHeader id="hist-h" title="Session packages" subtitle="Kept in memory for this browser session only." right={<Pill>{app.packages.length}</Pill>} />
        {app.packages.length === 0 ? <EmptyState glyph="↗" title="No packages yet">Encrypt a document or import a package to see it here.</EmptyState> :
          <ul className="row-list" role="listbox" aria-label="Session packages">
            {app.packages.map((record) => {
              const s = summarizePackage(record, app.identities, counts);
              const active = record.pkg.documentId === app.selectedPackageId;
              return <li key={record.pkg.documentId}>
                <button type="button" role="option" aria-selected={active} className={`row-button ${active ? 'selected' : ''}`} onClick={() => app.setSelectedPackageId(record.pkg.documentId)}>
                  <span className="row-main"><strong>{record.pkg.fileName}</strong><small>{s.envelopeCount} envelope(s) · {formatTime(record.addedAt)}</small></span>
                  <Pill tone={s.status === 'opened' ? 'good' : s.status === 'exported' ? 'info' : 'neutral'}>{s.status}</Pill>
                </button>
              </li>;
            })}
          </ul>}
      </Panel>

      <Panel labelledBy="detail-h">
        <PanelHeader id="detail-h" title="Package details" />
        {!summary || !selected ? <EmptyState glyph="▢" title="Select a package">Choose one from the session list to inspect it.</EmptyState> : <>
          <KeyValue items={[
            ['File', summary.fileName],
            ['Document ID', <Code key="d">{summary.documentId}</Code>],
            ['SHA-256 digest', <Code key="g" wrap>{summary.digest}</Code>],
            ['Ciphertext', formatBytes(summary.ciphertextBytes)],
            ['Algorithm profile', `${summary.algorithmProfile.kem} · ${summary.algorithmProfile.contentCipher} · ${summary.algorithmProfile.keyDerivation} · receipts ${summary.algorithmProfile.signature}`],
            ['Created', formatTime(summary.createdAt)],
            ['Origin / status', `${summary.origin} · ${summary.status}${selected.exportedAt ? ` (exported ${formatTime(selected.exportedAt)})` : ''}`],
          ]} />
          <h3 className="sub">Recipient envelopes ({summary.envelopeCount})</h3>
          <div className="table-wrap"><table>
            <thead><tr><th scope="col">Recipient</th><th scope="col">Key ID</th><th scope="col">KEM ct</th><th scope="col">Wrapped key</th><th scope="col">Decryptions</th></tr></thead>
            <tbody>{summary.envelopes.map((envelope) => <tr key={envelope.recipientKeyId}>
              <td>{envelope.recipientLabel ?? <em>not in local registry</em>}{envelope.recipientRevoked && <> <Pill tone="bad">revoked</Pill></>}</td>
              <td><Code>{short(envelope.recipientKeyId, 16)}</Code></td>
              <td>{envelope.kemCiphertextBytes} B</td>
              <td>{envelope.wrappedKeyBytes} B</td>
              <td>{envelope.decryptedEvents}</td>
            </tr>)}</tbody>
          </table></div>
          <div className="inline-actions">
            <Button kind="primary" onClick={() => app.openAtDesk(summary.documentId)}>Open at recipient desk</Button>
            <Button onClick={() => app.exportPackage(summary.documentId)}>Export package JSON</Button>
          </div>
        </>}
      </Panel>
      <Caveat tone="info" title="Transfer note">Session packages are not persisted. Export a package to keep it; move it on approved media. Envelope metadata shown here never includes private keys.</Caveat>
    </div>
  </div>;
}

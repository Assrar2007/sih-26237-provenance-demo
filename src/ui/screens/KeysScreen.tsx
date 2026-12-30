import { useState } from 'react';
import { historyForKey } from '../../core/keyLifecycle';
import { Button, Caveat, Code, EmptyState, Metric, Panel, PanelHeader, Pill } from '../components';
import { formatTime } from '../download';
import type { Screen } from '../routes';
import type { Sentinel } from '../state/useSentinel';

export function KeysScreen({ app }: { app: Sentinel; navigate: (screen: Screen) => void }) {
  const [label, setLabel] = useState('');
  const [historyFor, setHistoryFor] = useState<string | null>(null);
  const loaded = app.localIdentities.length;
  const d = app.dashboard.identities;

  return <div className="stack">
    <div className={`volatile-banner ${loaded ? 'has-keys' : ''}`} role="status">
      <span className="volatile-icon" aria-hidden="true">{loaded ? '◉' : '○'}</span>
      <div>
        <strong>{loaded ? `${loaded} private key set${loaded === 1 ? '' : 's'} held in page memory` : 'No private keys in memory'}</strong>
        <p>Private keys exist only in this tab's memory. Reloading or closing the page erases them; they are never written to localStorage, packages, ledger entries, or reports.</p>
      </div>
      <Button kind="danger" disabled={!loaded} onClick={app.discardPrivateKeys}>Discard session keys now</Button>
    </div>

    <div className="metric-grid">
      <Metric label="Enrolled" value={d.total} />
      <Metric label="Active" value={d.active} tone="good" />
      <Metric label="Revoked" value={d.revoked} tone={d.revoked ? 'warn' : 'neutral'} />
      <Metric label="Private key loaded" value={d.privateLoaded} detail="Active identities usable for decryption here" />
    </div>

    <div className="grid-1-2">
      <div className="stack">
        <Panel labelledBy="enroll-h">
          <PanelHeader id="enroll-h" title="Enroll identity" subtitle="Generates ML-KEM-768 and ML-DSA-65 key pairs in this browser." />
          <form onSubmit={(event) => { event.preventDefault(); void app.enrollIdentity(label).then((ok) => ok && setLabel('')); }}>
            <div className="field">
              <label htmlFor="id-label">Pseudonymous label</label>
              <input id="id-label" value={label} maxLength={64} onChange={(event) => setLabel(event.target.value)} placeholder="e.g. Demo recipient C" aria-describedby="id-label-hint" />
              <small id="id-label-hint">Use an alias. The label is stored with the public record and is not verified.</small>
            </div>
            <div className="inline-actions">
              <Button kind="primary" type="submit" busy={app.busy === 'enroll'} disabled={!label.trim() || Boolean(app.busy)}>Generate &amp; enroll</Button>
              <Button busy={app.busy === 'demo-keys'} disabled={Boolean(app.busy)} onClick={() => void app.createDemoIdentities()}>Create two demo identities</Button>
            </div>
          </form>
        </Panel>
        <Caveat title="Key limitations">
          <ul>
            <li>Reload clears private keys. There is deliberately no key backup or export: no defensible, tested design is implemented.</li>
            <li>Persisted public records do not prove real-world identity. Anyone with access to this browser can enroll a key with any label.</li>
            <li>Revocation blocks future distribution and decryption in this UI. It does not invalidate past signatures or establish when a key was compromised.</li>
            <li>Key history is an unsigned local log, as editable as the rest of localStorage.</li>
          </ul>
        </Caveat>
      </div>

      <Panel labelledBy="reg-h">
        <PanelHeader id="reg-h" title="Registry" subtitle="Public keys persist locally. Fingerprint = first 96 bits of SHA-256(KEM pk ‖ DSA pk)."
          right={<Button onClick={app.exportPublicRegistry} disabled={app.identities.length === 0}>Export public registry</Button>} />
        {app.identities.length === 0 ? <EmptyState glyph="◇" title="No identities enrolled">Create the demo identities to try the full workflow.</EmptyState> :
          <ul className="identity-list">{app.identities.map((identity) => {
            const hasPrivate = app.privateKeys.has(identity.keyId);
            const history = historyForKey(app.keyEvents, identity.keyId);
            const open = historyFor === identity.keyId;
            return <li key={identity.keyId} className={identity.revoked ? 'revoked' : ''}>
              <div className="identity-main">
                <strong>{identity.label}</strong>
                <Code>{identity.keyId}</Code>
                <div className="pill-row">
                  <Pill tone={identity.revoked ? 'bad' : 'good'}>{identity.revoked ? 'revoked' : 'active'}</Pill>
                  <Pill tone={hasPrivate ? 'info' : 'neutral'}>{hasPrivate ? 'private key in memory' : 'public key only'}</Pill>
                  <small>enrolled {formatTime(identity.createdAt)}</small>
                </div>
              </div>
              <div className="identity-actions">
                <Button kind="ghost" aria-expanded={open} onClick={() => setHistoryFor(open ? null : identity.keyId)}>History ({history.length})</Button>
                <Button kind={identity.revoked ? 'secondary' : 'danger'} onClick={() => app.toggleRevocation(identity)}>{identity.revoked ? 'Re-authorize' : 'Revoke'}</Button>
              </div>
              {open && <ol className="history">{history.length === 0 ? <li>No lifecycle events recorded (enrolled before history tracking).</li> :
                history.map((event) => <li key={event.id}><Pill tone={event.action === 'revoked' ? 'bad' : event.action === 'enrolled' ? 'info' : 'good'}>{event.action}</Pill> {formatTime(event.at)}</li>)}</ol>}
            </li>;
          })}</ul>}
      </Panel>
    </div>
  </div>;
}

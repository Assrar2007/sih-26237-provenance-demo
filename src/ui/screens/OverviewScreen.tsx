import { Button, Caveat, EmptyState, Metric, Panel, PanelHeader, Pill, Steps } from '../components';
import { formatTime, short } from '../download';
import type { Screen } from '../routes';
import type { Sentinel } from '../state/useSentinel';
import { statusTone, statusLabel } from './shared';

export function OverviewScreen({ app, navigate }: { app: Sentinel; navigate: (screen: Screen) => void }) {
  const d = app.dashboard;
  const recentEvents = [...app.ledger].reverse().slice(0, 5);
  const labelFor = (keyId: string) => app.identities.find((identity) => identity.keyId === keyId)?.label ?? 'Unknown key';
  return <div className="stack">
    <div className="metric-grid">
      <Metric label="Enrolled identities" value={d.identities.total} detail={`${d.identities.privateLoaded} with private key in this session`} onClick={() => navigate('keys')} />
      <Metric label="Active / revoked keys" value={<>{d.identities.active}<span className="metric-sep">/</span>{d.identities.revoked}</>} detail="Revocation logged in key history" tone={d.identities.revoked ? 'warn' : 'neutral'} onClick={() => navigate('keys')} />
      <Metric label="Distributions this session" value={d.distributions} detail="Session-only; lost on reload" onClick={() => navigate('distributions')} />
      <Metric label="Ledger entries" value={d.ledgerEntries} detail={d.integrityDetail}
        tone={d.integrity === 'valid' ? 'good' : d.integrity === 'checking' ? 'neutral' : 'bad'} onClick={() => navigate('ledger')} />
      <Metric label="Forensic checks" value={d.verifications.total}
        detail={d.verifications.total ? `${d.verifications.verified} verified · ${d.verifications.noMatch} no match · ${d.verifications.problems} problem` : 'None run this session'}
        tone={d.verifications.problems ? 'warn' : 'neutral'} onClick={() => navigate('verify')} />
    </div>

    <div className="grid-2-1">
      <Panel labelledBy="workflow-h">
        <PanelHeader id="workflow-h" title="Guided demo workflow" subtitle="Each step completes only when the real operation has run in this browser."
          right={<Button kind="primary" busy={app.busy === 'walkthrough'} disabled={Boolean(app.busy)} onClick={() => void app.startWalkthrough()}>Start synthetic walkthrough</Button>} />
        <Steps steps={d.steps} onGo={(target) => navigate(target as Screen)} />
        <p className="fine">The walkthrough only prepares inputs: it generates two test identities and a synthetic PDF. You still trigger encryption, decryption, signing, and verification yourself.</p>
      </Panel>

      <div className="stack">
        <Panel labelledBy="integrity-h" className={`integrity integrity-${d.integrity}`}>
          <PanelHeader id="integrity-h" title="Ledger integrity" />
          <p className="integrity-state">{d.integrity === 'checking' ? 'Checking…' : d.integrity === 'valid' ? 'Valid' : 'Needs review'}</p>
          <p className="fine">{d.integrityDetail}. Hash links and ML-DSA signatures in this browser only — not a distributed or immutable ledger.</p>
          <Button onClick={() => { void app.validateChain(); }}>Re-validate chain</Button>
        </Panel>
        <Panel labelledBy="attention-h">
          <PanelHeader id="attention-h" title="Needs attention" right={<Pill tone={d.attention.length ? 'warn' : 'good'}>{d.attention.length}</Pill>} />
          {d.attention.length === 0 ? <p className="fine">Nothing needs attention right now.</p> :
            <ul className="attention-list">{d.attention.map((item) => <li key={item.text} className={`att-${item.tone}`}>
              <span>{item.text}</span>
              <Button kind="ghost" onClick={() => navigate(item.target as Screen)}>Open</Button>
            </li>)}</ul>}
        </Panel>
      </div>
    </div>

    <div className="grid-2">
      <Panel labelledBy="events-h">
        <PanelHeader id="events-h" title="Latest ledger events" right={<Button kind="ghost" onClick={() => navigate('ledger')}>All events</Button>} />
        {recentEvents.length === 0 ? <EmptyState glyph="▤" title="No signed events yet">Events appear after a recipient decrypts a package.</EmptyState> :
          <ul className="row-list">{recentEvents.map((entry) => <li key={entry.event.eventId}>
            <button type="button" className="row-button" onClick={() => app.inspectInLedger(entry.event.eventId)}>
              <span className="seq">#{entry.sequence}</span>
              <span className="row-main"><strong>{labelFor(entry.event.recipientKeyId)}</strong><small>doc {short(entry.event.documentId)} · {formatTime(entry.event.timestamp)}</small></span>
              <Pill tone={statusTone(app.entryStates.get(entry.event.eventId))}>{statusLabel(app.entryStates.get(entry.event.eventId))}</Pill>
            </button>
          </li>)}</ul>}
      </Panel>
      <Panel labelledBy="dists-h">
        <PanelHeader id="dists-h" title="Recent distributions" right={<Button kind="ghost" onClick={() => navigate('distributions')}>Manage</Button>} />
        {app.packages.length === 0 ? <EmptyState glyph="↗" title="No packages this session">Create or import a package in Distributions.</EmptyState> :
          <ul className="row-list">{app.packages.slice(0, 5).map((record) => <li key={record.pkg.documentId}>
            <button type="button" className="row-button" onClick={() => { app.setSelectedPackageId(record.pkg.documentId); navigate('distributions'); }}>
              <span className="seq">{record.pkg.envelopes.length}✉</span>
              <span className="row-main"><strong>{record.pkg.fileName}</strong><small>{record.origin} · {formatTime(record.addedAt)}</small></span>
              <Pill tone={record.exportedAt ? 'good' : 'neutral'}>{record.exportedAt ? 'exported' : record.origin}</Pill>
            </button>
          </li>)}</ul>}
      </Panel>
    </div>

    {d.verifications.recent.length > 0 && <Panel labelledBy="ver-h">
      <PanelHeader id="ver-h" title="Recent verification outcomes" />
      <ul className="row-list">{d.verifications.recent.map((item) => <li key={item.id} className="row-static">
        <span className="row-main"><strong>{item.fileName}</strong><small>{formatTime(item.at)}</small></span>
        <Pill tone={item.status === 'verified' ? 'good' : item.status === 'no-match' ? 'neutral' : 'bad'}>{item.status.replaceAll('-', ' ')}</Pill>
      </li>)}</ul>
    </Panel>}

    <Caveat title="What this demo does and does not show">
      <ul>
        <li>Single-browser hash-linked ledger in localStorage. A device administrator can rewrite it; it is tamper-evident only against a trusted copy.</li>
        <li>A valid signature associates an event with an enrolled public key. It does not prove who controlled the key or who leaked a document.</li>
        <li>The marker is a visible footer plus a PDF metadata token. It is neither invisible nor robust.</li>
        <li>PQC provider is demo-only, unaudited, and not FIPS-validated. Do not use sensitive or classified documents.</li>
      </ul>
    </Caveat>
  </div>;
}

import { useEffect, useMemo, useRef, useState } from 'react';
import { emptyFilters, filterLedger, type LedgerFilters } from '../../core/ledgerQuery';
import { wasRevokedAt } from '../../core/keyLifecycle';
import { Button, Caveat, Code, EmptyState, KeyValue, Metric, Panel, PanelHeader, Pill } from '../components';
import { formatTime, short } from '../download';
import type { Screen } from '../routes';
import type { Sentinel } from '../state/useSentinel';
import { statusLabel, statusTone } from './shared';

export function LedgerScreen({ app, navigate }: { app: Sentinel; navigate: (screen: Screen) => void }) {
  const [filters, setFilters] = useState<LedgerFilters>(emptyFilters);
  const selectedId = app.ledgerFocus;
  const detailRef = useRef<HTMLDivElement>(null);
  const rows = useMemo(() => [...filterLedger(app.ledger, filters, app.entryStates, app.identities)].reverse(), [app.ledger, filters, app.entryStates, app.identities]);
  const selected = app.ledger.find((entry) => entry.event.eventId === selectedId) ?? null;
  const signer = selected ? app.identities.find((identity) => identity.keyId === selected.event.recipientKeyId) : undefined;
  const set = (patch: Partial<LedgerFilters>) => setFilters((current) => ({ ...current, ...patch }));
  const active = Object.entries(filters).some(([key, value]) => key === 'state' ? value !== 'all' : value !== '');
  const forensicEventId = app.forensicRun?.result.matchedEvent?.eventId;

  useEffect(() => { if (selectedId) detailRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [selectedId]);

  const chain = app.chain;
  return <div className="stack">
    <div className="metric-grid three">
      <Metric label="Signed events" value={app.ledger.length} detail="This browser only" />
      <Metric label="Chain status" value={chain === null ? 'Checking' : chain.valid ? 'Valid' : 'Needs review'} tone={chain === null ? 'neutral' : chain.valid ? 'good' : 'bad'}
        detail={chain === null ? 'Verifying…' : chain.valid ? `${chain.checkedEntries} entries checked${app.chainCheckedAt ? ` · ${formatTime(app.chainCheckedAt)}` : ''}` : chain.error} />
      <Metric label="Trust model" value="Single device" detail="Tamper-evident against a trusted copy; not immutable" />
    </div>

    <Panel labelledBy="filter-h">
      <PanelHeader id="filter-h" title="Search and filter" right={<>
        {active && <Button kind="ghost" onClick={() => setFilters(emptyFilters)}>Clear filters</Button>}
        <Button kind="primary" busy={chain === null} onClick={() => void app.validateChain()}>Validate full chain</Button>
      </>} />
      <div className="filter-grid" role="search">
        <div className="field wide"><label htmlFor="f-text">Search</label><input id="f-text" type="search" value={filters.text} onChange={(event) => set({ text: event.target.value })} placeholder="ID, digest, key, label, entry hash…" /></div>
        <div className="field"><label htmlFor="f-event">Event ID</label><input id="f-event" value={filters.eventId} onChange={(event) => set({ eventId: event.target.value })} /></div>
        <div className="field"><label htmlFor="f-key">Recipient key ID</label><input id="f-key" value={filters.recipientKeyId} onChange={(event) => set({ recipientKeyId: event.target.value })} /></div>
        <div className="field"><label htmlFor="f-doc">Document ID / digest</label><input id="f-doc" value={filters.document} onChange={(event) => set({ document: event.target.value })} /></div>
        <div className="field"><label htmlFor="f-state">Verification state</label>
          <select id="f-state" value={filters.state} onChange={(event) => set({ state: event.target.value as LedgerFilters['state'] })}>
            <option value="all">All</option><option value="verified">Verified</option><option value="invalid-signature">Bad signature</option><option value="unknown-key">Unknown key</option><option value="chain-break">Chain break</option>
          </select></div>
      </div>
      <p className="fine" role="status">{rows.length} of {app.ledger.length} events shown.</p>
    </Panel>

    <div className="grid-3-2">
      <Panel labelledBy="tbl-h">
        <PanelHeader id="tbl-h" title="Events" />
        {app.ledger.length === 0
          ? <EmptyState glyph="▤" title="No decryption events yet" action={<Button onClick={() => navigate('recipient')}>Open recipient desk</Button>}>Signed receipts appear here after a recipient decrypts a package.</EmptyState>
          : rows.length === 0 ? <EmptyState glyph="⌕" title="No events match these filters" action={<Button onClick={() => setFilters(emptyFilters)}>Clear filters</Button>} />
            : <div className="table-wrap"><table className="ledger-table">
              <caption className="visually-hidden">Ledger events, newest first. Select a row to see its details.</caption>
              <thead><tr><th scope="col">Seq</th><th scope="col">Event</th><th scope="col">Recipient key</th><th scope="col">Recorded</th><th scope="col">State</th></tr></thead>
              <tbody>{rows.map((entry) => {
                const isSel = entry.event.eventId === selectedId;
                return <tr key={entry.event.eventId} className={isSel ? 'selected' : ''} aria-selected={isSel}>
                  <td><button type="button" className="link-button" onClick={() => app.setLedgerFocus(entry.event.eventId)} aria-label={`Show details for event ${entry.sequence}`}>#{entry.sequence}</button></td>
                  <td><Code>{short(entry.event.eventId, 12)}</Code>{entry.event.eventId === forensicEventId && <> <Pill tone="info">forensic match</Pill></>}</td>
                  <td><Code>{short(entry.event.recipientKeyId, 10)}</Code></td>
                  <td>{formatTime(entry.event.timestamp)}</td>
                  <td><Pill tone={statusTone(app.entryStates.get(entry.event.eventId))}>{statusLabel(app.entryStates.get(entry.event.eventId))}</Pill></td>
                </tr>;
              })}</tbody>
            </table></div>}
      </Panel>

      <div ref={detailRef}>
        <Panel labelledBy="det-h">
          <PanelHeader id="det-h" title="Event detail" right={selected && <Button kind="ghost" onClick={() => app.setLedgerFocus(null)}>Close</Button>} />
          {!selected ? <EmptyState glyph="▢" title="Select an event">Choose a sequence number to inspect its signed fields.</EmptyState> : <>
            <KeyValue items={[
              ['Sequence', `#${selected.sequence}`],
              ['Verification', <Pill key="s" tone={statusTone(app.entryStates.get(selected.event.eventId))}>{statusLabel(app.entryStates.get(selected.event.eventId))}</Pill>],
              ['Timestamp', `${formatTime(selected.event.timestamp)} (local clock, not attested)`],
              ['Event ID', <Code key="e" wrap>{selected.event.eventId}</Code>],
              ['Document ID', <Code key="d" wrap>{selected.event.documentId}</Code>],
              ['Document digest', <Code key="g" wrap>{selected.event.documentDigest}</Code>],
              ['Signer key', <span key="k"><Code>{selected.event.recipientKeyId}</Code> · {signer?.label ?? 'unknown'}{signer?.revoked && <> <Pill tone="bad">now revoked</Pill></>}</span>],
              ['Key revoked at signing?', wasRevokedAt(app.keyEvents, selected.event.recipientKeyId, selected.event.timestamp) ? 'Yes (per local key history)' : 'No (per local key history)'],
              ['Marker commitment', <Code key="c" wrap>{selected.event.watermarkCommitment}</Code>],
              ['Previous hash', <Code key="p" wrap>{selected.previousHash}</Code>],
              ['Entry hash', <Code key="h" wrap>{selected.entryHash}</Code>],
              ['Algorithms', `${selected.event.algorithms.signature} signature · ${selected.event.algorithms.kem}`],
            ]} />
            <details className="raw"><summary>Signed canonical event JSON</summary><pre>{JSON.stringify(selected.event, null, 2)}</pre></details>
          </>}
        </Panel>
      </div>
    </div>
    <Caveat title="Local hash chain, not a blockchain">Entries are linked by SHA-256 and signed with ML-DSA-65, then stored in this browser's localStorage. There are no independent validators or quorum; an administrator of this device can rewrite the ledger and the key registry. Compare against an independently held copy to detect a full rewrite.</Caveat>
  </div>;
}

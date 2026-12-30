import { useState } from 'react';
import { inspectPdf, maskToken, type ForensicResult } from '../../core/forensics';
import { applySessionWatermark, createSamplePdf } from '../../core/watermark';
import { describeEmbedding, LAB_CASES, runAllLabCases, type LabCaseResult } from '../../core/watermarkLab';
import { Button, Caveat, Code, EmptyState, KeyValue, Panel, PanelHeader, Pill, type Tone } from '../components';
import { downloadFile, messageOf, short } from '../download';
import type { Screen } from '../routes';
import type { Sentinel } from '../state/useSentinel';

type Specimen = { bytes: Uint8Array; token: string; commitment: string; source: 'ledger' | 'standalone'; label: string };
const OUTCOME_TONE: Record<LabCaseResult['outcome'], Tone> = { extracted: 'good', missing: 'warn', ambiguous: 'warn', error: 'bad' };

export function WatermarkLabScreen({ app, navigate }: { app: Sentinel; navigate: (screen: Screen) => void }) {
  const [specimen, setSpecimen] = useState<Specimen | null>(null);
  const [embedding, setEmbedding] = useState<Awaited<ReturnType<typeof describeEmbedding>> | null>(null);
  const [match, setMatch] = useState<ForensicResult | null>(null);
  const [cases, setCases] = useState<LabCaseResult[] | null>(null);
  const [state, setState] = useState<'idle' | 'working' | 'error'>('idle');
  const [error, setError] = useState('');
  const [reveal, setReveal] = useState(false);
  const latest = app.markedCopies[0];

  async function use(next: Specimen) {
    setState('working');
    setError('');
    setCases(null);
    setReveal(false);
    try {
      setSpecimen(next);
      setEmbedding(await describeEmbedding(next.bytes));
      setMatch(await inspectPdf(next.bytes, app.ledger, app.identities, app.chain?.valid ?? false));
      setState('idle');
    } catch (err) {
      setError(messageOf(err));
      setState('error');
    }
  }

  async function generateStandalone() {
    const marked = await applySessionWatermark(await createSamplePdf());
    await use({ ...marked, source: 'standalone', label: 'Standalone lab sample (not recorded in ledger)' });
  }

  async function runCases() {
    if (!specimen) return;
    setState('working');
    try {
      setCases(await runAllLabCases(specimen.bytes, specimen.token));
      setState('idle');
    } catch (err) {
      setError(messageOf(err));
      setState('error');
    }
  }

  return <div className="stack">
    <Caveat tone="info" title="What the current implementation embeds">
      Two things, both added by <code>applySessionWatermark</code>: (1) a <strong>visible</strong> 7 pt footer text <code>FORENSIC SESSION MARKER &lt;token&gt;</code> on every page, and (2) the same token in the PDF <strong>Keywords metadata</strong> field. Only the metadata token is machine-extracted. The marker is not invisible and not robust: stripping metadata defeats extraction even though the footer stays visible.
    </Caveat>

    <div className="grid-1-1">
      <Panel labelledBy="spec-h">
        <PanelHeader id="spec-h" title="1 · Generate a marker" subtitle="Use a real marked copy from the recipient desk, or a standalone sample." />
        <div className="inline-actions">
          <Button kind="primary" disabled={!latest || state === 'working'} onClick={() => latest && void use({ ...latest, source: 'ledger', label: `${latest.fileName} (ledger #${latest.sequence})` })}>
            {latest ? 'Use latest marked copy' : 'No marked copy yet'}
          </Button>
          <Button busy={state === 'working' && !specimen} disabled={state === 'working'} onClick={() => void generateStandalone()}>Generate standalone sample</Button>
        </div>
        {!latest && <p className="fine">To test matching against a signed event, decrypt a package at the <button type="button" className="link-button" onClick={() => navigate('recipient')}>recipient desk</button> first.</p>}
        {state === 'error' && <p className="status-line status-error" role="alert">{error}</p>}
        {specimen && embedding && <>
          <h3 className="sub">2 · What was embedded</h3>
          <KeyValue items={[
            ['Specimen', specimen.label],
            ['Pages with footer', String(embedding.pages)],
            ['Footer', embedding.footerTemplate],
            ['Token', <span key="t"><Code>{reveal ? specimen.token : maskToken(specimen.token)}</Code> <Pill tone="warn">sensitive correlation data</Pill></span>],
            ['Keywords field', <Code key="k">{reveal ? embedding.keywords : maskToken(embedding.keywords)}</Code>],
            ['SHA-256 commitment (signed in ledger)', <Code key="c" wrap>{specimen.commitment}</Code>],
          ]} />
          <div className="inline-actions">
            <Button kind="ghost" aria-pressed={reveal} onClick={() => setReveal(!reveal)}>{reveal ? 'Hide token' : 'Reveal token'}</Button>
            <Button kind="ghost" onClick={() => downloadFile('lab-specimen.pdf', specimen.bytes.slice().buffer as ArrayBuffer, 'application/pdf')}>Download specimen PDF</Button>
          </div>
        </>}
      </Panel>

      <Panel labelledBy="match-h">
        <PanelHeader id="match-h" title="3 · Extract and match" subtitle="Same code path as Forensic verification." />
        {!match ? <EmptyState glyph="⌗" title="No specimen yet">Generate a marker to see extraction and ledger matching.</EmptyState> : <>
          <KeyValue items={[
            ['Extraction', match.extraction],
            ['Extracted token equals generated', match.token === specimen?.token ? 'Yes' : 'No'],
            ['Ledger match', match.matchedEvent ? `Event #${match.matchedEvent.sequence} (${short(match.matchedEvent.eventId, 10)})` : 'None'],
            ['Signature', match.signatureValid === true ? 'Valid' : match.signatureValid === false ? 'Invalid' : 'Not checked'],
            ['Outcome', <Pill key="o" tone={match.status === 'verified' ? 'good' : 'neutral'}>{match.status.replaceAll('-', ' ')}</Pill>],
          ]} />
          {specimen?.source === 'standalone' && <p className="fine">Expected: the standalone sample was never decrypted through a package, so there is no ledger event and the outcome is “no match”.</p>}
          {match.matchedEvent && <Button onClick={() => app.inspectInLedger(match.matchedEvent!.eventId)}>Inspect the signed event</Button>}
        </>}
      </Panel>
    </div>

    <Panel labelledBy="cases-h">
      <PanelHeader id="cases-h" title="4 · Test cases" subtitle="Each case transforms the specimen locally, then runs the real extractor."
        right={<Button kind="primary" busy={state === 'working' && Boolean(specimen)} disabled={!specimen || state === 'working'} onClick={() => void runCases()}>Run all test cases</Button>} />
      <div className="table-wrap"><table className="lab-table">
        <thead><tr><th scope="col">Case</th><th scope="col">Transformation</th><th scope="col">Extractor result</th><th scope="col">Equals original</th><th scope="col">Page content (footer) untouched</th><th scope="col">Detail</th></tr></thead>
        <tbody>{LAB_CASES.map((item) => {
          const result = cases?.find((c) => c.id === item.id);
          return <tr key={item.id}>
            <th scope="row">{item.title}</th>
            <td>{item.transformation}</td>
            <td>{result ? <Pill tone={OUTCOME_TONE[result.outcome]}>{result.outcome}</Pill> : <span className="fine">{specimen ? 'not run' : 'needs specimen'}</span>}</td>
            <td>{result ? result.matchesOriginal ? 'Yes' : 'No' : '—'}</td>
            <td>{result ? result.footerUntouched ? 'Yes (not machine-read)' : 'No' : '—'}</td>
            <td>{result?.detail ?? ''}</td>
          </tr>;
        })}</tbody>
      </table></div>
      <p className="fine">Only pdf-lib re-save is tested. No testing for cropping, other editors, printing/scanning, OCR, screenshots, or format conversion; assume those can remove the marker.</p>
    </Panel>

    <Caveat title="Interpretation">A marker match associates a file with a ledger event. It does not prove who leaked a document — anyone holding the marked copy can pass it on, and markers can be copied into other files.</Caveat>
  </div>;
}

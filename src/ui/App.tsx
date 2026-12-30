import { useCallback, useEffect, useRef, useState } from 'react';
import { routes, screenFromHash, type Screen } from './routes';
import { useSentinel } from './state/useSentinel';
import { Button } from './components';
import { OverviewScreen } from './screens/OverviewScreen';
import { DistributionsScreen } from './screens/DistributionsScreen';
import { RecipientScreen } from './screens/RecipientScreen';
import { ForensicScreen } from './screens/ForensicScreen';
import { LedgerScreen } from './screens/LedgerScreen';
import { KeysScreen } from './screens/KeysScreen';
import { WatermarkLabScreen } from './screens/WatermarkLabScreen';

export default function App() {
  const [screen, setScreen] = useState<Screen>(() => screenFromHash(window.location.hash));
  const [menuOpen, setMenuOpen] = useState(false);
  const headingRef = useRef<HTMLHeadingElement>(null);

  const navigate = useCallback((next: Screen) => {
    if (window.location.hash !== `#/${next}`) window.location.hash = `/${next}`;
    setScreen(next);
    setMenuOpen(false);
  }, []);

  useEffect(() => {
    const onHash = () => setScreen(screenFromHash(window.location.hash));
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  // Move focus to the page heading after navigation for keyboard and screen-reader users.
  const firstRender = useRef(true);
  useEffect(() => {
    if (firstRender.current) { firstRender.current = false; return; }
    headingRef.current?.focus();
    window.scrollTo({ top: 0 });
  }, [screen]);

  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') setMenuOpen(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [menuOpen]);

  const app = useSentinel(navigate);
  const route = routes.find((item) => item.id === screen)!;
  const groups = [...new Set(routes.map((item) => item.group))];
  const integrity = app.dashboard.integrity;
  const nextStep = app.dashboard.steps.find((step) => step.state === 'current');

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main">Skip to content</a>
      <aside className={`sidebar ${menuOpen ? 'open' : ''}`} aria-label="Primary">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">◈</span>
          <div><strong>Sentinel</strong><small>SIH 26237 · provenance demo</small></div>
          <button type="button" className="menu-close" aria-label="Close navigation" onClick={() => setMenuOpen(false)}>×</button>
        </div>
        <nav aria-label="Main navigation">
          {groups.map((group) => <div className="nav-group" key={group}>
            <span className="nav-group-label">{group}</span>
            <ul>
              {routes.filter((item) => item.group === group).map((item) => <li key={item.id}>
                <a href={`#/${item.id}`} className={`nav-item ${screen === item.id ? 'active' : ''}`} aria-current={screen === item.id ? 'page' : undefined}
                  onClick={(event) => { event.preventDefault(); navigate(item.id); }}>
                  <span className="nav-glyph" aria-hidden="true">{item.glyph}</span>
                  <span>{item.label}</span>
                  {item.id === 'ledger' && <span className={`nav-dot dot-${integrity}`} title={`Ledger: ${integrity}`} aria-label={`ledger ${integrity}`} />}
                </a>
              </li>)}
            </ul>
          </div>)}
        </nav>
        <div className="sidebar-foot">
          <div className="offline-badge"><span className="live-dot" aria-hidden="true" />Local-only · no network calls</div>
          <p>Demo PQC provider — not FIPS-validated. Synthetic data only.</p>
        </div>
      </aside>
      {menuOpen && <div className="scrim" onClick={() => setMenuOpen(false)} aria-hidden="true" />}

      <div className="main-column">
        <header className="topbar">
          <button type="button" className="menu-toggle" aria-label="Open navigation" aria-expanded={menuOpen} onClick={() => setMenuOpen(true)}>☰</button>
          <nav aria-label="Breadcrumb" className="breadcrumb">
            <ol>
              <li><a href="#/overview" onClick={(event) => { event.preventDefault(); navigate('overview'); }}>Sentinel</a></li>
              <li><span>{route.group}</span></li>
              <li aria-current="page">{route.label}</li>
            </ol>
          </nav>
          <div className="topbar-status">
            <span className={`chain-chip chip-${integrity}`} role="status">
              {integrity === 'checking' ? 'Checking ledger…' : integrity === 'valid' ? `Ledger valid · ${app.ledger.length}` : 'Ledger needs review'}
            </span>
          </div>
        </header>

        {app.walkthrough && <div className="walkthrough-bar" role="region" aria-label="Synthetic walkthrough">
          <span className="wt-tag">Walkthrough</span>
          <span>{nextStep ? <>Next: <strong>{nextStep.title}</strong> — {nextStep.detail}</> : <strong>All steps completed with real operations. Review the evidence or end the walkthrough.</strong>}</span>
          <div className="wt-actions">
            {nextStep && nextStep.target !== screen && <Button kind="primary" onClick={() => navigate(nextStep.target as Screen)}>Go to step</Button>}
            <Button kind="ghost" onClick={() => app.setWalkthrough(false)}>End walkthrough</Button>
          </div>
        </div>}

        <main id="main" className="page">
          <div className="page-heading">
            <div>
              <p className="eyebrow">{route.group}</p>
              <h1 ref={headingRef} tabIndex={-1}>{route.label}</h1>
              <p className="page-summary">{route.summary}</p>
            </div>
          </div>

          {(app.notice || app.storageError) && <div className={`notice notice-${app.storageError ? 'error' : app.notice?.tone}`} role={app.notice?.tone === 'error' || app.storageError ? 'alert' : 'status'}>
            <span className="notice-icon" aria-hidden="true">{app.storageError || app.notice?.tone === 'error' ? '!' : app.notice?.tone === 'success' ? '✓' : 'i'}</span>
            <div><strong>{app.storageError ? 'Local persistence warning' : app.notice?.title}</strong><p>{app.storageError || app.notice?.detail}</p></div>
            {!app.storageError && <button type="button" className="notice-close" aria-label="Dismiss message" onClick={() => app.setNotice(null)}>×</button>}
          </div>}

          {screen === 'overview' && <OverviewScreen app={app} navigate={navigate} />}
          {screen === 'distributions' && <DistributionsScreen app={app} navigate={navigate} />}
          {screen === 'recipient' && <RecipientScreen app={app} navigate={navigate} />}
          {screen === 'verify' && <ForensicScreen app={app} navigate={navigate} />}
          {screen === 'ledger' && <LedgerScreen app={app} navigate={navigate} />}
          {screen === 'keys' && <KeysScreen app={app} navigate={navigate} />}
          {screen === 'lab' && <WatermarkLabScreen app={app} navigate={navigate} />}

          <footer className="page-footer">
            <span>Single-browser prototype · public records in localStorage · private keys in page memory only</span>
            <span>Signatures associate events with enrolled keys — not with people.</span>
          </footer>
        </main>
      </div>
    </div>
  );
}

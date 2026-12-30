import { useId, useRef, type ButtonHTMLAttributes, type ReactNode } from 'react';

export function Panel({ children, className = '', labelledBy }: { children: ReactNode; className?: string; labelledBy?: string }) {
  return <section className={`panel ${className}`} aria-labelledby={labelledBy}>{children}</section>;
}

export function PanelHeader({ title, subtitle, right, id }: { title: string; subtitle?: string; right?: ReactNode; id?: string }) {
  return <header className="panel-header">
    <div><h2 id={id}>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>
    {right && <div className="panel-header-right">{right}</div>}
  </header>;
}

export type Tone = 'good' | 'warn' | 'bad' | 'neutral' | 'info';

export function Pill({ tone = 'neutral', children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`pill pill-${tone}`}>{children}</span>;
}

export function Metric({ label, value, detail, tone = 'neutral', onClick }: { label: string; value: ReactNode; detail?: ReactNode; tone?: Tone; onClick?: () => void }) {
  const body = <><span className="metric-label">{label}</span><strong className={`metric-value tone-${tone}`}>{value}</strong>{detail && <small>{detail}</small>}</>;
  return onClick
    ? <button type="button" className="metric metric-button" onClick={onClick}>{body}</button>
    : <div className="metric">{body}</div>;
}

export function EmptyState({ glyph = '○', title, children, action }: { glyph?: string; title: string; children?: ReactNode; action?: ReactNode }) {
  return <div className="empty-state" role="note">
    <span className="empty-glyph" aria-hidden="true">{glyph}</span>
    <strong>{title}</strong>
    {children && <p>{children}</p>}
    {action}
  </div>;
}

export function Caveat({ title, children, tone = 'warn' }: { title: string; children: ReactNode; tone?: 'warn' | 'info' }) {
  return <aside className={`caveat caveat-${tone}`}>
    <span aria-hidden="true">{tone === 'warn' ? '!' : 'i'}</span>
    <div><strong>{title}</strong><div className="caveat-body">{children}</div></div>
  </aside>;
}

export function KeyValue({ items }: { items: [string, ReactNode][] }) {
  return <dl className="kv">{items.map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>;
}

export function Code({ children, wrap = false }: { children: ReactNode; wrap?: boolean }) {
  return <code className={wrap ? 'code wrap' : 'code'}>{children}</code>;
}

export function Button({ kind = 'secondary', busy = false, children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { kind?: 'primary' | 'secondary' | 'ghost' | 'danger'; busy?: boolean }) {
  return <button type="button" {...rest} className={`btn btn-${kind} ${rest.className ?? ''}`} disabled={rest.disabled || busy} aria-busy={busy || undefined}>
    {busy && <span className="spinner" aria-hidden="true" />}{children}
  </button>;
}

/** Accessible file picker: a real button that opens a hidden native input. */
export function FilePicker({ label, accept, onFile, hint, fileName, disabled }: { label: string; accept: string; onFile: (file: File | null) => void; hint?: string; fileName?: string | null; disabled?: boolean }) {
  const input = useRef<HTMLInputElement>(null);
  const id = useId();
  return <div className={`file-picker ${fileName ? 'has-file' : ''}`}>
    <input ref={input} id={id} type="file" accept={accept} className="visually-hidden" tabIndex={-1} aria-hidden="true"
      onChange={(event) => { onFile(event.target.files?.[0] ?? null); event.target.value = ''; }} />
    <span className="file-icon" aria-hidden="true">{fileName ? '✓' : '↑'}</span>
    <div className="file-text"><strong>{fileName ?? 'No file selected'}</strong>{hint && <small>{hint}</small>}</div>
    <Button disabled={disabled} onClick={() => input.current?.click()}>{label}</Button>
  </div>;
}

export function Steps({ steps, onGo }: { steps: { id: string; title: string; detail: string; state: 'done' | 'current' | 'todo'; target: string }[]; onGo: (target: string) => void }) {
  return <ol className="steps">
    {steps.map((step, index) => <li key={step.id} className={`step step-${step.state}`} aria-current={step.state === 'current' ? 'step' : undefined}>
      <span className="step-marker" aria-hidden="true">{step.state === 'done' ? '✓' : index + 1}</span>
      <div className="step-body">
        <strong>{step.title}</strong>
        <small>{step.detail}</small>
      </div>
      <span className="visually-hidden">{step.state === 'done' ? 'completed' : step.state === 'current' ? 'next step' : 'not started'}</span>
      <Button kind={step.state === 'current' ? 'primary' : 'ghost'} onClick={() => onGo(step.target)}>{step.state === 'done' ? 'Review' : 'Open'}</Button>
    </li>)}
  </ol>;
}

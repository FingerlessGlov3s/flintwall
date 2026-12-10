import type { ReactNode } from 'react';

// A top-bar tooltip laid out to be read: a short heading, then one reading a line as a small two-column list (name,
// value), then what a click does on a line of its own. Never one run-on paragraph.

export interface TipRow {
  name: string;
  value: string;
  /** Set on the row that matters most (the hottest sensor): drawn bold, with this word after its name. */
  mark?: string;
}

export function Tip({ head, notes, rows, hint }: { head: ReactNode; notes?: ReactNode[]; rows?: TipRow[]; hint?: ReactNode }) {
  return (
    <div className="fw-tip" data-testid="tip">
      <p className="fw-tip-head">{head}</p>
      {notes?.filter(Boolean).map((n, i) => (
        <p key={i} className="fw-tip-note">
          {n}
        </p>
      ))}
      {rows && rows.length > 0 && (
        <dl className="fw-tip-rows" data-testid="tip-rows">
          {rows.map((r, i) => (
            <div key={`${r.name}-${i}`} className={`fw-tip-row${r.mark ? ' fw-tip-hot' : ''}`} data-testid="tip-row">
              <dt>
                {r.name}
                {r.mark && <span className="fw-tip-mark"> ({r.mark})</span>}
              </dt>
              <dd>{r.value}</dd>
            </div>
          ))}
        </dl>
      )}
      {hint && <p className="fw-tip-hint">{hint}</p>}
    </div>
  );
}

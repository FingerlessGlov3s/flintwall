import type { ReactNode } from 'react';
import type { StatusMeta, TypeMeta } from '../schema/types';

// The parts the hand-drawn status tabs share (A-4667): a card, label and value rows with an empty row left out, and
// the declared type of a field or of a record's part.

/** The type a status field, or a part of a record field, is declared with. */
export function typeOf(status: StatusMeta[], name: string, part?: string): TypeMeta {
  const f = status.find((s) => s.name === name)?.type;
  if (!part) return f ?? { kind: 'string' };
  const fields = f?.kind === 'record' ? f.fields : f?.elem?.fields;
  return fields?.find((x) => x.name === part)?.type ?? { kind: 'string' };
}

/** A card: a heading and its body. */
export function Card({ title, children, testid, extra, wide }: { title: string; children: ReactNode; testid: string; extra?: ReactNode; wide?: boolean }) {
  return (
    <section className={wide ? 'fw-card fw-card-wide' : 'fw-card'} data-testid={testid}>
      <header className="fw-card-head">
        <h3>{title}</h3>
        {extra}
      </header>
      <div className="fw-card-body">{children}</div>
    </section>
  );
}

/** Label and value rows, a row with no value left out. */
export function Facts({ rows }: { rows: [string, ReactNode, unknown][] }) {
  const shown = rows.filter(([, , v]) => v !== undefined && v !== null && v !== '');
  if (!shown.length) return null;
  return (
    <dl className="fw-dl">
      {shown.map(([k, node]) => (
        <div key={k} className="fw-dl-row" data-testid="fact" data-name={k}>
          <dt>{k}</dt>
          <dd>{node}</dd>
        </div>
      ))}
    </dl>
  );
}


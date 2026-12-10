import type { ReactNode } from 'react';
import { fmtAge, fmtBytes, fmtRate, store, type Row } from './data';
import { Addr } from './addr';
import { Spark } from './spark';
import { ZonePair } from './zones';

export interface Col {
  key: string;
  title: string;
  width: number;
  right?: boolean;
  /** Title explaining the column on hover. */
  hint?: string;
  render: (r: Row) => ReactNode;
  /** Width in comfortable mode, where it isn't just a scale of the compact one. */
  comfy?: number;
  /** Numeric sort value, for the columns that can sort. */
  sort?: (r: Row) => number;
}

const stateClass = (s: string) => (s === 'estab' ? 'ok' : s === 'syn-sent' ? 'warn' : 'muted');

// State is never colour alone: the word is always there.
export const COLUMNS: Col[] = [
  { key: 'flags', title: 'FLAGS', width: 56, hint: 'A assured, R seen reply, E expected, D dying, O offloaded, H hardware offloaded, s source NAT, d destination NAT, T helper', render: (r) => <span className="fw-mono fw-flags">{r.flags}</span> },
  { key: 'zones', title: 'ZONES', width: 142, render: (r) => <ZonePair pair={r.zones} /> },
  { key: 'rule', title: 'RULE', width: 88, comfy: 110, render: (r) => r.rule },
  // Room for [addr]:port at full IPv6 length: 47 characters, measured at the sizes in ui.css.
  { key: 'src', title: 'SRC', width: 318, comfy: 368, render: (r) => <Addr value={r.src} /> },
  { key: 'dst', title: 'DST', width: 288, comfy: 326, render: (r) => (<span className="fw-dst"><span className="fw-cc">{r.cc}</span><Addr value={r.dst} /></span>) },
  { key: 'svc', title: 'SVC', width: 74, comfy: 86, render: (r) => r.svc },
  { key: 'state', title: 'STATE', width: 88, render: (r) => <span className={`fw-state ${stateClass(r.state)}`}>{r.state}</span> },
  { key: 'age', title: 'AGE', width: 44, right: true, render: (r) => fmtAge(store.getTick() - r.started) },
  { key: 'timeout', title: 'TIMEOUT', width: 60, comfy: 80, right: true, render: (r) => fmtAge(r.timeout) },
  { key: 'rx', title: 'RX', width: 80, comfy: 84, right: true, render: (r) => fmtRate(r.rx), sort: (r) => r.rx },
  { key: 'tx', title: 'TX', width: 80, comfy: 84, right: true, render: (r) => fmtRate(r.tx), sort: (r) => r.tx },
  { key: 'total', title: 'TOTAL', width: 72, right: true, render: (r) => fmtBytes(r.total), sort: (r) => r.total },
  { key: 'spark', title: 'TRAFFIC', width: 96, comfy: 96, render: (r) => <Spark row={r} /> },
];

export const TOTAL_WIDTH = COLUMNS.reduce((a, c) => a + c.width, 0);

/** Comfortable text is 14 px, so its columns need more room than compact's. */
export const COMFORTABLE_SCALE = 1.1;
export const widthOf = (c: Col, comfortable: boolean) => (comfortable ? (c.comfy ?? Math.round(c.width * COMFORTABLE_SCALE)) : c.width);
export const totalWidth = (comfortable: boolean) => COLUMNS.reduce((a, c) => a + widthOf(c, comfortable), 0);

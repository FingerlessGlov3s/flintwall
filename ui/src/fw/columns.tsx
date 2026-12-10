import type { ReactNode } from 'react';
import { schemaStore } from '../api/stores';
import { MONO_PX, CELL_PAD, ADDRESS_CHARS } from '../schema/columns';
import { formatStatus, localTime } from '../schema/status';
import type { TypeMeta } from '../schema/types';
import { t, type Key } from '../i18n';
import { Text } from '../text/Text';
import { ActionTag, AddrText, DecisionTag, PairChips } from './bits';
import { RuleLink, type RuleNav } from './RuleNav';
import type { FwEvent, Source } from './model';
import type { Operator } from './search';
import type { Shown } from './shape';
import type { GeoInfo } from './stores';

// The columns of each tab (06-webui.md, Firewall log, Tracked connections). Units, lengths of time and the like are
// shown by the type the view's status field declares in the schema, so a counter's unit is the core's word.

export interface FwCol {
  id: string;
  label: Key;
  width: (density: 'compact' | 'comfortable') => number;
  addr?: boolean;
  render: (s: Shown, x: Ctx) => ReactNode;
  /** The text of the cell, for sorting and for a hover. */
  sort?: (e: FwEvent) => string | number | undefined;
  /** The search terms a right-click on the cell offers. */
  terms?: (e: FwEvent) => { key: Operator | ''; value: string }[];
  /** The view's own field to sort by in the core, where the schema declares it sortable. */
  serverSort?: string;
  /** The address the cell shows, for its double-click and its flag. */
  address?: (e: FwEvent) => string | undefined;
  /** True for a row with nothing in this column: when that is every row shown, the column is left out (A-5006). */
  empty?: (e: FwEvent) => boolean;
}

export interface Ctx {
  geo: Map<string, GeoInfo | null>;
  nat: 'original' | 'translated' | 'both';
  changed: (e: FwEvent) => number | undefined;
  now: number;
  /** Shows a rule in the rules window: the History's rule cell is a link (A-4750). */
  nav?: RuleNav;
}

/** A status field's declared type, from the schema of the view it comes from. */
export function statusType(path: string, name: string): TypeMeta {
  return schemaStore.get().byPath.get(path)?.status?.find((s) => s.name === name)?.type ?? { kind: 'string' };
}

/** A rate is measured between two reads of the table: on a connection's first read there is none yet, and it says so. */
const rate = (name: string, v: number | undefined) => (v === undefined ? <span className="fw-unset" title={t('fw.rate.first')} data-testid="rate-none">{t('fw.rate.none')}</span> : typed(CONN, name, v));

/** A status value's text, by its declared type. */
const typedText = (path: string, name: string, v: unknown) => formatStatus(statusType(path, name), v, true)?.text ?? '';

const typed = (path: string, name: string, v: unknown, cell = true) => {
  const s = formatStatus(statusType(path, name), v, cell);
  return s ? <span title={s.raw}>{s.text}</span> : <span className="fw-unset">{t('fw.none')}</span>;
};

const fixed = (c: number, f: number) => (d: 'compact' | 'comfortable') => (d === 'compact' ? c : f);
/** A full [IPv6]:port and a flag (06-webui.md, Long addresses). */
const addrWidth = (d: 'compact' | 'comfortable') => Math.ceil(ADDRESS_CHARS * MONO_PX[d] + CELL_PAD[d] + 22);

function endpoint(addr: string | undefined, port: number | undefined, country: string | undefined, x: Ctx) {
  if (!addr) return <span className="fw-unset">{t('fw.none')}</span>;
  const g = x.geo.get(addr);
  return <AddrText addr={addr} port={port} country={country ?? g?.country} countryName={g?.countryName} />;
}

/** The source and destination as the NAT toggle asks: as sent, as translated, or both. */
function natCell(orig: [string, number | undefined], xl: [string | undefined, number | undefined], country: string | undefined, x: Ctx) {
  const o = endpoint(orig[0], orig[1], country, x);
  if (!xl[0]) return o;
  const n = endpoint(xl[0], xl[1], undefined, x);
  if (x.nat === 'original') return o;
  if (x.nat === 'translated') return <span className="fw-nat-only" title={t('fw.nat.translated-only')}>{n}</span>;
  return (
    <span className="fw-nat-both">
      {o}
      <span className="fw-nat-arrow" aria-label={t('fw.nat.became')}>
        {' → '}
      </span>
      {n}
    </span>
  );
}

const time: FwCol = {
  id: 'time',
  label: 'fw.col.time',
  width: fixed(150, 176),
  render: ({ e }) => (e.time === undefined ? <span className="fw-unset">{t('fw.none')}</span> : <span className="fw-mono">{localTime(new Date(e.time).toISOString())}</span>),
  sort: (e) => e.time,
};
const act: FwCol = { id: 'action', label: 'fw.col.action', width: fixed(76, 90), render: ({ e }) => <ActionTag action={e.action} />, sort: (e) => e.action, terms: (e) => (e.action ? [{ key: 'action', value: e.action }] : []) };
const zones: FwCol = {
  id: 'zones',
  label: 'fw.col.zones',
  width: fixed(180, 210),
  render: ({ e }) => <PairChips from={e.from} to={e.to} />,
  sort: (e) => `${e.from}>${e.to}`,
  terms: (e) => [...(e.from && e.to ? [{ key: 'zone' as const, value: `${e.from}>${e.to}` }] : []), ...(e.from ? [{ key: 'zone' as const, value: `${e.from}>*` }] : []), ...(e.to ? [{ key: 'zone' as const, value: `*>${e.to}` }] : [])],
};
const ifs: FwCol = {
  id: 'interfaces',
  label: 'fw.col.interfaces',
  width: fixed(120, 140),
  render: ({ e }) => <Text value={e.inIf || e.outIf ? `${e.inIf || '-'}>${e.outIf || '-'}` : ''} mono />,
  sort: (e) => `${e.inIf}>${e.outIf}`,
  terms: (e) => [e.inIf, e.outIf].filter(Boolean).map((v) => ({ key: 'interface' as const, value: v })),
};
const rule: FwCol = {
  id: 'rule',
  label: 'fw.col.rule',
  width: fixed(130, 150),
  render: ({ e }, x) => {
    const at = x.changed(e);
    return (
      <span className="fw-rule-cell">
        {e.rule && x.nav && e.source === 'history' ? <RuleLink rule={e.rule} from={e.from} to={e.to} nav={x.nav} testid="hist-rule-link" /> : <Text value={e.rule || t('fw.rule.unknown')} />}
        {at !== undefined && (
          <span className="fw-changed" title={t('fw.rule.changed', { at: localTime(new Date(at).toISOString()) })} aria-label={t('fw.rule.changed', { at: localTime(new Date(at).toISOString()) })} data-testid="rule-changed">
            {' '}
            {t('fw.rule.changed-short')}
          </span>
        )}
      </span>
    );
  },
  sort: (e) => e.rule,
  terms: (e) => (e.rule ? [{ key: 'rule', value: e.rule }] : []),
};
const proto: FwCol = { id: 'proto', label: 'fw.col.proto', width: fixed(56, 64), render: ({ e }) => <Text value={e.proto} />, sort: (e) => e.proto };
const svc: FwCol = {
  id: 'service',
  label: 'fw.col.service',
  width: fixed(80, 96),
  render: ({ e }) => <Text value={e.service ?? (e.dport !== undefined ? String(e.dport) : '')} />,
  sort: (e) => e.service ?? e.dport,
  terms: (e) => [...(e.service ? [{ key: 'service' as const, value: e.service }] : []), ...(e.dport !== undefined ? [{ key: 'port' as const, value: String(e.dport) }] : [])],
};
const src: FwCol = {
  id: 'src',
  label: 'fw.col.src',
  width: addrWidth,
  addr: true,
  render: ({ e }, x) => natCell([e.src, e.sport], [e.xsrc, e.xsport], e.srcCountry, x),
  sort: (e) => e.src,
  terms: (e) => [...(e.src ? [{ key: 'src' as const, value: e.src }] : []), ...(e.sport !== undefined ? [{ key: 'port' as const, value: String(e.sport) }] : [])],
  address: (e) => e.src,
};
const dst: FwCol = {
  id: 'dst',
  label: 'fw.col.dst',
  width: addrWidth,
  addr: true,
  render: ({ e }, x) => natCell([e.dst, e.dport], [e.xdst, e.xdport], e.dstCountry, x),
  sort: (e) => e.dst,
  terms: (e) => [...(e.dst ? [{ key: 'dst' as const, value: e.dst }] : []), ...(e.dport !== undefined ? [{ key: 'port' as const, value: String(e.dport) }] : [])],
  address: (e) => e.dst,
};
const repeats: FwCol = {
  id: 'repeats',
  label: 'fw.col.repeats',
  width: fixed(48, 56),
  render: (s) => (s.repeats > 1 ? <span className="fw-repeats" title={t('fw.repeats.help', { n: s.repeats })} data-testid="repeats">×{s.repeats}</span> : s.e.count && s.e.count > 1 ? <span title={t('fw.count.help')}>×{s.e.count}</span> : null),
  sort: (e) => e.count,
};

const CONN = '/firewall/connection';
const HIST = '/firewall/history';

const flags: FwCol = {
  id: 'flags',
  label: 'fw.col.flags',
  width: fixed(58, 66),
  render: ({ e }) => (
    <span className="fw-mono fw-conn-flags" title={flagWords(e.flags ?? '')} aria-label={flagWords(e.flags ?? '')} data-testid="conn-flags" data-flags={e.flags}>
      {e.flags}
    </span>
  ),
  sort: (e) => e.flags,
};
const state: FwCol = { id: 'state', label: 'fw.col.state', width: fixed(84, 96), render: ({ e }) => <Text value={e.tcpState ?? ''} />, sort: (e) => e.tcpState };
const age: FwCol = { id: 'age', label: 'fw.col.age', width: fixed(64, 76), render: ({ e }) => typed(CONN, 'age', e.age), sort: (e) => e.age, serverSort: 'age' };
const timeout: FwCol = { id: 'timeout', label: 'fw.col.timeout', width: fixed(92, 104), render: ({ e }) => typed(CONN, 'timeout', e.timeout), sort: (e) => e.timeout, serverSort: 'timeout' };
// Rates, each way, read by the core for the rows it answered: the rows on screen (06-webui.md, Rates).
const rx: FwCol = { id: 'rx', label: 'fw.col.rx', width: fixed(88, 100), render: ({ e }) => rate('repl-rate', e.replRate), sort: (e) => e.replRate, serverSort: 'repl-rate' };
const tx: FwCol = { id: 'tx', label: 'fw.col.tx', width: fixed(88, 100), render: ({ e }) => rate('orig-rate', e.origRate), sort: (e) => e.origRate, serverSort: 'orig-rate' };
const total: FwCol = { id: 'total', label: 'fw.col.total', width: fixed(80, 92), render: ({ e }) => typed(CONN, 'total-bytes', e.bytes), sort: (e) => e.bytes, serverSort: 'total-bytes' };


// The History's own columns (A-4721).
const decision: FwCol = {
  id: 'decision',
  label: 'fw.col.decision',
  width: fixed(132, 150),
  render: ({ e }) => <DecisionTag decision={e.decision} state={e.state} kind={e.kind} action={e.action} />,
  sort: (e) => (e.state === 'open' ? 'open' : e.decision),
  terms: (e) => [{ key: 'kind' as const, value: e.state === 'open' ? 'open' : e.kind === 'connection' ? 'allowed' : (e.kind ?? '') }].filter((x) => x.value),
};
/** NAT in one cell: what it did, and the rows that did it. */
const natMerged: FwCol = {
  id: 'nat',
  label: 'fw.col.nat',
  width: fixed(110, 128),
  render: ({ e }) => {
    if (e.nat === undefined) return <span className="fw-unset" title={t('fw.nat.not-recorded')}>{t('fw.none')}</span>;
    const rules = [e.srcNatRule, e.dstNatRule].filter(Boolean).join(', ');
    return <Text value={e.nat === 'none' ? t('fw.nat.none') : rules ? `${e.nat}: ${rules}` : e.nat} />;
  },
  sort: (e) => e.nat,
  empty: (e) => e.nat === undefined || e.nat === 'none',
  terms: (e) => [...(e.nat ? [{ key: 'nat' as const, value: e.nat }] : []), ...[e.srcNatRule, e.dstNatRule].filter((x): x is string => !!x).map((v) => ({ key: 'nat' as const, value: v }))],
};
/** How long and how much: an open connection's age, an ended one's duration and bytes, when the record has them. */
const life: FwCol = {
  id: 'life',
  label: 'fw.col.life',
  width: fixed(132, 150),
  render: ({ e }) => {
    if (e.state === 'open') return <span data-testid="hist-age" title={t('fw.life.open.help')}>{e.age !== undefined ? t('fw.life.open', { age: typedText(HIST, 'age', e.age) }) : t('fw.decision.open')}</span>;
    const parts = [e.duration !== undefined ? typedText(HIST, 'duration', e.duration) : '', e.bytes !== undefined ? typedText(HIST, 'orig-bytes', e.bytes) : ''].filter(Boolean);
    return parts.length ? <span data-testid="hist-life">{parts.join(' · ')}</span> : <span className="fw-unset">{t('fw.none')}</span>;
  },
  sort: (e) => (e.state === 'open' ? (e.age ?? 0) : (e.duration ?? e.bytes)),
  empty: (e) => e.state !== 'open' && e.duration === undefined && e.bytes === undefined,
};

export function columnsFor(source: Source): FwCol[] {
  if (source === 'log') return [time, act, zones, ifs, rule, proto, src, dst, svc, repeats];
  if (source === 'conn') return [flags, zones, rule, src, dst, svc, state, age, timeout, rx, tx, total];
  return [time, decision, rule, zones, src, dst, svc, natMerged, life, repeats];
}

/** The connection flags, in words: the hover that explains them (06-webui.md, Tracked connections). */
export const FLAG_WORDS: Record<string, Key> = { A: 'fw.flag.A', R: 'fw.flag.R', E: 'fw.flag.E', D: 'fw.flag.D', O: 'fw.flag.O', H: 'fw.flag.H', s: 'fw.flag.s', d: 'fw.flag.d', T: 'fw.flag.T' };
export function flagWords(f: string): string {
  return [...f].map((c) => (FLAG_WORDS[c] ? t(FLAG_WORDS[c]) : c)).join(', ');
}

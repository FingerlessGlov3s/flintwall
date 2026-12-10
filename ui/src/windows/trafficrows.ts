// The rows of the live traffic table (/tool/traffic): the core sends one table of flows every interval, and this
// keeps their order steady from one table to the next (a flow keeps its place while it lasts, new ones go below) and
// sorts on request only.

export interface Flow {
  family?: string;
  'src-address'?: string;
  'dst-address'?: string;
  'src-port'?: number;
  'dst-port'?: number;
  'ip-protocol'?: string;
  'mac-protocol'?: string;
  'vlan-id'?: number;
  'has-vlan'?: boolean;
  dscp?: number;
  'has-dscp'?: boolean;
  tx: number;
  rx: number;
  'tx-packets': number;
  'rx-packets': number;
}

export interface Totals {
  tx: number;
  rx: number;
  'tx-packets': number;
  'rx-packets': number;
}

export interface TrafficTable {
  time?: string;
  seconds?: number;
  flows: Flow[];
  total: Totals;
  other?: Totals;
  'flows-folded'?: number;
  'flows-held'?: number;
  'dropped-by-kernel'?: number;
  malformed?: number;
}

/** The most rows drawn; the helper may hold up to 10000 flows. */
export const MAX_FLOW_ROWS = 500;

export type SortKey = 'sport' | 'dport' | 'tx' | 'rx' | 'txp' | 'rxp';
export interface Sort {
  key: SortKey;
  dir: 'desc' | 'asc';
}

/** What names a flow from one table to the next. */
export function flowKey(f: Flow): string {
  return [f.family ?? '', f['src-address'] ?? '', f['dst-address'] ?? '', f['src-port'] ?? 0, f['dst-port'] ?? 0, f['ip-protocol'] ?? '', f['mac-protocol'] ?? '', f['has-vlan'] ? f['vlan-id'] : '', f['has-dscp'] ? f.dscp : ''].join('|');
}

/** The protocol column: the IP protocol, else the link-layer one for traffic that is not IP. */
export const protoOf = (f: Flow) => f['ip-protocol'] || f['mac-protocol'] || '';

const value = (f: Flow, k: SortKey): number => ({ sport: f['src-port'] ?? 0, dport: f['dst-port'] ?? 0, tx: f.tx, rx: f.rx, txp: f['tx-packets'], rxp: f['rx-packets'] })[k];

/**
 * The flows in the order they are shown. `seen` is the order kept so far (key to first position), updated here: a
 * flow still in the table keeps its place, a new one goes below, and a flow that has gone is forgotten. With a sort
 * the order is the sort's, ties kept in the steady order.
 */
export function orderFlows(flows: Flow[], seen: Map<string, number>, sort: Sort | null): Flow[] {
  const keys = new Map(flows.map((f) => [f, flowKey(f)] as const));
  const live = new Set(keys.values());
  for (const k of [...seen.keys()]) if (!live.has(k)) seen.delete(k);
  let next = seen.size ? Math.max(...seen.values()) + 1 : 0;
  for (const f of flows) {
    const k = keys.get(f)!;
    if (!seen.has(k)) seen.set(k, next++);
  }
  const steady = [...flows].sort((a, b) => seen.get(keys.get(a)!)! - seen.get(keys.get(b)!)!);
  if (!sort) return steady;
  const sign = sort.dir === 'desc' ? -1 : 1;
  // Array.prototype.sort is stable, so equal values stay in the steady order.
  return steady.sort((a, b) => sign * (value(a, sort.key) - value(b, sort.key)));
}

/** The next sort for a press on a column: descending, ascending, then none. */
export function nextSort(cur: Sort | null, key: SortKey): Sort | null {
  if (!cur || cur.key !== key) return { key, dir: 'desc' };
  return cur.dir === 'desc' ? { key, dir: 'asc' } : null;
}

/** Bits a second as kbit/s, the one unit of the columns, so a column compares by eye. */
export function kbit(n: number): string {
  const k = n / 1000;
  return k.toLocaleString('en', { minimumFractionDigits: 0, maximumFractionDigits: k >= 100 ? 0 : 1 });
}

export const count = (n: number | undefined) => (n ?? 0).toLocaleString('en');

/** Reads one streamed `table` value into a table, or null if it is not one. */
export function readTable(v: unknown): TrafficTable | null {
  if (!v || typeof v !== 'object') return null;
  const t = v as Partial<TrafficTable>;
  if (!Array.isArray(t.flows) || !t.total || typeof t.total !== 'object') return null;
  return t as TrafficTable;
}

import { withPort } from '../ip/ip';
import { pairText, type FwEvent } from './model';

// What the Firewall window does with the events it has: group them, collapse repeats, count them over time for
// the timeline, and write them out as CSV or JSON (06-webui.md, Firewall log).

/** The fields events can be grouped by, each with how a value is read from an event. */
export const GROUPS: Record<string, (e: FwEvent) => string | undefined> = {
  src: (e) => e.src || undefined,
  dst: (e) => e.dst || undefined,
  service: (e) => e.service,
  port: (e) => (e.dport === undefined ? undefined : String(e.dport)),
  zone: (e) => pairText(e) || undefined,
  rule: (e) => e.rule || undefined,
  action: (e) => e.action || undefined,
  interface: (e) => (e.inIf || e.outIf ? `${e.inIf}>${e.outIf}` : undefined),
  country: (e) => e.dstCountry ?? e.srcCountry,
  'src-country': (e) => e.srcCountry,
  'dst-country': (e) => e.dstCountry,
  as: (e) => e.dstAS ?? e.srcAS,
  nat: (e) => e.nat,
  proto: (e) => e.proto || undefined,
  kind: (e) => e.kind,
};

/** The search term a group's row filters by. */
export const GROUP_TERM: Record<string, string> = {
  src: 'src',
  dst: 'dst',
  service: 'service',
  port: 'port',
  zone: 'zone',
  rule: 'rule',
  action: 'action',
  interface: 'interface',
  country: 'country',
  'src-country': 'country',
  'dst-country': 'country',
  as: 'as',
  nat: 'nat',
  proto: '',
  kind: 'kind',
};

export interface Group {
  value: string;
  count: number;
  /** Bytes where the source counts them; undefined when no event of the group has a count. */
  bytes?: number;
}

/**
 * Counts and bytes for each value of a field, most first (by bytes for the connections, which have them, else by
 * count). Events with no value for the field are one group of their own, "(none)", so the counts add up.
 */
export function groupBy(events: FwEvent[], field: string): Group[] {
  const read = GROUPS[field];
  if (!read) return [];
  const m = new Map<string, Group>();
  for (const e of events) {
    const v = read(e) ?? '';
    const g = m.get(v) ?? { value: v, count: 0 };
    g.count += e.count && e.source !== 'conn' ? e.count : 1;
    if (e.bytes !== undefined) g.bytes = (g.bytes ?? 0) + e.bytes;
    m.set(v, g);
  }
  const byBytes = events.some((e) => e.bytes !== undefined);
  return [...m.values()].sort((a, b) => (byBytes ? (b.bytes ?? 0) - (a.bytes ?? 0) : 0) || b.count - a.count || a.value.localeCompare(b.value));
}

/** What makes two events the same, for repeats: everything but their time, their id and the source port. */
export function sameness(e: FwEvent): string {
  return JSON.stringify([e.source, e.kind, e.decision, e.state, e.action, e.from, e.to, e.rule, e.inIf, e.outIf, e.proto, e.src, e.dst, e.dport, e.event, e.nat]);
}

export interface Shown {
  e: FwEvent;
  /** How many identical events this row stands for, newest shown: 1 when nothing was collapsed. */
  repeats: number;
  /** The events it stands for, for details' Related. */
  members?: FwEvent[];
}

/** Identical events next to each other collapse into one row with a count (06-webui.md, Repeats). */
export function collapseRepeats(events: FwEvent[], on: boolean): Shown[] {
  if (!on) return events.map((e) => ({ e, repeats: 1 }));
  const out: Shown[] = [];
  let lastKey = '';
  for (const e of events) {
    const k = sameness(e);
    const prev = out[out.length - 1];
    if (prev && k === lastKey) {
      prev.repeats += 1;
      prev.members!.push(e);
      continue;
    }
    out.push({ e, repeats: 1, members: [e] });
    lastKey = k;
  }
  return out;
}

export interface Bucket {
  from: number;
  to: number;
  count: number;
  drops: number;
}

/** Events counted in n equal spans of the range, for the timeline; drops counted apart. */
export function buckets(events: FwEvent[], from: number, to: number, n: number): Bucket[] {
  const span = Math.max(1, to - from);
  const out: Bucket[] = Array.from({ length: n }, (_, i) => ({ from: from + (span * i) / n, to: from + (span * (i + 1)) / n, count: 0, drops: 0 }));
  for (const e of events) {
    if (e.time === undefined || e.time < from || e.time > to) continue;
    const i = Math.min(n - 1, Math.floor(((e.time - from) / span) * n));
    out[i].count += 1;
    if (e.action === 'drop' || e.action === 'reject') out[i].drops += 1;
  }
  return out;
}

/**
 * The range a drag across the timeline zooms to: from the pixel where it started to where it ended, in either
 * direction, clamped to the chart. A drag of under 3 pixels is a click, and zooms to nothing.
 */
export function zoomRange(x0: number, x1: number, width: number, from: number, to: number): { from: number; to: number } | null {
  const a = Math.max(0, Math.min(width, Math.min(x0, x1)));
  const b = Math.max(0, Math.min(width, Math.max(x0, x1)));
  if (b - a < 3 || width <= 0) return null;
  const span = to - from;
  return { from: Math.round(from + (span * a) / width), to: Math.round(from + (span * b) / width) };
}

// Export: the events of the current filter, as CSV or JSON.

export const EXPORT_COLUMNS: [string, (e: FwEvent) => unknown][] = [
  ['time', (e) => (e.time === undefined ? '' : new Date(e.time).toISOString())],
  ['source', (e) => e.source],
  ['action', (e) => e.action],
  ['from-zone', (e) => e.from],
  ['to-zone', (e) => e.to],
  ['rule', (e) => e.rule],
  ['in-interface', (e) => e.inIf],
  ['out-interface', (e) => e.outIf],
  ['protocol', (e) => e.proto],
  ['src', (e) => (e.src ? withPort(e.src, e.sport) : '')],
  ['dst', (e) => (e.dst ? withPort(e.dst, e.dport) : '')],
  ['translated-src', (e) => (e.xsrc ? withPort(e.xsrc, e.xsport) : '')],
  ['translated-dst', (e) => (e.xdst ? withPort(e.xdst, e.xdport) : '')],
  ['nat', (e) => e.nat ?? ''],
  ['service', (e) => e.service ?? ''],
  ['src-country', (e) => e.srcCountry ?? ''],
  ['dst-country', (e) => e.dstCountry ?? ''],
  ['src-as', (e) => e.srcAS ?? ''],
  ['dst-as', (e) => e.dstAS ?? ''],
  ['event', (e) => e.event ?? ''],
  ['bytes', (e) => e.bytes ?? ''],
  ['packets', (e) => e.packets ?? ''],
  ['count', (e) => e.count ?? ''],
  ['connection-id', (e) => e.connectionId ?? ''],
  ['commit', (e) => e.commit ?? ''],
  // The History's own, last, so the columns before keep their places.
  ['kind', (e) => e.kind ?? ''],
  ['decision', (e) => e.decision ?? ''],
  ['state', (e) => e.state ?? ''],
];

/**
 * A CSV cell: quoted when it holds a comma, a quote or a line break; and a cell that starts with =, +, -, @, a tab or a
 * carriage return starts with ' instead, so a spreadsheet never reads it as a formula (A-3464). A hostname or a rule
 * name can be anyone's text.
 */
export function csvCell(v: unknown): string {
  let s = v === undefined || v === null ? '' : typeof v === 'string' ? v : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function toCSV(events: FwEvent[]): string {
  const head = EXPORT_COLUMNS.map(([k]) => k).join(',');
  const rows = events.map((e) => EXPORT_COLUMNS.map(([, f]) => csvCell(f(e))).join(','));
  return [head, ...rows].join('\r\n') + '\r\n';
}

/** JSON: each event's row as the core sent it, so nothing is renamed or lost. */
export function toJSON(events: FwEvent[]): string {
  return JSON.stringify(events.map((e) => ({ source: e.source, ...e.raw })), null, 2) + '\n';
}

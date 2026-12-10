import { wordsOf } from '../text/sanitize';
import type { TypeMeta } from './types';
import { boxNow, localTime } from '../tz/time';

// Typed status values as a person reads them, from the type alone (A-3462): the unit a gauge or counter
// declares, a length of time, an instant, a state word and its tone. The same rules as the CLI's
// (internal/cli/statusvalues.go), so a value reads the same in both. A value that is not known is absent from
// the core's answer, and is shown as absent, never as 0 or blank.

export interface Shown {
  text: string;
  /** For a state word: ok, info, warning, error, off or unknown. Always with the word, never colour alone. */
  tone?: string;
  /** The value as the core sent it, for hover, where the text is scaled or rounded. */
  raw?: string;
  mono?: boolean;
  /** Lines of a text table (a list with format lines), shown in a monospace box. */
  lines?: string[];
  /** Structured data (kind json, a record, a list of records): shown by the data view as cards and tables, and
   * in a cell as a short summary, never as JSON text (A-4665). */
  data?: boolean;
}

/** Every kind a status field may be declared with: the typed vocabulary, and the config kinds a status may reuse. */
export const STATUS_KINDS = ['gauge', 'counter', 'id', 'timespan', 'time', 'state', 'json', 'record', 'bool', 'int', 'size', 'rate', 'enum', 'string', 'label', 'ip', 'prefix', 'mac', 'list', 'host', 'duration', 'ref', 'or', 'gateway', 'range', 'endpoint', 'addr-match', 'nat-target'];

const ADDR = new Set(['ip', 'prefix', 'mac', 'host', 'gateway', 'range', 'endpoint', 'addr-match', 'nat-target']);

function fixed(f: number, places: number): string {
  return f.toFixed(places);
}

/** f in the largest multiple that keeps it at 1 or more, three significant figures, as the CLI's scale. */
export function scale(f: number, base: number, units: string[]): string {
  let i = 0;
  let a = Math.abs(f);
  while (a >= base && i < units.length - 1) {
    a /= base;
    i++;
  }
  const s = i === 0 || a >= 100 ? a.toFixed(0) : a >= 10 ? a.toFixed(1) : a.toFixed(2);
  return `${f < 0 ? '-' : ''}${s} ${units[i]}`;
}

/** A whole number grouped in threes, as a table cell shows a count. */
export function group(n: number): string {
  const s = String(Math.trunc(Math.abs(n)));
  return (n < 0 ? '-' : '') + s.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

export function scaled(unit: string | undefined, f: number, places = 0): string {
  switch (unit) {
    case 'bytes':
      return scale(f, 1024, ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']);
    // A packet or frame size is whole: 1500 and 9000, never 1.46 KiB (A-4880).
    case 'bytes-whole':
      return String(Math.round(f));
    case 'bits':
      return scale(f, 1000, ['bit', 'kbit', 'Mbit', 'Gbit', 'Tbit']);
    case 'bit/s':
      return scale(f, 1000, ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s', 'Tbit/s']);
    case 'byte/s':
      return scale(f, 1000, ['byte/s', 'kbyte/s', 'Mbyte/s', 'Gbyte/s', 'Tbyte/s']);
    case 'packet/s':
      return scale(f, 1000, ['packet/s', 'kpacket/s', 'Mpacket/s', 'Gpacket/s']);
    case 'percent':
      return `${fixed(f, places)} %`;
    case 'celsius':
      return `${fixed(f, places)} °C`;
    case 'rpm':
      return `${fixed(f, places)} rpm`;
    case 'volt':
      return `${fixed(f, places)} V`;
    case 'watt':
      return `${fixed(f, places)} W`;
    case 'hz':
      return hz(f);
    case 'ratio':
      return `${fixed(f, places || 2)}x`;
    case 'us':
    case 'ms':
    case 's':
      return `${fixed(f, places)} ${unit}`;
    case 'count/s':
    case 'count/min':
      return `${places > 0 ? fixed(f, places) : group(f)} ${unit}`;
  }
  // packets, count and no unit: the number, grouped.
  return places > 0 ? fixed(f, places) : group(f);
}

/**
 * A frequency as a person reads a clock (A-4663): megahertz at the least, whole below 1000 MHz, gigahertz with one
 * decimal from there: 599976000 Hz is 600 MHz, 2.4 GHz never 2400 MHz, and never kHz. Below 1 MHz it keeps hertz.
 */
export function hz(f: number): string {
  if (Math.abs(f) < 1e6) return `${Math.round(f)} Hz`;
  const mhz = f / 1e6;
  if (Math.abs(mhz) >= 999.95) return `${(mhz / 1000).toFixed(1)} GHz`;
  return `${Math.round(mhz)} MHz`;
}

const UNITS: [number, string][] = [
  [7 * 86400, 'w'],
  [86400, 'd'],
  [3600, 'h'],
  [60, 'm'],
  [1, 's'],
];

/** A length of time as schema.FormatDuration writes it: 4d2h, 1m30s, 0s; milliseconds kept below a second. */
export function duration(seconds: number): string {
  if (seconds === 0) return '0s';
  let rest = Math.abs(seconds);
  let out = '';
  for (const [n, u] of UNITS) {
    const k = Math.floor(rest / n);
    if (k > 0) {
      out += `${k}${u}`;
      rest -= k * n;
    }
  }
  const ms = Math.round(rest * 1000);
  if (ms > 0) out += `${ms}ms`;
  return (seconds < 0 ? '-' : '') + out;
}

// An instant in the zone the user chose (A-5300): the one helper is tz/time.ts.
export { localTime };

/** An instant as a table cell shows it: how long ago under a day, else the date. Read against the box's clock (A-5407). */
export function age(iso: string, now = boxNow()): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const d = now - t;
  if (d < 0) return localTime(iso);
  if (d < 86400_000) {
    const m = Math.floor(d / 60_000) * 60;
    return m === 0 ? 'now' : `${duration(m)} ago`;
  }
  return localTime(iso).slice(0, 10);
}

/** Any value as words, never JSON text (A-4665): what a cell or a hover shows of structured data. */
export const summary = (v: unknown): string => wordsOf(v);

const plain = (v: unknown): string => summary(v);

/** A record as one line: each part by its own type, in the declared order. */
function recordLine(t: TypeMeta, v: unknown, cell: boolean, now: number): string {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return summary(v);
  const m = v as Record<string, unknown>;
  const parts = (t.fields ?? []).filter((f) => m[f.name] !== undefined && m[f.name] !== null).map((f) => `${f.name} ${formatStatus(f.type, m[f.name], cell, now)?.text ?? ''}`);
  return parts.join(', ');
}

/** The tone a state word carries: of the word, or of the word a detailed value starts with. */
export function toneOf(t: TypeMeta, s: string): string | undefined {
  const st = t.states ?? [];
  const exact = st.find((x) => x.value === s);
  if (exact) return exact.tone;
  if (t.detail) {
    const lead = st.find((x) => s.startsWith(x.value) && ' :,(;'.includes(s.charAt(x.value.length)));
    if (lead) return lead.tone;
  }
  return 'unknown';
}

/**
 * A status value as shown. cell is a table cell (a time as an age, a count grouped); otherwise a detail view
 * (a time in full). Returns null for a value the core did not give.
 */
export function formatStatus(t: TypeMeta, v: unknown, cell = false, now = boxNow()): Shown | null {
  if (v === undefined || v === null) return null;
  const raw = plain(v);
  switch (t.kind) {
    case 'gauge':
    case 'counter':
      if (typeof v !== 'number') return { text: raw };
      return { text: scaled(t.unit, v, t.places ?? 0), raw };
    case 'id':
      return { text: raw };
    case 'timespan':
      if (typeof v === 'string') return { text: v };
      if (typeof v !== 'number') return { text: raw };
      return { text: duration(t.unit === 'ms' ? v / 1000 : v), raw: `${raw} ${t.unit ?? 's'}` };
    case 'time':
      if (typeof v !== 'string') return { text: raw };
      return { text: cell ? age(v, now) : localTime(v, t.precision === 'ms'), raw: v };
    case 'state':
    case 'enum':
      return { text: raw, tone: t.kind === 'state' ? toneOf(t, raw) : undefined };
    case 'json':
      return { text: summary(v), data: true };
    case 'record':
      return { text: recordLine(t, v, cell, now), data: true };
    case 'bool':
      return { text: raw };
    case 'int':
    case 'size':
    case 'rate':
      // A configured number is shown as it is set, as the CLI shows it: an MTU of 1500 is 1500, not 1.46 KiB.
      return { text: raw };
    case 'list': {
      const e = t.elem ?? { kind: 'string' };
      if (e.kind === 'record' || e.kind === 'json') {
        const n = Array.isArray(v) ? v.length : 0;
        return { text: cell ? `${n} ${n === 1 ? 'row' : 'rows'}` : (Array.isArray(v) ? v : [v]).map((x) => (e.kind === 'record' ? recordLine(e, x, cell, now) : summary(x))).join('\n'), data: true };
      }
      const parts = Array.isArray(v) ? v.map((x) => formatStatus(e, x, cell, now)?.text ?? '') : [raw];
      if (t.format === 'lines') return { text: parts.join('\n'), lines: parts, mono: true };
      return { text: parts.join(', '), mono: ADDR.has(e.kind) };
    }
  }
  return { text: raw, mono: ADDR.has(t.kind) };
}

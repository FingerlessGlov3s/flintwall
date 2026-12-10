import { isAddress, isMonoColumn } from './form';
import { trafficColumns } from '../special/traffic/columns';
import type { FieldMeta, ObjectMeta, StatusMeta, TypeMeta } from './types';

// A list window's columns: which there are (every field and every status field of the object), which show by
// default, how wide, and how the user's choice is kept in /system/user/ui-state's columns (A-4267).

export interface ColumnDef {
  /** The field's name, status:<name> for a status field, or merged:<name> for a merged column. */
  id: string;
  name: string;
  status: boolean;
  type: TypeMeta;
  help?: string;
  meta?: FieldMeta | StatusMeta;
  /** A merged column's fields, in the order its cell shows them (A-4542). */
  parts?: FieldMeta[];
}

/** The field or status that holds an object's own flags: the one Flags column's second source. */
export const FLAGS_NAME = 'flags';
export const statusId = (name: string) => `status:${name}`;
export const mergedId = (name: string) => `merged:${name}`;

/**
 * Every column the object can show: its fields, each merged column just before the first of its fields, then its
 * status fields. A merged column's fields are columns of their own too, for whoever wants them apart (A-4542).
 */
export function allColumns(o: ObjectMeta): ColumnDef[] {
  // What an object reports as its flags is the Flags column's, which draws the row's marks and these together: it is
  // not offered a second time as a column of its own (A-4885).
  const fields = (o.fields ?? []).filter((f) => f.name !== FLAGS_NAME);
  const before = new Map<string, NonNullable<ObjectMeta['merged']>>();
  for (const m of o.merged ?? []) {
    const first = fields.find((f) => m.fields.includes(f.name));
    if (!first) continue;
    before.set(first.name, [...(before.get(first.name) ?? []), m]);
  }
  const out: ColumnDef[] = [];
  for (const f of fields) {
    for (const m of before.get(f.name) ?? []) {
      const parts = m.fields.map((n) => fields.find((x) => x.name === n)).filter((x): x is FieldMeta => !!x);
      out.push({ id: mergedId(m.name), name: m.name, status: false, type: { kind: 'merged' }, help: `${m.help} (${m.fields.join(', ')})`, parts });
    }
    out.push({ id: f.name, name: f.name, status: false, type: f.type, help: f.help, meta: f });
  }
  for (const s of (o.status ?? []).filter((x) => x.name !== FLAGS_NAME)) out.push({ id: statusId(s.name), name: s.name, status: true, type: s.type, help: s.help, meta: s });
  return out;
}

/**
 * The header each column is written with. A column's name, unless another column of the object has the same one (a
 * field and the live status of it, a merged column and a field): the status says so, and a merged column too, so no
 * two headers in a list read alike (A-4885).
 */
export function headersOf(defs: ColumnDef[], flags = true): Map<string, string> {
  const count = new Map<string, number>();
  for (const d of defs) count.set(d.name, (count.get(d.name) ?? 0) + 1);
  if (flags) count.set('Flags', (count.get('Flags') ?? 0) + 1);
  const out = new Map<string, string>();
  for (const d of defs) // The field keeps its name; the status of it and a merged column of the same name say what they are.
    out.set(d.id, (count.get(d.name) ?? 0) > 1 && (d.status || d.parts || d.name === 'Flags') ? `${d.name} (${d.status ? 'status' : d.parts ? 'merged' : 'field'})` : d.name);
  return out;
}

/** The columns a list window shows by default: the schema's choice where it makes one (A-4545), otherwise the key,
 * the short fields a row is told apart by, and a few status. */
export function defaultColumns(o: ObjectMeta, max = 6): string[] {
  const fields = (o.fields ?? []).filter((f) => f.name !== FLAGS_NAME);
  if (o['list-columns']?.length) {
    const known = new Set(allColumns(o).map((c) => c.id));
    const cols = o['list-columns'].filter((c) => known.has(c));
    if (cols.length) return cols;
  }
  const cols: string[] = [];
  if (o.key) cols.push(o.key);
  for (const f of fields) {
    if (cols.length >= max) break;
    if (cols.includes(f.name) || f.advanced || f.secret || f.type.kind === 'secret' || f.name === 'disabled') continue;
    // A list is too long for a column, but for an alias's entries and a list of addresses that is among the first
    // fields, which is what the row is (a route's gateways) (A-4503).
    if (f.type.kind === 'list' && f.name !== 'entries' && !(isAddress(f.type) && fields.filter((x) => x.name !== 'disabled').indexOf(f) <= 2)) continue;
    cols.push(f.name);
  }
  if (fields.some((f) => f.name === 'comment') && !cols.includes('comment')) cols.push('comment');
  // A field whose live value the box reports as effective-<field> shows that in its place: the kernel's truth, and
  // for an address's network the one the box works out, where the field itself is rarely set (A-4503).
  const statusNames = new Set((o.status ?? []).map((s) => s.name));
  for (let i = 0; i < cols.length; i++) if (cols[i] !== o.key && statusNames.has(`effective-${cols[i]}`)) cols[i] = statusId(`effective-${cols[i]}`);
  // Something with rates shows them and its small graph (06-webui.md, Live throughput; A-4327).
  const traffic = trafficColumns(o);
  if (traffic) return [...cols, ...traffic];
  const st = (o.status ?? []).filter((s) => s.name !== FLAGS_NAME && !['list', 'json'].includes(s.type.kind) && !cols.includes(statusId(s.name))).slice(0, o.view && !fields.length ? 8 : 3);
  return [...cols, ...st.map((s) => statusId(s.name))];
}

/** Pixels a monospace character takes, per density, which the address width is counted in. */
export const MONO_PX = { compact: 7.3, comfortable: 8.5 } as const;
export const CELL_PAD = { compact: 8, comfortable: 16 } as const;

/** A full [IPv6]:port is 47 characters (06-webui.md, Long addresses). */
export const ADDRESS_CHARS = 47;
/** aa:bb:cc:dd:ee:ff. */
export const MAC_CHARS = 17;

/** Pixels a header's word takes, per density, and what a header needs beside the word: the sort mark and the resize edge. */
const HEAD_PX = { compact: 7.6, comfortable: 8.6 } as const;
const HEAD_EXTRA = 30;

/**
 * A column's width before the user resizes it: by what it holds (an address in full, a sentence wide, a time and a
 * flag short), and never narrower than its own header, so no header is cut (A-5002). The header is the column's
 * name, or the longer one the list gives it when two columns share a name.
 */
export function defaultWidth(c: ColumnDef, density: 'compact' | 'comfortable', key?: string, header?: string): number {
  const base = ((): number => {
    if (c.parts) return density === 'compact' ? 200 : 236;
    // A MAC is 17 characters, always: wide enough for it whole, with room for a second one in a list (A-5441).
    if (c.type.kind === 'mac') return Math.ceil((MAC_CHARS + 1) * MONO_PX[density] + CELL_PAD[density] + 2);
    if (isMonoColumn(c.type)) return Math.ceil(ADDRESS_CHARS * MONO_PX[density] + CELL_PAD[density] + 2);
    if (c.id === key) return density === 'compact' ? 160 : 190;
    if (c.type.kind === 'bool') return density === 'compact' ? 70 : 84;
    // A sentence (an alarm's cause, a help text): wide enough to be read whole in most cases, the cap of a long one.
    if (c.type.kind === 'string' && !c.parts && (c.type['max-len'] ?? c.type.max ?? 0) >= 256 && !c.type.pattern) return density === 'compact' ? 380 : 440;
    // An object's path and a row's name (a trigger action's object): a path of its own and a name after it, so wide
    // enough for both, not a short word's column (A-5435).
    if (c.type.kind === 'string' && !c.parts && c.type.pattern?.startsWith('^/[a-z0-9][a-z0-9/_-]*')) return density === 'compact' ? 300 : 340;
    // A time: its date and clock in full.
    if (c.type.kind === 'time') return density === 'compact' ? 150 : 170;
    if (c.status) return density === 'compact' ? 110 : 130;
    return density === 'compact' ? 140 : 168;
  })();
  const head = header ? Math.ceil(header.length * HEAD_PX[density] + CELL_PAD[density] + HEAD_EXTRA) : 0;
  return Math.max(base, Math.min(head, 260));
}

export const MIN_COL = 48;

/** What a user chose for one kind of window: the columns in order, their widths, and the sort. */
export interface ColumnState {
  cols: string[];
  widths: Record<string, number>;
  sort?: { id: string; desc: boolean };
  /** The flags column: shown or hidden by the user's choice, or unset to follow whether any row has a flag. */
  flags?: boolean;
}

// One ui-state entry is "<path>=<item>,<item>...": an item is a column (status:<name> for a status field),
// with ":<width>" when resized, and "^<column>" or "^-<column>" names the sort. Field names are lower-case words
// and dashes, so none of these characters can be part of one. "+flags" and "-flags" are the user's choice to show
// or hide the flags column; without either it is shown when a row has a flag.

export function encodeColumns(path: string, s: ColumnState): string {
  const items = s.cols.map((c) => (s.widths[c] ? `${c}:${Math.round(s.widths[c])}` : c));
  if (s.sort) items.push(`^${s.sort.desc ? '-' : ''}${s.sort.id}`);
  if (s.flags !== undefined) items.push(s.flags ? '+flags' : '-flags');
  return `${path}=${items.join(',')}`;
}

/** One entry back, or null for one that is not this path's or not of this form. Unknown columns are dropped. */
export function decodeColumns(entry: string, path: string, known: Set<string>): ColumnState | null {
  const eq = entry.indexOf('=');
  if (eq < 0 || entry.slice(0, eq) !== path) return null;
  const out: ColumnState = { cols: [], widths: {} };
  for (const it of entry.slice(eq + 1).split(',').filter(Boolean)) {
    if (it === '+flags' || it === '-flags') {
      out.flags = it === '+flags';
      continue;
    }
    if (it.startsWith('^')) {
      const desc = it.startsWith('^-');
      const id = it.slice(desc ? 2 : 1);
      if (known.has(id)) out.sort = { id, desc };
      continue;
    }
    // A status or merged column's id holds one colon of its own: the width is after the last.
    const prefix = it.startsWith('status:') ? 'status:' : it.startsWith('merged:') ? 'merged:' : '';
    const m = /^(.*?)(?::(\d+))?$/.exec(it.slice(prefix.length))!;
    const id = prefix + m[1];
    if (!known.has(id) || out.cols.includes(id)) continue;
    out.cols.push(id);
    if (m[2]) out.widths[id] = Math.max(MIN_COL, Number(m[2]));
  }
  return out.cols.length ? out : null;
}

/** The ui-state list with this path's entry replaced, or added; the others are kept as they are. */
export function putColumns(entries: string[], path: string, s: ColumnState | null): string[] {
  const rest = entries.filter((e) => !e.startsWith(`${path}=`));
  return s ? [...rest, encodeColumns(path, s)] : rest;
}

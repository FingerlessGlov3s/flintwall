// The view options a window remembers for its user (A-4890 to A-4893): how it is shown, never what it is looking for.
// A window of a kind opens with the choices its user last made in one, kept per user in ui-state's options as
// "view.<kind>.<key>=<json>", and a choice put back to its default is forgotten, so an option never changed opens at the
// default. A saved layout or view still wins, as a window it puts back carries its own state, and so does a window opened
// with a state of its own (a link that names a tab). Searches, filters and what is typed are not here: they are what the
// window is asked, not how it looks.

import type { SizePref } from './geometry';

export interface ViewOption {
  key: string;
  /** What the window shows when nothing was chosen: the value an absent key means. */
  def: string | boolean;
}

/** The windows whose state is in their argument, by kind, and the options of it that are view options. */
export const VIEW_OPTIONS: Record<string, ViewOption[]> = {
  // The Firewall window: History or Connections, the range, the grouping, repeats folded or not, and the NAT address shown.
  firewall: [
    { key: 'tab', def: 'history' },
    { key: 'range', def: 'last:1h' },
    { key: 'group', def: '' },
    { key: 'repeats', def: true },
    { key: 'nat', def: 'both' },
  ],
  log: [{ key: 'range', def: 'last:1h' }],
  // The rules window: by zone or global order, the pairs with no rules, grouping by from zone, and the Hit filter.
  rules: [
    { key: 'view', def: 'zone' },
    { key: 'all', def: false },
    { key: 'flat', def: false },
    { key: 'hit', def: '' },
  ],
  traffic: [{ key: 'range', def: '1h' }],
};

/** The choices of a window that keeps them in itself, not in its argument: its kind, key and default. */
export const LOCAL_VIEW_OPTIONS: Record<string, ViewOption[]> = {
  capture: [
    { key: 'colour', def: true },
  ],
  aliases: [{ key: 'source', def: 'running' }],
  panel: [{ key: 'range', def: '5m' }],
  paged: [{ key: 'size', def: '100' }],
};

const PREFIX = 'view.';
export const optionName = (kind: string, key: string) => `${PREFIX}${kind}.${key}`;
export const isViewOption = (name: string) => name.startsWith(PREFIX);

interface Backend {
  entries: () => string[];
  set: (name: string, value: string | undefined) => void;
}
let backend: Backend = { entries: () => [], set: () => {} };
/** The store's hand-over: where the options are read from and written to. */
export function bindViewOptions(b: Backend) {
  backend = b;
}

const entryOf = (name: string): string | undefined => {
  const e = backend.entries().find((x) => x.startsWith(`${name}=`));
  return e === undefined ? undefined : e.slice(name.length + 1);
};

/** What was remembered for a window kind's option, or undefined for none, or one of a form the option does not take. */
export function remembered(kind: string, o: ViewOption): string | boolean | undefined {
  const raw = entryOf(optionName(kind, o.key));
  if (raw === undefined) return undefined;
  try {
    const v: unknown = JSON.parse(raw);
    return typeof v === typeof o.def ? (v as string | boolean) : undefined;
  } catch {
    return undefined;
  }
}

const parse = (arg: string | undefined): Record<string, unknown> => {
  try {
    const v: unknown = arg ? JSON.parse(arg) : {};
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
};

/** A value as the window means it: an absent key, null and an empty string are the default. */
const norm = (v: unknown, def: string | boolean): unknown => (v === undefined || v === null || (v === '' && def !== '') ? def : v);

/** The argument a new window of a kind opens with: what was asked for, and the remembered choices for the keys it left out. */
export function seedArg(kind: string, arg: string | undefined): string | undefined {
  const opts = VIEW_OPTIONS[kind];
  if (!opts) return arg;
  const a = parse(arg);
  let seeded = false;
  for (const o of opts) {
    if (o.key in a) continue;
    const v = remembered(kind, o);
    if (v !== undefined && v !== o.def) {
      a[o.key] = v;
      seeded = true;
    }
  }
  return seeded ? JSON.stringify(a) : arg;
}

/** Remember what a window's own change of its state changed among its view options: set, or forgotten when back at the default. */
export function noteArgChange(kind: string, before: string | undefined, after: string): void {
  const opts = VIEW_OPTIONS[kind];
  if (!opts) return;
  const a = parse(before);
  const b = parse(after);
  for (const o of opts) {
    const was = norm(a[o.key], o.def);
    const now = norm(b[o.key], o.def);
    if (was === now) continue;
    setChoice(kind, o, now);
  }
}

function setChoice(kind: string, o: ViewOption, v: unknown) {
  if (typeof v !== typeof o.def) return;
  backend.set(optionName(kind, o.key), v === o.def ? undefined : JSON.stringify(v));
}

/** A window's own choice, for the windows that keep it in themselves: what was remembered, or the default. */
export function choice<T extends string | boolean>(kind: string, key: string): T {
  const o = LOCAL_VIEW_OPTIONS[kind]?.find((x) => x.key === key);
  if (!o) throw new Error(`no view option ${kind}.${key}`);
  return (remembered(kind, o) ?? o.def) as T;
}

/** Remember a choice made in a window that keeps it in itself. */
export function rememberChoice(kind: string, key: string, v: string | boolean) {
  const o = LOCAL_VIEW_OPTIONS[kind]?.find((x) => x.key === key);
  if (o) setChoice(kind, o, v);
}

/** Every option a window of a kind remembers, for the settings window to name. */
export function allViewOptions(): { kind: string; key: string; def: string | boolean }[] {
  return [...Object.entries(VIEW_OPTIONS), ...Object.entries(LOCAL_VIEW_OPTIONS)].flatMap(([kind, os]) => os.map((o) => ({ kind, key: o.key, def: o.def })));
}

// The window-size preference (Preferences, Windows): kept in ui-state's options as "pref.window-size=<choice>", and
// medium, the default, is never written, so an absent entry means medium.
export const WINDOW_SIZE_OPTION = 'pref.window-size';

export function windowSizePref(entries?: string[]): SizePref {
  const raw = entries ? entries.find((x) => x.startsWith(`${WINDOW_SIZE_OPTION}=`))?.slice(WINDOW_SIZE_OPTION.length + 1) : entryOf(WINDOW_SIZE_OPTION);
  return raw === 'small' || raw === 'large' ? raw : 'medium';
}

export function setWindowSizePref(p: SizePref) {
  backend.set(WINDOW_SIZE_OPTION, p === 'medium' ? undefined : p);
}

// Row height in tables and lists (Preferences, Lists): "pref.list-rows=<choice>", normal (what the interface's density
// gives) never written.
export const LIST_ROWS_OPTION = 'pref.list-rows';
export type RowPref = 'compact' | 'normal' | 'roomy';

export function listRowsPref(entries?: string[]): RowPref {
  const raw = entries ? entries.find((x) => x.startsWith(`${LIST_ROWS_OPTION}=`))?.slice(LIST_ROWS_OPTION.length + 1) : entryOf(LIST_ROWS_OPTION);
  return raw === 'compact' || raw === 'roomy' ? raw : 'normal';
}

export function setListRowsPref(p: RowPref) {
  backend.set(LIST_ROWS_OPTION, p === 'normal' ? undefined : p);
}

// Column widths of a table a person dragged (A-5080): "view.widths.<table>=<json>", an object of column name to pixels.
// A table never resized has no entry, and one put back to automatic widths is forgotten, as any view option is.
export const WIDTHS_PREFIX = 'view.widths.';
export const widthsName = (table: string) => `${WIDTHS_PREFIX}${table}`;

/** The widths remembered for a table: only whole, positive numbers, by column name; none when nothing was dragged. */
export function columnWidths(table: string): Record<string, number> {
  const raw = entryOf(widthsName(table));
  if (raw === undefined) return {};
  try {
    const v: unknown = JSON.parse(raw);
    if (!v || typeof v !== 'object' || Array.isArray(v)) return {};
    const out: Record<string, number> = {};
    for (const [k, n] of Object.entries(v)) if (typeof n === 'number' && Number.isFinite(n) && n > 0) out[k] = Math.round(n);
    return out;
  } catch {
    return {};
  }
}

/** Remember a table's widths; an empty set is forgotten. */
export function rememberColumnWidths(table: string, w: Record<string, number>) {
  const json = JSON.stringify(w);
  // An entry is at most 256 characters in the box; a set that long is not kept (a table has a dozen columns at most).
  if (json.length + widthsName(table).length + 1 > 256) return;
  backend.set(widthsName(table), Object.keys(w).length ? json : undefined);
}

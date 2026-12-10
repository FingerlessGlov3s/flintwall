import { useSyncExternalStore } from 'react';
import type { ObjectMeta } from '../schema/types';
import { segmentLabel } from '../schema/tree';

// What a generated window is called (A-4981): the menu's name for its object, with the CLI path kept as a small
// subtitle, and for a row with no name of its own a summary of the row's key fields ("MGMT > SERVERS"), never the
// row's id. The names come from the schema as it loads; the summaries from the rows a window or a list has read, kept
// in this browser so the taskbar and the recent windows read the same after a reload.

const menu = new Map<string, string>();

/** An object's name as the menu shows it. */
export const objectName = (o: Pick<ObjectMeta, 'path' | 'title'>): string => o.title || segmentLabel(o.path.split('/').filter(Boolean).pop() ?? o.path);

/** The schema's objects, as they load: the names of every generated window. */
export function setMenuNames(objects: ObjectMeta[]) {
  menu.clear();
  for (const o of objects) menu.set(o.path, objectName(o));
  told();
}

/**
 * A menu name in the singular, for the window of a new row: "New WireGuard peer", never "New WireGuard peers" (A-5268).
 * The last word only; a word that is not a plural (Status, Access, Analysis) stays.
 */
export function singularOf(name: string): string {
  const m = /^(.*?)([A-Za-z]+)$/.exec(name);
  if (!m) return name;
  const [, head, w] = m;
  const low = w.toLowerCase();
  let one = w;
  if (low === 'aliases' || low === 'statuses') one = w.slice(0, -2);
  else if (/ies$/.test(w) && w.length > 4) one = w.slice(0, -3) + 'y';
  else if (/(ss|x|ch|sh)es$/.test(w)) one = w.slice(0, -2);
  else if (/s$/.test(w) && !/(ss|us|is)$/.test(w)) one = w.slice(0, -1);
  return head + one;
}

/** The menu's name for a path, or nothing before the schema has loaded. */
export const menuNameOf = (path: string): string | undefined => menu.get(path);

const KEY = 'fw.rowtitles';
const MAX = 300;
const rows = new Map<string, string>();
const listeners = new Set<() => void>();

try {
  for (const [k, v] of JSON.parse(localStorage.getItem(KEY) ?? '[]') as [string, string][]) if (typeof k === 'string' && typeof v === 'string') rows.set(k, v);
} catch {
  // A browser with no storage, or a damaged entry: summaries are read again as windows open.
}

const rowKey = (path: string, row: string) => `${path}\u0000${row}`;

let version = 0;
function told() {
  version++;
  listeners.forEach((l) => l());
}

/** A row's summary, if a window or a list has read the row. */
export const rowTitleOf = (path: string, row: string): string | undefined => rows.get(rowKey(path, row));

/** Keeps a row's summary; the windows are told when it is a new one. */
export function setRowTitle(path: string, row: string, text: string) {
  if (!row || !text) return;
  const k = rowKey(path, row);
  if (rows.get(k) === text) return;
  rows.delete(k);
  rows.set(k, text);
  while (rows.size > MAX) rows.delete(rows.keys().next().value as string);
  try {
    localStorage.setItem(KEY, JSON.stringify([...rows]));
  } catch {
    // Not kept: the summary is read again when the row is.
  }
  told();
}

/** Told when a name or a summary changes, so the windows draw their titles again. */
export function onTitles(fn: () => void) {
  listeners.add(fn);
  return () => void listeners.delete(fn);
}

/** A row id: 26 characters of a ULID. */
export const isRowId = (s: string) => /^[0-9A-Z]{26}$/.test(s);

/** Draws a component again when a name or a summary changes: a window's title bar does not otherwise know. */
export const useTitlesVersion = (): number => useSyncExternalStore(onTitles, () => version, () => version);

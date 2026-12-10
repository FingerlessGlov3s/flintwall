import { useSyncExternalStore } from 'react';
import { get, patch } from '../api/client';
import { columnsStore, saveColumnsSoon } from '../api/stores';
import type { Size } from '../wm/geometry';
import { wm, type SavedLayout } from '../wm/store';
import { utf8Len } from '../text/bytes';

// Views (06-webui.md, Views): a named set of open windows and how they are arranged, each window's own state (its
// filter, search, tab, range) and the columns of the lists in it, kept on the box against the user, so they follow
// the user between browsers. They live in /system/user/preferences, which a user saves on purpose and the audit
// log records, not in ui-state, which the interface writes by itself as the user works (A-4360).
//
// One entry of `views` is one view, as JSON. The core keeps what it is given within the field's limits: at most
// VIEWS_MAX entries of at most VIEW_MAX bytes of UTF-8, and a default-view name of at most NAME_MAX bytes. Those limits are
// checked here first, so a view that would not fit is refused with the reason, never cut or dropped (A-4361).

export const VIEW_MAX = 65536;
export const VIEWS_MAX = 64;
export const NAME_MAX = 64;
/** default-view's word for "the layout you left": no view may take it as a name. */
export const LAST = 'last';

export interface View {
  name: string;
  /** The workspace it was saved at, for the record: opening it on another size fits it, never rescales it. */
  ws: Size;
  layout: SavedLayout;
  /** The columns, widths and sort of each list path in the view, as ui-state's columns entries. */
  columns: string[];
}

export type NameProblem = 'empty' | 'long' | 'reserved' | 'control';

/** Why a name can't be a view's, or null. A name is trimmed first. */
export function nameProblem(raw: string): NameProblem | null {
  const name = raw.trim();
  if (!name) return 'empty';
  if (utf8Len(name) > NAME_MAX) return 'long';
  if (name.toLowerCase() === LAST) return 'reserved';
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]/.test(name)) return 'control';
  return null;
}

export function encodeView(v: View): string {
  return JSON.stringify({ v: 1, name: v.name, ws: { width: v.ws.width, height: v.ws.height }, windows: v.layout.windows, columns: v.columns });
}

const num = (x: unknown) => typeof x === 'number' && Number.isFinite(x);

/** A stored entry as a view, or null for anything that isn't one of ours (another tool's, or a newer format). */
export function decodeView(s: string): View | null {
  try {
    const j = JSON.parse(s);
    if (!j || j.v !== 1 || typeof j.name !== 'string' || nameProblem(j.name) || !Array.isArray(j.windows)) return null;
    const ws = j.ws && num(j.ws.width) && num(j.ws.height) ? { width: j.ws.width, height: j.ws.height } : { width: 0, height: 0 };
    const columns = Array.isArray(j.columns) ? j.columns.filter((c: unknown) => typeof c === 'string') : [];
    return { name: j.name, ws, layout: { version: 1, windows: j.windows }, columns };
  } catch {
    return null;
  }
}

/** The columns entries of the list paths a layout shows, from the user's columns (ui-state). */
export function columnsFor(layout: SavedLayout, entries: string[]): string[] {
  const paths = new Set(layout.windows.filter((w) => w.kind === 'list').map((w) => w.path));
  return entries.filter((e) => paths.has(e.slice(0, e.indexOf('='))));
}

/** The user's columns with a view's put in their place: the view's entry for a path replaces the user's. */
export function mergeColumns(entries: string[], view: string[]): string[] {
  const paths = new Set(view.map((e) => e.slice(0, e.indexOf('='))));
  return [...entries.filter((e) => !paths.has(e.slice(0, e.indexOf('=')))), ...view];
}

export type SaveResult = { ok: true; list: string[]; replaced: boolean } | { ok: false; why: 'name'; problem: NameProblem } | { ok: false; why: 'too-big'; size: number; biggest: string } | { ok: false; why: 'full' };

/**
 * The stored list with a view saved into it: in place of one of the same name (names compare without case, so
 * "WAN" and "wan" are one view), or added. Entries that aren't views of ours are kept as they are.
 */
export function putView(list: string[], v: View): SaveResult {
  const problem = nameProblem(v.name);
  if (problem) return { ok: false, why: 'name', problem };
  const view = { ...v, name: v.name.trim() };
  const entry = encodeView(view);
  if (utf8Len(entry) > VIEW_MAX) {
    const sizes = view.layout.windows.map((w) => ({ w, n: utf8Len(JSON.stringify(w)) })).sort((a, b) => b.n - a.n);
    return { ok: false, why: 'too-big', size: utf8Len(entry), biggest: sizes[0] ? `${sizes[0].w.path}${sizes[0].w.row ? ` ${sizes[0].w.row}` : ''}` : '' };
  }
  const key = view.name.toLowerCase();
  const at = list.findIndex((e) => decodeView(e)?.name.toLowerCase() === key);
  if (at >= 0) return { ok: true, list: list.map((e, i) => (i === at ? entry : e)), replaced: true };
  if (list.length >= VIEWS_MAX) return { ok: false, why: 'full' };
  return { ok: true, list: [...list, entry], replaced: false };
}

export function dropView(list: string[], name: string): string[] {
  const key = name.toLowerCase();
  return list.filter((e) => decodeView(e)?.name.toLowerCase() !== key);
}

export type RenameResult = { ok: true; list: string[] } | { ok: false; why: 'name'; problem: NameProblem } | { ok: false; why: 'taken' | 'missing' };

export function renameView(list: string[], from: string, to: string): RenameResult {
  const problem = nameProblem(to);
  if (problem) return { ok: false, why: 'name', problem };
  const name = to.trim();
  const at = list.findIndex((e) => decodeView(e)?.name.toLowerCase() === from.toLowerCase());
  if (at < 0) return { ok: false, why: 'missing' };
  if (name.toLowerCase() !== from.toLowerCase() && list.some((e) => decodeView(e)?.name.toLowerCase() === name.toLowerCase())) return { ok: false, why: 'taken' };
  const v = decodeView(list[at])!;
  return { ok: true, list: list.map((e, i) => (i === at ? encodeView({ ...v, name }) : e)) };
}

/** What the login opens: the default view when it names one that exists, else the last layout (06-webui.md). */
export function startView(list: string[], def: string): { view: View | null; missing: string } {
  if (!def || def === LAST) return { view: null, missing: '' };
  const v = list.map(decodeView).find((x) => x && x.name.toLowerCase() === def.toLowerCase()) ?? null;
  return { view: v, missing: v ? '' : def };
}

// The store: the views as the box has them, which view is open, and the last problem.

interface ViewsState {
  raw: string[];
  views: View[];
  def: string;
  /** The view last opened or saved here: Save offers its name, to update it. */
  current: string;
  loaded: boolean;
  error: string;
  /** The default view named a view that is gone: the login said so and opened the last layout. */
  missing: string;
}

let st: ViewsState = { raw: [], views: [], def: LAST, current: '', loaded: false, error: '', missing: '' };
const ls = new Set<() => void>();
function set(p: Partial<ViewsState>) {
  st = { ...st, ...p };
  if (p.raw) st.views = p.raw.map(decodeView).filter((v): v is View => !!v);
  ls.forEach((l) => l());
}
export const viewsStore = {
  get: () => st,
  set,
  subscribe(l: () => void) {
    ls.add(l);
    return () => void ls.delete(l);
  },
};
export const useViews = () => useSyncExternalStore(viewsStore.subscribe, viewsStore.get);

/** Reads the views from the box: at login, and each time the views menu opens, so another browser's are seen. */
export async function loadViews(): Promise<void> {
  try {
    const p = await get<{ views?: string[]; 'default-view'?: string }>('/rest/system/user/preferences', { background: true });
    set({ raw: Array.isArray(p.views) ? p.views : [], def: p['default-view'] || LAST, loaded: true, error: '' });
  } catch (e) {
    set({ loaded: true, error: e instanceof Error ? e.message : String(e) });
  }
}

/** Writes a change to the list against what the box has now, so a view another browser saved meanwhile stays. */
async function change(fn: (list: string[]) => { list: string[] } | { ok: false }): Promise<{ ok: true } | { ok: false; out: unknown }> {
  await loadViews();
  const out = fn(st.raw);
  if ('ok' in out && out.ok === false) return { ok: false, out };
  const list = (out as { list: string[] }).list;
  await patch('/rest/system/user/preferences', { views: list });
  set({ raw: list, error: '' });
  return { ok: true };
}

/** Saves the open windows as a view. Returns the refusal, if any, for the dialog to say. */
export async function saveView(name: string): Promise<SaveResult> {
  const layout = wm.saved();
  const ws = wm.workspace() ?? { width: 0, height: 0 };
  let res: SaveResult = { ok: false, why: 'full' };
  await change((list) => {
    res = putView(list, { name, ws, layout, columns: columnsFor(layout, columnsStore.get().entries) });
    return res;
  });
  if (res.ok) set({ current: name.trim() });
  return res;
}

export async function deleteView(name: string): Promise<void> {
  await change((list) => ({ list: dropView(list, name) }));
  if (st.def.toLowerCase() === name.toLowerCase()) await setDefaultView(LAST);
  if (st.current.toLowerCase() === name.toLowerCase()) set({ current: '' });
}

export async function renameViewNamed(from: string, to: string): Promise<RenameResult> {
  let res: RenameResult = { ok: false, why: 'missing' };
  await change((list) => {
    res = renameView(list, from, to);
    return res;
  });
  if (res.ok && st.def.toLowerCase() === from.toLowerCase()) await setDefaultView(to.trim());
  if (res.ok && st.current.toLowerCase() === from.toLowerCase()) set({ current: to.trim() });
  return res;
}

export async function setDefaultView(name: string): Promise<void> {
  await patch('/rest/system/user/preferences', { 'default-view': name === LAST ? null : name });
  set({ def: name || LAST });
}

/** Opens a view: in place of what is open, or beside it. Its lists' columns become the user's for those paths. */
export function openView(v: View, mode: 'replace' | 'add') {
  wm.load(v.layout, mode);
  if (v.columns.length) saveColumnsSoon(mergeColumns(columnsStore.get().entries, v.columns));
  set({ current: v.name });
  // A replace is the layout the user now has: it is saved as the last layout, as any change is.
  if (mode === 'replace') wm.onSave?.(wm.saved());
}

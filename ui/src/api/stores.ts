import { useSyncExternalStore } from 'react';
import { ApiError, csrfToken, get, patch, post, request } from './client';
import type { ObjectMeta, SchemaDoc } from '../schema/types';
import { events } from './events';
import { allViewOptions, bindViewOptions, optionName, WIDTHS_PREFIX } from '../wm/viewopts';
import { setMenuNames } from '../wm/titles';

// The state every window shares: the schema, this session's candidate and the user's preferences. One store
// for all of them, so a pending change shows in every window at once (06-webui.md, Commit flow).

function store<T>(initial: T) {
  let v = initial;
  const ls = new Set<() => void>();
  return {
    get: () => v,
    set(p: Partial<T>) {
      v = { ...v, ...p };
      ls.forEach((l) => l());
    },
    subscribe(l: () => void) {
      ls.add(l);
      return () => void ls.delete(l);
    },
  };
}

// The schema.

export const schemaStore = store<{ doc: SchemaDoc | null; byPath: Map<string, ObjectMeta>; error: string }>({ doc: null, byPath: new Map(), error: '' });
export const useSchema = () => useSyncExternalStore(schemaStore.subscribe, schemaStore.get);

export async function loadSchema() {
  try {
    const doc = await get<SchemaDoc>('/rest/schema');
    schemaStore.set({ doc, byPath: new Map(doc.objects.map((o) => [o.path, o])), error: '' });
    setMenuNames(doc.objects);
  } catch (e) {
    schemaStore.set({ error: e instanceof Error ? e.message : String(e) });
  }
}

// The candidate. A web session edits one candidate: the user's newest from the web, or a new one made at the
// first change. Every tab of the session finds the same one.

interface CandidateInfo {
  id: string;
  owner: string;
  pending: number;
  via?: string;
  touched?: string;
}

export interface CommitReport {
  status: string;
  revision?: number;
  problems?: { severity: string; code: string; message: string; path?: string; field?: string }[];
}

export const candidateStore = store<{ id: string; pending: number; busy: boolean; last: CommitReport | null; error: string }>({ id: '', pending: 0, busy: false, last: null, error: '' });
export const useCandidate = () => useSyncExternalStore(candidateStore.subscribe, candidateStore.get);

export async function findCandidate(user: string) {
  const out = await get<{ candidates: CandidateInfo[] | null }>('/rest/candidate');
  const mine = (out.candidates ?? []).filter((c) => c.owner === user && (c.via === 'web' || !c.via));
  mine.sort((a, b) => (a.touched ?? '').localeCompare(b.touched ?? ''));
  const c = mine[mine.length - 1];
  candidateStore.set({ id: c?.id ?? '', pending: c?.pending ?? 0 });
}

/** The candidate's id, made now if there is none yet. */
export async function ensureCandidate(): Promise<string> {
  const have = candidateStore.get().id;
  if (have) return have;
  const c = await post<CandidateInfo>('/rest/candidate', {});
  candidateStore.set({ id: c.id, pending: c.pending });
  return c.id;
}

/** An action that staged into a candidate names it: it is this session's from now on. */
export function adoptCandidate(id: string) {
  if (id && candidateStore.get().id !== id) candidateStore.set({ id });
}

export async function refreshPending() {
  const id = candidateStore.get().id;
  if (!id) return;
  try {
    const c = await get<CandidateInfo>(`/rest/candidate/${encodeURIComponent(id)}`, { background: true });
    candidateStore.set({ pending: c.pending });
  } catch (e) {
    // A candidate committed or discarded elsewhere is gone: the next change makes a new one.
    if (e instanceof ApiError && e.status === 404) candidateStore.set({ id: '', pending: 0 });
  }
}

/** Commit, as the bottom bar's button does: straight away, and the report is shown whatever it says. */
export async function commitCandidate(message = ''): Promise<CommitReport> {
  const id = candidateStore.get().id;
  candidateStore.set({ busy: true, error: '' });
  try {
    const a = await request<CommitReport>('POST', '/rest/commit', { body: { message }, candidate: id, accept: [200, 403, 404, 409, 422, 500] });
    const rep = a.data;
    candidateStore.set({ last: rep });
    if (a.status === 200) candidateStore.set({ id: '', pending: 0 });
    return rep;
  } finally {
    candidateStore.set({ busy: false });
  }
}

export async function discardCandidate() {
  const id = candidateStore.get().id;
  if (!id) return;
  await request('POST', '/rest/discard', { body: {}, candidate: id });
  candidateStore.set({ id: '', pending: 0, last: null });
}

events.on((m) => {
  if (m.type === 'candidate') {
    const c = candidateStore.get();
    if (m.id === c.id && typeof m.pending === 'number') candidateStore.set({ pending: m.pending });
  }
  if (m.type === 'commit') refreshPending();
});

// Preferences: density and theme, per user, in the core (/system/user/preferences).

export type Density = 'compact' | 'comfortable';
export type ThemeChoice = 'light' | 'dark' | 'system';

export const prefsStore = store<{ density: Density; theme: ThemeChoice; loaded: boolean; error: string }>({ density: 'compact', theme: 'system', loaded: false, error: '' });
export const usePrefs = () => useSyncExternalStore(prefsStore.subscribe, prefsStore.get);

export async function loadPrefs() {
  try {
    const p = await get<{ density?: Density; theme?: ThemeChoice }>('/rest/system/user/preferences');
    prefsStore.set({ density: p.density ?? 'compact', theme: p.theme ?? 'system', loaded: true });
  } catch (e) {
    prefsStore.set({ loaded: true, error: e instanceof Error ? e.message : String(e) });
  }
}

/** A toggle: shown at once, and stored for the user. A refusal puts it back and says so. */
export async function setPref(p: { density?: Density; theme?: ThemeChoice }) {
  const before = prefsStore.get();
  prefsStore.set(p);
  try {
    await patch('/rest/system/user/preferences', p);
    prefsStore.set({ error: '' });
  } catch (e) {
    prefsStore.set({ density: before.density, theme: before.theme, error: e instanceof Error ? e.message : String(e) });
  }
}

// The UI's own state (/system/user/ui-state, unaudited): the last layout, written a moment after it changes.

let layoutTimer: ReturnType<typeof setTimeout> | undefined;
export const layoutStore = store<{ error: string; saved: number }>({ error: '', saved: 0 });

export async function loadLayout(): Promise<unknown> {
  const s = await get<{ layout?: string; columns?: string[]; 'window-sizes'?: string[]; options?: string[] }>('/rest/system/user/ui-state');
  const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
  columnsStore.set({ entries: strs(s.columns), loaded: true });
  sizesLoaded(strs(s['window-sizes']));
  optionsStore.set({ entries: strs(s.options), loaded: true });
  if (!s.layout) return null;
  try {
    return JSON.parse(s.layout);
  } catch {
    return null;
  }
}

// The columns each kind of list window shows, its widths and sort, per user, in ui-state's columns (A-4267): one
// entry per path, written a moment after a change, and only the entries this browser changed are replaced, by
// the list as it now stands.
export const columnsStore = store<{ entries: string[]; loaded: boolean; error: string }>({ entries: [], loaded: false, error: '' });
export const useColumnsStore = () => useSyncExternalStore(columnsStore.subscribe, columnsStore.get);
let columnsTimer: ReturnType<typeof setTimeout> | undefined;

export function saveColumnsSoon(entries: string[], delay = 600) {
  columnsStore.set({ entries });
  clearTimeout(columnsTimer);
  columnsTimer = setTimeout(async () => {
    try {
      await patch('/rest/system/user/ui-state', { columns: columnsStore.get().entries }, { background: true });
      columnsStore.set({ error: '' });
    } catch (e) {
      columnsStore.set({ error: e instanceof Error ? e.message : String(e) });
    }
  }, delay);
}

// Each kind of window's last size by hand, in ui-state's window-sizes (A-4540): the window manager keeps them, this
// saves them a moment after a change.
let sizesTimer: ReturnType<typeof setTimeout> | undefined;
let sizesLoaded: (entries: string[]) => void = () => {};
/** The window manager's hook: given the entries read at login. */
export function onSizesLoaded(fn: (entries: string[]) => void) {
  sizesLoaded = fn;
}
export function saveSizesSoon(entries: string[], delay = 800) {
  clearTimeout(sizesTimer);
  sizesTimer = setTimeout(() => void patch('/rest/system/user/ui-state', { 'window-sizes': entries }, { background: true }).catch(() => {}), delay);
}

// Choices a window remembers for the user, in ui-state's options (A-4541): "name=value" entries.
export const optionsStore = store<{ entries: string[]; loaded: boolean }>({ entries: [], loaded: false });
export const useOptions = () => useSyncExternalStore(optionsStore.subscribe, optionsStore.get);
export function optionOf(entries: string[], name: string): string | undefined {
  const e = entries.find((x) => x.startsWith(`${name}=`));
  return e === undefined ? undefined : e.slice(name.length + 1);
}
let optionsTimer: ReturnType<typeof setTimeout> | undefined;
export function setOption(name: string, value: string | undefined) {
  const rest = optionsStore.get().entries.filter((x) => !x.startsWith(`${name}=`));
  optionsStore.set({ entries: value === undefined ? rest : [...rest, `${name}=${value}`] });
  clearTimeout(optionsTimer);
  optionsPending = true;
  optionsTimer = setTimeout(() => {
    optionsPending = false;
    void patch('/rest/system/user/ui-state', { options: optionsStore.get().entries }, { background: true }).catch(() => {});
  }, 400);
}
let optionsPending = false;

bindViewOptions({ entries: () => optionsStore.get().entries, set: setOption });

/** Every remembered view option forgotten: each kind of window opens as the product shows it (A-4893). */
export function resetViewOptions() {
  const dragged = optionsStore.get().entries.map((e) => e.slice(0, e.indexOf('='))).filter((n) => n.startsWith(WIDTHS_PREFIX));
  for (const name of [...allViewOptions().map((o) => optionName(o.kind, o.key)), ...dragged, 'rules.implicit']) if (optionOf(optionsStore.get().entries, name) !== undefined) setOption(name, undefined);
}

let layoutPending: { layout: unknown } | null = null;

export function saveLayoutSoon(layout: unknown, delay = 800) {
  clearTimeout(layoutTimer);
  layoutPending = { layout };
  layoutTimer = setTimeout(async () => {
    layoutPending = null;
    try {
      await patch('/rest/system/user/ui-state', { layout: JSON.stringify(layout) }, { background: true });
      layoutStore.set({ error: '', saved: Date.now() });
    } catch (e) {
      layoutStore.set({ error: e instanceof Error ? e.message : String(e) });
    }
  }, delay);
}

/**
 * What is waiting to be saved, sent now as the page goes (A-4859): a layout or a view option changed less than a moment
 * before a reload or a close was lost, and the page came back with windows already closed or an old choice. Sent with
 * keepalive, as the page may be gone before the answer.
 */
export function flushPending(send: (body: Record<string, unknown>) => void = sendKeepalive): boolean {
  const body: Record<string, unknown> = {};
  if (layoutPending) body.layout = JSON.stringify(layoutPending.layout);
  if (optionsPending) body.options = optionsStore.get().entries;
  clearTimeout(layoutTimer);
  clearTimeout(optionsTimer);
  layoutPending = null;
  optionsPending = false;
  if (!Object.keys(body).length) return false;
  send(body);
  return true;
}

function sendKeepalive(body: Record<string, unknown>) {
  const headers: Record<string, string> = { 'Content-Type': 'application/json', 'X-Flintwall-Background': '1' };
  const c = csrfToken();
  if (c) headers['X-Flintwall-CSRF'] = c;
  void fetch('/rest/system/user/ui-state', { method: 'PATCH', body: JSON.stringify(body), headers, credentials: 'same-origin', keepalive: true }).catch(() => {});
}

if (typeof window !== 'undefined') window.addEventListener('pagehide', () => void flushPending());

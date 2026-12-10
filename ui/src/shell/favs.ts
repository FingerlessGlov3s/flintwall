import { useSyncExternalStore } from 'react';
import { get, patch } from '../api/client';
import type { WinSpec } from '../wm/store';
import { utf8Len } from '../text/bytes';

// Pinned windows and recent windows (06-webui.md, Favourites and recent), kept with the user's account in
// ui-state's favourites (at most 64) and recent (at most 32), each entry at most 256 characters. An entry is a
// window's spec as a JSON array: kind, path, then the row and the window's own state when it has them. A spec that
// would not fit in an entry is not pinned, and the interface says so (A-4366).

export const ENTRY_MAX = 256;
export const FAV_MAX = 64;
export const RECENT_MAX = 32;
/** Kinds that are never recent: an event's details are one event, not a place to go back to. */
const NOT_RECENT = new Set(['event']);

export function encodeSpec(s: WinSpec): string | null {
  const a: (string | null)[] = [s.kind, s.path];
  if (s.row !== undefined || s.arg !== undefined) a.push(s.row ?? null);
  if (s.arg !== undefined) a.push(s.arg);
  const out = JSON.stringify(a);
  return utf8Len(out) <= ENTRY_MAX ? out : null;
}

export function decodeSpec(e: string): WinSpec | null {
  try {
    const a = JSON.parse(e);
    if (!Array.isArray(a) || typeof a[0] !== 'string' || typeof a[1] !== 'string' || !a[1].startsWith('/')) return null;
    const s: WinSpec = { kind: a[0], path: a[1] };
    if (typeof a[2] === 'string') s.row = a[2];
    if (typeof a[3] === 'string') s.arg = a[3];
    return s;
  } catch {
    return null;
  }
}

/** The same place: kind, path and row. Two Firewall windows on other tabs are one recent entry. */
const samePlace = (a: WinSpec, b: WinSpec) => a.kind === b.kind && a.path === b.path && (a.row ?? '') === (b.row ?? '');

/** The recent list with a window opened: first, once, at most RECENT_MAX. Its state is left out when too long. */
export function pushRecent(list: string[], s: WinSpec): string[] {
  if (NOT_RECENT.has(s.kind)) return list;
  const e = encodeSpec(s) ?? encodeSpec({ kind: s.kind, path: s.path, row: s.row });
  if (!e) return list;
  return [e, ...list.filter((x) => {
    const d = decodeSpec(x);
    return !d || !samePlace(d, s);
  })].slice(0, RECENT_MAX);
}

export type PinResult = { ok: true; list: string[] } | { ok: false; why: 'long' | 'full' };

export function togglePin(list: string[], s: WinSpec): PinResult {
  const at = list.findIndex((x) => {
    const d = decodeSpec(x);
    return !!d && samePlace(d, s);
  });
  if (at >= 0) return { ok: true, list: list.filter((_, i) => i !== at) };
  const e = encodeSpec(s) ?? encodeSpec({ kind: s.kind, path: s.path, row: s.row });
  if (!e) return { ok: false, why: 'long' };
  if (list.length >= FAV_MAX) return { ok: false, why: 'full' };
  return { ok: true, list: [...list, e] };
}

export function isPinned(list: string[], s: WinSpec): boolean {
  return list.some((x) => {
    const d = decodeSpec(x);
    return !!d && samePlace(d, s);
  });
}

// The store, read at login with the rest of ui-state.

interface FavState {
  favourites: string[];
  recent: string[];
  /** The left menu: shown or collapsed, kept in menu-state (A-4367). */
  menuShown: boolean;
  menuOpen: string[];
  loaded: boolean;
  error: string;
}
let st: FavState = { favourites: [], recent: [], menuShown: true, menuOpen: [], loaded: false, error: '' };
const ls = new Set<() => void>();
function set(p: Partial<FavState>) {
  st = { ...st, ...p };
  ls.forEach((l) => l());
}
export const favStore = {
  get: () => st,
  set,
  subscribe(l: () => void) {
    ls.add(l);
    return () => void ls.delete(l);
  },
};
export const useFavs = () => useSyncExternalStore(favStore.subscribe, favStore.get);

/**
 * menu-state's entries are the expanded paths, and the empty entry is the top level (the field's own help): the
 * menu is shown when it is there. A user who has never stored a menu-state has the menu shown.
 */
export function menuFrom(ms: unknown): { shown: boolean; open: string[] } {
  if (!Array.isArray(ms)) return { shown: true, open: [] };
  const list = ms.filter((x): x is string => typeof x === 'string');
  return { shown: list.includes(''), open: list.filter((x) => x !== '') };
}
export function menuTo(shown: boolean, open: string[]): string[] {
  return [...(shown ? [''] : []), ...open.filter((x) => x !== '')].slice(0, 256);
}

export async function loadFavs() {
  try {
    const s = await get<{ favourites?: string[]; recent?: string[]; 'menu-state'?: string[] }>('/rest/system/user/ui-state', { background: true });
    const m = menuFrom(s['menu-state']);
    set({ favourites: s.favourites ?? [], recent: s.recent ?? [], menuShown: m.shown, menuOpen: m.open, loaded: true, error: '' });
  } catch (e) {
    set({ loaded: true, error: e instanceof Error ? e.message : String(e) });
  }
}

async function write(body: Record<string, unknown>) {
  try {
    await patch('/rest/system/user/ui-state', body, { background: true });
    set({ error: '' });
  } catch (e) {
    set({ error: e instanceof Error ? e.message : String(e) });
  }
}

let recentTimer: ReturnType<typeof setTimeout> | undefined;
export function noteOpened(s: WinSpec) {
  if (!st.loaded) return;
  const next = pushRecent(st.recent, s);
  if (next === st.recent) return;
  set({ recent: next });
  clearTimeout(recentTimer);
  recentTimer = setTimeout(() => void write({ recent: st.recent }), 800);
}

export async function pin(s: WinSpec): Promise<PinResult> {
  const r = togglePin(st.favourites, s);
  if (r.ok) {
    set({ favourites: r.list });
    await write({ favourites: r.list });
  }
  return r;
}

/** The recent list as the web UI settings window leaves it: one entry gone, or none (A-4670). */
export function setRecent(list: string[]) {
  set({ recent: list });
  return write({ recent: list });
}

/** The pinned list as the web UI settings window leaves it. */
export function setFavourites(list: string[]) {
  set({ favourites: list });
  return write({ favourites: list });
}

export function setMenuOpen(open: string[]) {
  set({ menuOpen: open });
  if (st.loaded) void write({ 'menu-state': menuTo(st.menuShown, open) });
}

export function setMenuShown(shown: boolean) {
  set({ menuShown: shown });
  if (st.loaded) void write({ 'menu-state': menuTo(shown, st.menuOpen) });
}

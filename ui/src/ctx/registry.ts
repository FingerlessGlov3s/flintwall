import { useSyncExternalStore } from 'react';

// Right-click anything (06-webui.md, How it behaves): one registry of what can be done with a thing, which every
// window draws its menus from (A-4363). A window says what was clicked, as targets: an address, a rule, an
// interface, a zone, a row of a list, a value of a log. Each kind of target has providers, registered by the
// part of the interface that knows that thing, so a window adds a menu by naming targets, and an area adds an item
// to every window's menus by registering a provider. The window's own items (filter by this value, in this window)
// come first; then each target's, in the order given; an item another already gave (by key) is not repeated.

export type CtxTarget =
  | { type: 'address'; value: string }
  | { type: 'rule'; path: string; sel: string; name: string; disabled?: boolean }
  | { type: 'interface'; name: string; path?: string; sel?: string }
  | { type: 'zone'; name: string }
  | { type: 'row'; path: string; sel: string; row: Record<string, unknown> }
  | { type: 'value'; field: string; value: string };

export type CtxType = CtxTarget['type'];

export interface CtxItem {
  key: string;
  label: string;
  onClick: () => void;
  danger?: boolean;
  disabled?: boolean;
}

/** What the window that opened the menu offers about where it was opened. */
export interface CtxEnv {
  /** Filter this window by the value: the term it would add. Only a window with a filter gives these. */
  include?: (t: Extract<CtxTarget, { type: 'address' | 'value' }>) => void;
  exclude?: (t: Extract<CtxTarget, { type: 'address' | 'value' }>) => void;
  /** Move a row of an ordered list one place, in this window's order. */
  move?: (dir: -1 | 1) => void;
  /** The window the menu was opened in. */
  winId?: number;
  /** The rows selected in the list, with the one clicked among them, for an item that acts on all of them. */
  selected?: { sel: string; row: Record<string, unknown> }[];
  /** Says what an item did, or why it failed, in the window's own messages: nothing an item does is silent. */
  notify?: (ok: boolean, text: string) => void;
}

type Provider<T extends CtxType> = (t: Extract<CtxTarget, { type: T }>, env: CtxEnv) => CtxItem[];
const providers = new Map<CtxType, Provider<CtxType>[]>();

export function registerCtx<T extends CtxType>(type: T, p: Provider<T>) {
  const list = providers.get(type) ?? [];
  list.push(p as unknown as Provider<CtxType>);
  providers.set(type, list);
}

/** Forgets every provider: for tests. */
export function resetCtx() {
  providers.clear();
}

/** The menu for targets: the window's own items, then each target's providers', each key once. */
export function itemsFor(targets: CtxTarget[], env: CtxEnv = {}, local: CtxItem[] = []): CtxItem[] {
  const out: CtxItem[] = [];
  const seen = new Set<string>();
  const add = (it: CtxItem) => {
    if (seen.has(it.key)) return;
    seen.add(it.key);
    out.push(it);
  };
  local.forEach(add);
  for (const t of targets) for (const p of providers.get(t.type) ?? []) p(t as never, env).forEach(add);
  return out;
}

// The one menu on screen: where, what, and what had focus, which gets it back when the menu closes.

export interface MenuState {
  x: number;
  y: number;
  items: CtxItem[];
  title?: string;
  back?: HTMLElement | null;
}
let menu: MenuState | null = null;
const ls = new Set<() => void>();
export const ctxMenu = {
  get: () => menu,
  open(m: MenuState) {
    menu = m;
    ls.forEach((l) => l());
  },
  close(refocus = true) {
    const back = menu?.back;
    menu = null;
    ls.forEach((l) => l());
    if (refocus && back?.isConnected) back.focus();
  },
  subscribe(l: () => void) {
    ls.add(l);
    return () => void ls.delete(l);
  },
};
export const useCtxMenu = () => useSyncExternalStore(ctxMenu.subscribe, ctxMenu.get);

/** Where a menu opens for an event: at the pointer, or for a keyboard's menu key, at the element's top left. */
export function pointOf(e: { clientX: number; clientY: number; currentTarget: EventTarget | null; target?: EventTarget | null }, keyboard: boolean): { x: number; y: number } {
  if (!keyboard) return { x: e.clientX, y: e.clientY };
  const el = (e.target ?? e.currentTarget) as HTMLElement | null;
  const r = el?.getBoundingClientRect?.();
  return r ? { x: Math.round(r.left + 8), y: Math.round(r.top + Math.min(r.height, 24)) } : { x: e.clientX, y: e.clientY };
}

/** Opens the menu for targets from a contextmenu event. Nothing to offer: the browser's own menu is left alone. */
export function openCtx(e: React.MouseEvent | MouseEvent, targets: CtxTarget[], env: CtxEnv = {}, local: CtxItem[] = []): boolean {
  const items = itemsFor(targets, env, local);
  if (!items.length) return false;
  e.preventDefault();
  e.stopPropagation();
  // A menu key or Shift+F10 gives a contextmenu event with no pointer: detail 0 and no button movement. Ours
  // (keys.ts) marks itself.
  const keyboard = (e as MouseEvent & { fwKeyboard?: boolean }).fwKeyboard === true || ('nativeEvent' in e && (e.nativeEvent as MouseEvent & { fwKeyboard?: boolean }).fwKeyboard === true);
  const at = pointOf(e as never, keyboard);
  ctxMenu.open({ ...at, items, back: (document.activeElement as HTMLElement | null) ?? null });
  return true;
}

/** Up to n distinct addresses a cell's value holds: one, or a list's first few. */
export function addressesIn(v: unknown, n = 5): string[] {
  const all = (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === 'string' && x !== '');
  return [...new Set(all)].slice(0, n);
}

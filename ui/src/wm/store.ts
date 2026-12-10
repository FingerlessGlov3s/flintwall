import { useSyncExternalStore } from 'react';
import { arrange, cascadeAt, defaultSize, REF_WORKSPACE, CASCADE, fitAll, fitBox, MAX_SHARE, snapBox, type Box, type Size, type Snap } from './geometry';
import { kindSpec } from './kinds';
import { noteArgChange, seedArg, windowSizePref } from './viewopts';
import { sizeWant } from './sizehint';
import { isRowId, menuNameOf, onTitles, rowTitleOf, singularOf } from './titles';
import { t } from '../i18n';

// The thin window manager on react-rnd (06-webui.md, Component framework): positions, sizes, z-order, minimise,
// maximise, snap, the taskbar's order and off-screen protection. react-rnd only moves and resizes.

/** list and object are generated from the schema; the rest are the special windows (06-webui.md, Special windows).
 * More special kinds are registered in wm/kinds.ts. */
type BuiltinKind = 'list' | 'object' | 'firewall' | 'log' | 'event' | 'address';
export type WinKind = BuiltinKind | (string & Record<never, never>);
export const WIN_KINDS: WinKind[] = ['list', 'object', 'firewall', 'log', 'event', 'address'];
const isKind = (k: string) => WIN_KINDS.includes(k) || !!kindSpec(k);

/** Where a popped-out window's own browser window was, on the screen: kept so a view opens it there again. */
export interface PopBox {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface WinSpec {
  kind: WinKind;
  /** The object's path, which is also the title: it teaches the CLI. */
  path: string;
  /** For an object window: the row's selector, or empty for a singleton; absent for a new row. */
  row?: string;
  /** A special window's own state, as JSON: its tab, search and range, or the event or address it shows. */
  arg?: string;
}

export interface Win extends Box, WinSpec {
  id: number;
  /** A name that stays the window's across a reload and in a saved layout, which a pop-out finds it by. Random,
   * never a secret: the session is the cookie (A-4362). */
  uid: string;
  z: number;
  min: boolean;
  max: boolean;
  /** Order of opening, for the taskbar: stable, whatever is in front. */
  seq: number;
  /** Set while the window belongs in a browser window of its own (pop out), with where that was. */
  pop?: PopBox;
}

export interface SavedWin extends Box, WinSpec {
  z: number;
  min: boolean;
  max: boolean;
  uid?: string;
  pop?: PopBox;
}

/** The layout as ui-state keeps it: the geometry asked for, never the fitted one. */
export interface SavedLayout {
  version: 1;
  windows: SavedWin[];
}

const DEFAULT_SIZE: Record<BuiltinKind, [number, number]> = { list: [760, 360], object: [560, 520], firewall: [1180, 520], log: [980, 460], event: [760, 560], address: [780, 600] };
// A tool's window is its run and its answer (A-4854): opened tall enough at 1366x768 for ping's form, Run and the first
// of its replies without scrolling, unless the user gave the kind a size of their own.
export const TOOL_SIZE: [number, number] = [760, 640];
/** The live traffic table has nine columns and addresses of both families: it opens wider than the other tools. */
export const TRAFFIC_SIZE: [number, number] = [1120, 660];
const sizeOf = (k: string): [number, number] => DEFAULT_SIZE[k as BuiltinKind] ?? kindSpec(k)?.size ?? [760, 480];

/** What a remembered size is kept by: a special window's kind, a generated window's kind and path (A-4540). */
export function sizeKey(spec: WinSpec): string {
  return spec.kind === 'list' || spec.kind === 'object' ? `${spec.kind}:${spec.path}` : spec.kind;
}
const MAX_SIZES = 512;

export function titleOf(w: WinSpec): string {
  const spec = kindSpec(w.kind);
  if (spec) return spec.title(w);
  if (w.kind === 'firewall') return 'Firewall';
  if (w.kind === 'log') return 'System log';
  if (w.kind === 'event') return 'Event details';
  if (w.kind === 'address') return w.row ?? '';
  if (w.kind === 'object' || w.kind === 'list') {
    // The menu's name, then the row: its name, or what the list read of it (A-4981), never its id.
    const name = menuNameOf(w.path) ?? w.path;
    if (w.kind === 'list' || w.row === '') return name;
    if (w.row === undefined) return t('win.new', { name: singularOf(name) });
    const sum = rowTitleOf(w.path, w.row);
    if (sum) return `${name}: ${sum}`;
    return isRowId(w.row) ? name : `${name}: ${w.row}`;
  }
  return w.path;
}

/** The small line beside a title: the CLI path of the window's object, for those who know the CLI. */
export function subtitleOf(w: WinSpec): string {
  const spec = kindSpec(w.kind);
  if (spec) return spec.subtitle?.(w) ?? '';
  return w.kind === 'object' || w.kind === 'list' ? w.path : '';
}

/** A window's uid: 12 random base-36 characters. */
export function newUid(): string {
  const b = new Uint8Array(12);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => (x % 36).toString(36)).join('');
}
export const UID_RE = /^[a-z0-9]{8,24}$/;

export class WindowManager {
  private wins: Win[] = [];
  private shown: Win[] = [];
  private nextId = 1;
  private topZ = 10;
  private activeId = 0;
  /** Which window was in front when each was opened: where focus returns when it closes (A-4681). Not saved. */
  private openers = new Map<number, number>();
  /** Counts each open() and restore of a window, so focus is taken again when one that is in front is opened again. */
  private seq = 0;
  private opened = 0;
  private ws: Size | null = null;
  private listeners = new Set<() => void>();
  /** Told each time the layout the user asked for changes, so it can be saved. */
  onSave: ((l: SavedLayout) => void) | null = null;
  /** Whether the session's last layout (or its default view) has been put back: a window opened before it is replaced
   * by it, so a script waits for this before it opens one (A-4859). */
  restored = false;
  /** Told of each window opened by open(), for the recent windows (A-4366). */
  onOpen: ((spec: WinSpec) => void) | null = null;
  /** In a pop-out, a window opened from it opens in the main page instead: this sends it there (A-4362). */
  redirect: ((spec: WinSpec) => void) | null = null;
  /** Each kind's last size by hand, newest last (A-4540). */
  private sizes = new Map<string, [number, number]>();
  /** Told when the remembered sizes change, so they can be saved in ui-state. */
  onSizes: ((entries: string[]) => void) | null = null;

  private compute() {
    const ws = this.ws;
    if (!ws) {
      this.shown = this.wins;
      return;
    }
    const order = [...this.wins].sort((a, b) => a.z - b.z);
    const placed = fitAll(order, ws, CASCADE);
    const byId = new Map(order.map((w, i) => [w.id, placed[i]]));
    this.shown = this.wins.map((w) => {
      const b = byId.get(w.id)!;
      return b.x === w.x && b.y === w.y && b.w === w.w && b.h === w.h ? w : { ...w, ...b };
    });
  }

  /** The titles changed (the schema loaded, a row was read): every window draws its title again. */
  retitle() {
    this.notify();
  }

  private notify() {
    this.compute();
    this.listeners.forEach((l) => l());
  }

  private emit(next: Win[]) {
    this.wins = next;
    this.notify();
    this.onSave?.(this.saved());
  }

  subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => void this.listeners.delete(fn);
  };
  /** What the user asked for, and what is saved. */
  get = () => this.wins;
  /** What is on screen: get() fitted to the workspace. */
  layout = () => this.shown;
  active = () => this.activeId;
  focusSeq = () => this.seq;
  /** The window last opened (or opened again): the one whose form takes focus at its first field. */
  lastOpened = () => this.opened;
  workspace = () => this.ws;
  /** The taskbar: every window, in the order they were opened. */
  taskbar = () => [...this.shown].sort((a, b) => a.seq - b.seq);

  /** From the workspace's ResizeObserver, so this covers load and a live resize alike. */
  setWorkspace(size: Size) {
    if (this.ws?.width === size.width && this.ws?.height === size.height) return;
    this.ws = size;
    this.notify();
  }

  open(spec: WinSpec, at: Partial<Box> = {}): number {
    if (this.redirect) {
      this.redirect({ kind: spec.kind, path: spec.path, row: spec.row, arg: spec.arg });
      return 0;
    }
    this.onOpen?.(spec);
    // An object window for a row that is already open comes to the front instead of opening twice.
    // So does an address's details window for the same address. A new row's window with values filled in (arg) is
    // a new window each time.
    if ((spec.kind === 'object' && spec.row !== undefined && spec.arg === undefined) || spec.kind === 'address' || kindSpec(spec.kind)?.single) {
      const same = this.wins.find((w) => w.kind === spec.kind && w.path === spec.path && w.row === spec.row && (w.arg === undefined || !!kindSpec(spec.kind)?.single));
      if (same) {
        this.seq++;
        this.opened = same.id;
        this.restore(same.id);
        if (kindSpec(spec.kind)?.single && spec.arg !== undefined) this.applyArg(same.id, spec.arg);
        return same.id;
      }
    }
    const id = this.nextId++;
    // The size this kind last had, fitted to the workspace by cascadeAt and fitAll (A-4540).
    const [dw, dh] = this.sizeFor(spec);
    const ws = this.ws ?? { width: 1600, height: 900 };
    const base = cascadeAt(this.wins.length, at.w ?? dw, at.h ?? dh, ws);
    // A window opens with what its user last chose among its view options for the keys the opener left out (A-4890).
    const win: Win = { ...spec, arg: seedArg(spec.kind, spec.arg), id, uid: newUid(), x: at.x ?? base.x, y: at.y ?? base.y, w: at.w ?? base.w, h: at.h ?? base.h, z: ++this.topZ, min: false, max: false, seq: id };
    this.seq++;
    this.opened = id;
    const opener = this.activeId;
    if (opener && this.wins.some((w) => w.id === opener)) this.openers.set(id, opener);
    this.activeId = id;
    this.fresh.add(id);
    this.emit([...this.wins, win]);
    return id;
  }

  close(id: number) {
    let rest = this.wins.filter((w) => w.id !== id);
    const parent = this.openers.get(id) ?? 0;
    this.openers.delete(id);
    // A window this one opened now goes back to whatever this one was opened from.
    for (const [k, v] of this.openers) if (v === id) this.openers.set(k, parent);
    if (this.activeId === id) {
      // Back to the window that opened this one if it is still there and showing; else the one now in front.
      const from = rest.find((w) => w.id === parent && !w.min && !w.pop);
      if (from) {
        this.activeId = from.id;
        this.seq++;
        rest = rest.map((w) => (w.id === from.id ? { ...w, z: ++this.topZ } : w));
      } else this.activeId = topOf(rest.filter((w) => !w.min));
    }
    this.emit(rest);
  }

  focus(id: number) {
    const w = this.wins.find((v) => v.id === id);
    if (!w) return;
    const changed = this.activeId !== id;
    this.activeId = id;
    if (w.z === this.topZ) {
      if (changed) this.notify();
      return;
    }
    this.topZ++;
    this.emit(this.wins.map((v) => (v.id === id ? { ...v, z: this.topZ } : v)));
  }

  /** A move or resize by hand. Only a real change is stored, as react-rnd reports a plain click too. */
  place(id: number, b: Box) {
    const w = this.wins.find((v) => v.id === id);
    if (!w) return;
    this.fresh.delete(id);
    const shown = this.shown.find((v) => v.id === id) ?? w;
    if (shown.x === b.x && shown.y === b.y && shown.w === b.w && shown.h === b.h) return;
    this.emit(this.wins.map((v) => (v.id === id ? { ...v, ...b, max: false } : v)));
  }

  /**
   * A resize by hand (the mouse or the keyboard): placed as any move is, and the size kept for the window's kind, so
   * the next window of that kind opens at it (A-4540). A snap or a maximise is not a size the user chose.
   */
  resized(id: number, b: Box) {
    this.place(id, b);
    const w = this.wins.find((v) => v.id === id);
    if (!w || !(b.w > 0 && b.h > 0)) return;
    const k = sizeKey(w);
    const cur = this.sizes.get(k);
    if (cur && cur[0] === Math.round(b.w) && cur[1] === Math.round(b.h)) return;
    this.sizes.delete(k);
    this.sizes.set(k, [Math.round(b.w), Math.round(b.h)]);
    // The newest last, and at most MAX_SIZES kinds kept: the oldest go first.
    while (this.sizes.size > MAX_SIZES) this.sizes.delete(this.sizes.keys().next().value!);
    this.onSizes?.(this.sizeEntries());
  }

  /** The remembered sizes as ui-state's window-sizes entries: kind=WIDTHxHEIGHT. */
  sizeEntries(): string[] {
    return [...this.sizes].map(([k, [w, h]]) => `${k}=${w}x${h}`);
  }

  /** The remembered sizes from ui-state, at login. Anything not of the form is left out. */
  setSizes(entries: string[]) {
    this.sizes.clear();
    for (const e of entries) {
      const m = /^(.+)=(\d{2,5})x(\d{2,5})$/.exec(e);
      if (m && isKind(m[1].split(':')[0])) this.sizes.set(m[1], [Number(m[2]), Number(m[3])]);
    }
  }

  /** Forgets the size remembered for one kind (its key as sizeKey writes it), or for every kind, leaving the windows
   * open as they are (the web UI settings window, A-4670). */
  forgetSize(key?: string) {
    if (key === undefined) this.sizes.clear();
    else if (!this.sizes.delete(key)) return;
    this.onSizes?.(this.sizeEntries());
  }

  /** The size a new window of this kind opens at: the one the user dragged it to, else the kind's base scaled by the screen and the size preference. */
  sizeFor(spec: WinSpec): [number, number] {
    const own = this.sizes.get(sizeKey(spec));
    if (own) return own;
    const ws = this.ws ?? REF_WORKSPACE;
    const [w, h] = defaultSize(this.baseSizeFor(spec), ws, windowSizePref());
    // What the content asks for (a list's default columns, a form's common fields) widens or lengthens the window, up
    // to the share of the screen a default size may take; a size the user dragged is never changed (A-5001).
    const want = sizeWant(spec);
    return want ? [Math.round(Math.min(ws.width * MAX_SHARE, Math.max(w, want.w ?? 0))), Math.round(Math.min(ws.height * MAX_SHARE, Math.max(h, want.h ?? 0)))] : [w, h];
  }

  /** Windows opened by open() that have not yet been fitted to what they show: a restored window is never one. */
  private fresh = new Set<number>();

  /**
   * A window whose content is known only once it has loaded (the zone matrix, the network map) asks to be at least
   * this big. Only a window just opened with no size of the user's is changed, once, and never past the screen share
   * (A-5001); a size kept for the kind, a restored layout or a window the user moved or sized is left as it is.
   */
  fitContent(id: number, want: { w?: number; h?: number }) {
    const w = this.wins.find((v) => v.id === id);
    if (!w || !this.fresh.delete(id) || w.max || !this.ws || this.sizes.has(sizeKey(w))) return;
    const nw = Math.min(this.ws.width * MAX_SHARE, Math.max(w.w, want.w ?? 0));
    const nh = Math.min(this.ws.height * MAX_SHARE, Math.max(w.h, want.h ?? 0));
    if (Math.round(nw) === w.w && Math.round(nh) === w.h) return;
    const b = fitBox({ x: w.x, y: w.y, w: Math.round(nw), h: Math.round(nh) }, this.ws);
    this.emit(this.wins.map((v) => (v.id === id ? { ...v, ...b } : v)));
  }

  /** A kind's base proportion, before the screen and the preference scale it. */
  baseSizeFor(spec: WinSpec): [number, number] {
    return spec.kind === 'object' && spec.path === '/tool/traffic' ? TRAFFIC_SIZE : spec.kind === 'object' && spec.path?.startsWith('/tool/') ? TOOL_SIZE : sizeOf(spec.kind);
  }

  snap(id: number, s: Snap) {
    if (!this.ws) return;
    if (s === 'max') return this.setMax(id, true);
    this.place(id, snapBox(s, this.ws));
  }

  setMax(id: number, max: boolean) {
    this.activeId = id;
    this.emit(this.wins.map((v) => (v.id === id ? { ...v, max, min: false, z: ++this.topZ } : v)));
  }

  toggleMax(id: number) {
    const w = this.wins.find((v) => v.id === id);
    if (w) this.setMax(id, !w.max);
  }

  minimise(id: number) {
    if (this.activeId === id) this.activeId = topOf(this.wins.filter((w) => w.id !== id && !w.min));
    this.emit(this.wins.map((v) => (v.id === id ? { ...v, min: true } : v)));
  }

  restore(id: number) {
    this.activeId = id;
    this.emit(this.wins.map((v) => (v.id === id ? { ...v, min: false, z: ++this.topZ } : v)));
  }

  /** A taskbar click: brings a window forward, or minimises it if it is already in front. */
  taskbarClick(id: number) {
    const w = this.wins.find((v) => v.id === id);
    if (!w) return;
    if (w.min) this.restore(id);
    else if (this.activeId === id) this.minimise(id);
    else this.focus(id);
  }

  /** "Bring into view": this one window, whole and in the middle of the workspace. */
  bringIntoView(id: number) {
    const ws = this.ws;
    if (!ws) return;
    this.activeId = id;
    this.emit(
      this.wins.map((v) => {
        if (v.id !== id) return v;
        const b = fitBox(v, ws);
        return { ...v, ...b, x: Math.round((ws.width - b.w) / 2), y: Math.round((ws.height - b.h) / 2), min: false, max: false, z: ++this.topZ };
      }),
    );
  }

  /** "Reset window positions": tiles the open windows to fit the workspace now. */
  resetPositions() {
    // The sizes remembered for each kind go too: every kind opens at its default again (A-4540).
    if (this.sizes.size) {
      this.sizes.clear();
      this.onSizes?.([]);
    }
    const ws = this.ws;
    if (!ws) return;
    const open = this.wins.filter((w) => !w.min).sort((a, b) => a.z - b.z);
    const boxes = arrange(open.length, ws, CASCADE);
    const byId = new Map(open.map((w, i) => [w.id, boxes[i]]));
    this.emit(this.wins.map((w) => (byId.has(w.id) ? { ...w, ...byId.get(w.id)!, max: false } : w)));
  }

  /** A special window's own state changed (its tab, search, range): kept with the layout, as a view keeps filters. */
  setArg(id: number, arg: string) {
    const w = this.wins.find((v) => v.id === id);
    if (!w || w.arg === arg) return;
    // What the window changed among its view options is what its user chose: remembered for the next of its kind.
    noteArgChange(w.kind, w.arg, arg);
    this.applyArg(id, arg);
  }

  /** An argument put in by the manager (a window opened again with one), which is not the user's choice of a view option. */
  private applyArg(id: number, arg: string) {
    const w = this.wins.find((v) => v.id === id);
    if (!w || w.arg === arg) return;
    this.emit(this.wins.map((v) => (v.id === id ? { ...v, arg } : v)));
  }

  /** Pop out, or back in: pop set means the window belongs in a browser window of its own (A-4362). */
  setPop(id: number, pop: PopBox | undefined) {
    const w = this.wins.find((v) => v.id === id);
    if (!w) return;
    if (JSON.stringify(w.pop) === JSON.stringify(pop)) return;
    if (!pop && this.activeId !== id) this.activeId = id;
    this.emit(this.wins.map((v) => (v.id === id ? { ...v, pop, z: pop ? v.z : ++this.topZ, min: pop ? v.min : false } : v)));
  }

  byUid(uid: string): Win | undefined {
    return this.wins.find((v) => v.uid === uid);
  }

  /** A window's spec, for one that reads its own state back. */
  spec(id: number): Win | undefined {
    return this.wins.find((v) => v.id === id);
  }

  closeAll() {
    this.activeId = 0;
    this.emit([]);
  }

  saved(): SavedLayout {
    return { version: 1, windows: this.wins.map(({ kind, path, row, arg, x, y, w, h, z, min, max, uid, pop }) => ({ kind, path, row, arg, x, y, w, h, z, min, max, uid, ...(pop ? { pop } : {}) })) };
  }

  /**
   * Puts back a saved layout: replacing what is open (a login, a view opened in its place), or added to it (a view
   * opened beside what is open, A-4360). Anything that isn't a layout of ours is ignored. Added windows get new
   * uids, so a view opened twice is two sets of windows, and so does a uid already open.
   */
  load(l: unknown, mode: 'replace' | 'add' = 'replace'): boolean {
    if (!isLayout(l)) return false;
    const keep = mode === 'add' ? this.wins : [];
    const taken = new Set(keep.map((w) => w.uid));
    const wins: Win[] = [...l.windows]
      .sort((a, b) => a.z - b.z)
      .map((s) => {
        const id = this.nextId++;
        const uid = mode === 'replace' && s.uid && UID_RE.test(s.uid) && !taken.has(s.uid) ? s.uid : newUid();
        taken.add(uid);
        return { kind: s.kind, path: s.path, row: s.row, arg: s.arg, x: s.x, y: s.y, w: s.w, h: s.h, min: s.min, max: s.max, id, uid, seq: id, z: ++this.topZ, ...(s.pop ? { pop: s.pop } : {}) };
      });
    const all = [...keep, ...wins];
    this.activeId = topOf(all.filter((w) => !w.min && !w.pop));
    this.wins = all;
    this.notify();
    if (mode === 'add') this.onSave?.(this.saved());
    return true;
  }
}

function topOf(ws: Win[]): number {
  return ws.length ? ws.reduce((a, b) => (a.z > b.z ? a : b)).id : 0;
}

const num = (v: unknown) => typeof v === 'number' && Number.isFinite(v);

function isPop(p: unknown): p is PopBox {
  const b = p as PopBox;
  return !!b && typeof b === 'object' && num(b.x) && num(b.y) && num(b.w) && num(b.h);
}

function isLayout(l: unknown): l is SavedLayout {
  if (!l || typeof l !== 'object') return false;
  const o = l as SavedLayout;
  return (
    o.version === 1 &&
    Array.isArray(o.windows) &&
    o.windows.every(
      (w) =>
        isKind(w.kind) &&
        typeof w.path === 'string' &&
        w.path.startsWith('/') &&
        (w.row === undefined || typeof w.row === 'string') &&
        (w.arg === undefined || typeof w.arg === 'string') &&
        (w.uid === undefined || typeof w.uid === 'string') &&
        (w.pop === undefined || isPop(w.pop)) &&
        num(w.x) && num(w.y) && num(w.w) && num(w.h) && num(w.z) &&
        typeof w.min === 'boolean' && typeof w.max === 'boolean',
    )
  );
}

export const wm = new WindowManager();
// A name or a summary that arrives later draws every title again.
onTitles(() => wm.retitle());
export const useWindows = () => useSyncExternalStore(wm.subscribe, wm.layout);

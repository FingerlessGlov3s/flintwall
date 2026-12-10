import { useSyncExternalStore } from 'react';
import { arrange, fitBox, separate, type Box, type Size } from './fit';
import { readJson, userStore, writeJson } from './storage';

// The thin window manager: positions, sizes, z-order, views and off-screen protection.
// react-rnd only moves and resizes; everything else here is ours, as D-24 expects.
export type WinKind = 'conn' | 'graph' | 'interfaces' | 'routes' | 'log' | 'zones' | 'probe';
export interface Win extends Box {
  id: number;
  kind: WinKind;
  title: string;
  z: number;
  min: boolean;
  max: boolean;
}
type Placement = Partial<Pick<Win, 'x' | 'y' | 'w' | 'h' | 'max' | 'min'>>;

export const TITLES: Record<WinKind, string> = {
  conn: '/firewall/connection',
  graph: '/interface/ether1: traffic',
  interfaces: '/interface',
  routes: '/routing/route',
  log: '/firewall/log',
  zones: '/firewall/zone',
  probe: '/spike/components',
};
const DEFAULT_SIZE: Record<WinKind, [number, number]> = {
  conn: [1500, 440],
  graph: [520, 300],
  interfaces: [640, 260],
  routes: [560, 240],
  log: [760, 300],
  zones: [460, 330],
  probe: [1100, 620],
};
/** How far apart cascaded or separated windows sit: enough to leave a title bar showing. */
const CASCADE = 28;

let wins: Win[] = [];
let layout: Win[] = [];
let nextId = 1;
let topZ = 10;
let active = 0;
let workspace: Size | null = null;
let fitEnabled = true;
const listeners = new Set<() => void>();

// The only place geometry is fitted. `wins` stays what the user asked for.
function computeLayout() {
  if (!workspace || !fitEnabled) {
    layout = wins;
    return;
  }
  const ws = workspace;
  const order = [...wins].sort((a, b) => a.z - b.z);
  const fitted = order.map((w) => {
    const box = fitBox(w, ws);
    return { box, moved: box.x !== w.x || box.y !== w.y || box.w !== w.w || box.h !== w.h };
  });
  const placed = separate(fitted, ws, CASCADE);
  const byId = new Map(order.map((w, i) => [w.id, placed[i]]));
  layout = wins.map((w) => {
    const b = byId.get(w.id)!;
    return b.x === w.x && b.y === w.y && b.w === w.w && b.h === w.h ? w : { ...w, ...b };
  });
}

function notify() {
  computeLayout();
  listeners.forEach((l) => l());
}
function emit(next: Win[]) {
  wins = next;
  notify();
  scheduleSessionSave();
}

// Remembers the current arrangement between sessions, apart from any named view.
let saveTimer: ReturnType<typeof setTimeout> | undefined;
let sessionEnabled = false;
function scheduleSessionSave() {
  if (!sessionEnabled) return;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => writeJson('session', toSaved()), 300);
}

export interface SavedWin extends Box {
  kind: WinKind;
  z: number;
  min: boolean;
  max: boolean;
}
export interface SavedView {
  version: 1;
  /** Only a note. A view's geometry never depends on the screen that opens it. */
  savedOn: Size | null;
  windows: SavedWin[];
}
function toSaved(): SavedView {
  // Always the intended geometry, even if it's being clamped right now.
  return {
    version: 1,
    savedOn: workspace,
    windows: wins.map(({ kind, x, y, w, h, z, min, max }) => ({ kind, x, y, w, h, z, min, max })),
  };
}
function fromSaved(view: SavedView) {
  const sorted = [...view.windows].sort((a, b) => a.z - b.z);
  const next = sorted.map((s) => {
    const id = nextId++;
    topZ++;
    return { id, kind: s.kind, title: TITLES[s.kind], x: s.x, y: s.y, w: s.w, h: s.h, z: topZ, min: s.min, max: s.max } as Win;
  });
  const visible = next.filter((w) => !w.min);
  active = visible.length ? visible[visible.length - 1].id : 0;
  emit(next);
}

const VIEW_PREFIX = 'views.';

export const views = {
  list: () => userStore.keys(VIEW_PREFIX).map((k) => k.slice(VIEW_PREFIX.length)).sort((a, b) => a.localeCompare(b)),
  save: (name: string) => writeJson(VIEW_PREFIX + name, toSaved()),
  open(name: string) {
    const v = readJson<SavedView>(VIEW_PREFIX + name);
    if (v?.version === 1) fromSaved(v);
    return !!v;
  },
  remove: (name: string) => userStore.remove(VIEW_PREFIX + name),
  raw: (name: string) => userStore.get(VIEW_PREFIX + name),
};

export const wm = {
  /** What the user asked for, and what views save. */
  get: () => wins,
  /** What's on screen: `get()` fitted to the workspace. */
  layout: () => layout,
  active: () => active,
  workspace: () => workspace,
  subscribe(fn: () => void) {
    listeners.add(fn);
    return () => void listeners.delete(fn);
  },
  /** Called from the workspace's ResizeObserver, so this covers load and live resize. */
  setWorkspace(size: Size) {
    if (workspace?.width === size.width && workspace?.height === size.height) return;
    workspace = size;
    notify();
  },
  /** For the test's negative control only. */
  setFitEnabled(on: boolean) {
    fitEnabled = on;
    notify();
  },
  enableSession: () => void (sessionEnabled = true),
  restoreSession() {
    const v = readJson<SavedView>('session');
    if (v?.version === 1 && v.windows.length) {
      fromSaved(v);
      return true;
    }
    return false;
  },
  open(kind: WinKind, at: Placement = {}) {
    const n = wins.length;
    const id = nextId++;
    active = id;
    const [dw, dh] = DEFAULT_SIZE[kind];
    const win: Win = {
      id, kind, title: TITLES[kind],
      x: at.x ?? 24 + (n % 12) * CASCADE,
      y: at.y ?? 16 + (n % 12) * CASCADE,
      w: at.w ?? dw,
      h: at.h ?? dh,
      z: ++topZ, min: at.min ?? false, max: at.max ?? false,
    };
    emit([...wins, win]);
    return id;
  },
  close(id: number) {
    const rest = wins.filter((w) => w.id !== id);
    if (active === id) active = rest.length ? rest.reduce((a, b) => (a.z > b.z ? a : b)).id : 0;
    emit(rest);
  },
  closeAll() {
    active = 0;
    emit([]);
  },
  focus(id: number) {
    const w = wins.find((v) => v.id === id);
    if (!w) return;
    const changed = active !== id;
    active = id;
    if (w.z === topZ) {
      if (changed) notify();
      return;
    }
    topZ++;
    emit(wins.map((v) => (v.id === id ? { ...v, z: topZ } : v)));
  },
  move: (id: number, x: number, y: number) => emit(wins.map((v) => (v.id === id ? { ...v, x, y } : v))),
  resize: (id: number, w: number, h: number, x: number, y: number) => emit(wins.map((v) => (v.id === id ? { ...v, w, h, x, y } : v))),
  toggleMax: (id: number) => emit(wins.map((v) => (v.id === id ? { ...v, max: !v.max } : v))),
  setMin(id: number, min: boolean) {
    if (min && active === id) {
      const rest = wins.filter((w) => w.id !== id && !w.min);
      active = rest.length ? rest.reduce((a, b) => (a.z > b.z ? a : b)).id : 0;
    }
    if (!min) active = id;
    emit(wins.map((v) => (v.id === id ? { ...v, min, z: min ? v.z : ++topZ } : v)));
  },
  /** A taskbar click: brings a window back, and minimises it if it's already in front. */
  taskbarClick(id: number) {
    const w = wins.find((v) => v.id === id);
    if (!w) return;
    if (w.min) wm.setMin(id, false);
    else if (active === id) wm.setMin(id, true);
    else wm.focus(id);
  },
  /** From a taskbar entry's menu: this one window, fully on screen and in the middle. */
  bringBack(id: number) {
    const ws = workspace;
    if (!ws) return;
    active = id;
    topZ++;
    emit(
      wins.map((v) => {
        if (v.id !== id) return v;
        const b = fitBox(v, ws);
        return { ...v, ...b, x: Math.round((ws.width - b.w) / 2), y: Math.round((ws.height - b.h) / 2), min: false, max: false, z: topZ };
      }),
    );
  },
  /** "Reset window positions". Changes the current layout, and no saved view. */
  resetPositions() {
    const ws = workspace;
    if (!ws) return;
    const open = [...wins].filter((w) => !w.min).sort((a, b) => a.z - b.z);
    const boxes = arrange(open.length, ws, CASCADE);
    const byId = new Map(open.map((w, i) => [w.id, boxes[i]]));
    emit(wins.map((w) => (byId.has(w.id) ? { ...w, ...byId.get(w.id)!, max: false } : w)));
  },
};

export const useWindows = () => useSyncExternalStore(wm.subscribe, wm.layout);

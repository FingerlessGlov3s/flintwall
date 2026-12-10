import { useEffect, useState } from 'react';
import type { Box } from '../wm/geometry';
import { wm, type Win } from '../wm/store';

// Live data's rules (06-webui.md, Live data): a window polls only while it can be seen, at most once a second,
// marked background. A minimised window is not mounted; a page in a hidden tab is not visible; and a window that
// another one wholly covers is not seen either (A-4268).

/** Whether a box lies wholly inside another. */
const inside = (a: Box, b: Box) => a.x >= b.x && a.y >= b.y && a.x + a.w <= b.x + b.w && a.y + a.h <= b.y + b.h;

/** Whether win is wholly covered by one window in front of it (a maximised one covers everything). */
export function covered(win: Win, all: Win[]): boolean {
  // A popped-out window is in a browser window of its own: it covers nothing here (A-4362).
  const front = all.filter((o) => o.id !== win.id && !o.min && !o.pop && o.z > win.z);
  if (win.max) return front.some((o) => o.max);
  return front.some((o) => o.max || inside(win, o));
}

function pageVisible() {
  return typeof document === 'undefined' || document.visibilityState === 'visible';
}

// Live updates paused by the user, every window at once (WCAG 2.2.2, A-4374): a window that is not seen asks for
// nothing, so this is the same switch as a covered window's, and the windows keep what they last showed.
let paused = false;
const pauseLs = new Set<() => void>();
export const livePause = {
  get: () => paused,
  set(v: boolean) {
    if (paused === v) return;
    paused = v;
    pauseLs.forEach((l) => l());
  },
  subscribe(l: () => void) {
    pauseLs.add(l);
    return () => void pauseLs.delete(l);
  },
};

/** Whether the window can be seen now: the page is visible, and nothing covers it. Rechecked as either changes. */
export function useSeen(winId: number | undefined): boolean {
  const check = () => {
    if (!pageVisible() || paused) return false;
    if (winId === undefined) return true;
    const all = wm.layout();
    const me = all.find((w) => w.id === winId);
    return !!me && !me.min && !covered(me, all);
  };
  const [seen, setSeen] = useState(check);
  useEffect(() => {
    const re = () => setSeen(check());
    const off = wm.subscribe(re);
    const offP = livePause.subscribe(re);
    document.addEventListener('visibilitychange', re);
    re();
    return () => {
      off();
      offP();
      document.removeEventListener('visibilitychange', re);
    };
    // check reads winId only
  }, [winId]);
  return seen;
}

/** How much slower a window polls when it is not the one in front: its live numbers still move, at a fifth of the
 * rate, and the box answers a fifth as many reads for it (the 1 % budget for 5 open windows, A-4376; a third until
 * the reference hardware showed each read costs it five times what the lab VM's does, A-4642). */
export const BACKGROUND_FACTOR = 5;

/** The polling factor of pure logic: 1 for the window in front (or a pop-out's own window), BACKGROUND_FACTOR otherwise. */
export function cadenceFactor(winId: number | undefined, active: number, popout: boolean): number {
  return winId === undefined || popout || winId === active ? 1 : BACKGROUND_FACTOR;
}

/** The window's polling factor, kept current as the window in front changes. */
export function useCadence(winId: number | undefined): number {
  const [f, setF] = useState(() => cadenceFactor(winId, wm.active(), location.hash.startsWith('#pop=')));
  useEffect(() => {
    const re = () => setF(cadenceFactor(winId, wm.active(), location.hash.startsWith('#pop=')));
    re();
    return wm.subscribe(re);
  }, [winId]);
  return f;
}

/**
 * The order rows are drawn in. While frozen (the pointer is over the table, or a row is selected), rows keep the
 * places they had: a row that went stays as a gone row in its place, and a new one is added at the end, so a row
 * never moves as it is being clicked (06-webui.md, Live tables). Unfrozen, the order is the sort's.
 */
export function stableOrder(prev: string[], next: string[], frozen: boolean): { order: string[]; gone: Set<string> } {
  if (!frozen || prev.length === 0) return { order: next, gone: new Set() };
  const have = new Set(next);
  const kept = new Set(prev);
  const order = [...prev, ...next.filter((id) => !kept.has(id))];
  return { order, gone: new Set(prev.filter((id) => !have.has(id))) };
}

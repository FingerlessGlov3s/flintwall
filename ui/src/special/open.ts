import { wm } from '../wm/store';
import { SPECIAL_PATH, type SpecialKind } from './kinds';

// Opening the special windows of step 4b. A capture or a traffic graph is a new window each time, as two of them
// side by side is the point (a window on each side of the box shows what NAT did); the dashboard and the network
// map are one each, brought forward when open.

function openOne(kind: SpecialKind, arg?: Record<string, unknown>) {
  const same = wm.get().find((w) => w.kind === kind);
  if (same) {
    wm.restore(same.id);
    return same.id;
  }
  return wm.open({ kind, path: SPECIAL_PATH[kind], arg: arg ? JSON.stringify(arg) : undefined });
}

/** A terminal: the CLI as the user, started at once (start: true), unlike one put back with a saved layout. */
export function openTerminal() {
  return wm.open({ kind: 'terminal', path: SPECIAL_PATH.terminal, arg: JSON.stringify({ start: true }) });
}

export interface CaptureStart {
  interface?: string;
  filter?: string;
  /** Start at once with what is filled in, rather than wait for Start. Never for a capture put back with a layout. */
  start?: boolean;
}

/** The tcpdump window, with its interface and filter filled in: what right-click "Capture" opens (From anywhere). */
export function openCapture(s: CaptureStart = {}) {
  return wm.open({ kind: 'capture', path: SPECIAL_PATH.capture, arg: JSON.stringify(s) });
}

/** One interface's traffic graph: path and name are its row, the range one of the graph's. */
export function openTraffic(s: { path: string; name: string; sel?: string; range?: string }) {
  return wm.open({ kind: 'traffic', path: SPECIAL_PATH.traffic, arg: JSON.stringify(s) });
}

export const openDashboard = () => openOne('dashboard');
export const openNetmap = () => openOne('netmap');

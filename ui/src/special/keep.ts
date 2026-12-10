import { wm } from '../wm/store';

// What a special window runs that must outlive its content: a terminal's CLI and a capture's stream keep going
// while the window is minimised (which unmounts its content) and end when the window is closed (A-4325). Each is
// kept by window id, and disposed of once no window of that id is left.

interface Kept {
  dispose: () => void;
}

const kept = new Map<number, Kept>();
let watching = false;

function watch() {
  if (watching) return;
  watching = true;
  wm.subscribe(() => {
    const ids = new Set(wm.get().map((w) => w.id));
    for (const [id, k] of [...kept]) {
      if (!ids.has(id)) {
        kept.delete(id);
        k.dispose();
      }
    }
  });
}

export function keep<T extends Kept>(winId: number, make: () => T): T {
  watch();
  let k = kept.get(winId) as T | undefined;
  if (!k) {
    k = make();
    kept.set(winId, k);
  }
  return k;
}

/** Ends what a window runs now, as its own Stop or a fresh Start does. */
export function drop(winId: number) {
  const k = kept.get(winId);
  if (!k) return;
  kept.delete(winId);
  k.dispose();
}

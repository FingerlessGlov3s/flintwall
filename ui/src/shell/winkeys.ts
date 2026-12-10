import { MIN_H, MIN_W } from '../wm/geometry';
import { wm } from '../wm/store';

// Moving and sizing a window from the keyboard, the alternative to dragging (WCAG 2.5.7, A-4374): with its title
// bar focused, the arrows move it, Shift and the arrows size it, by 16 pixels, or by 1 with Ctrl. The move goes
// through place(), as a drag does, so the window is still kept where its title bar can be reached.

export const KEY_STEP = 16;

const DIRS: Record<string, [number, number]> = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };

/** The box a key gives a window, or null for a key that does nothing. Pure. */
export function keyBox(b: { x: number; y: number; w: number; h: number }, key: string, size: boolean, fine: boolean) {
  const d = DIRS[key];
  if (!d) return null;
  const step = fine ? 1 : KEY_STEP;
  if (size) return { x: b.x, y: b.y, w: Math.max(MIN_W, b.w + d[0] * step), h: Math.max(MIN_H, b.h + d[1] * step) };
  return { x: b.x + d[0] * step, y: b.y + d[1] * step, w: b.w, h: b.h };
}

export function keyMove(id: number, key: string, size: boolean, fine: boolean): boolean {
  const shown = wm.layout().find((w) => w.id === id);
  if (!shown || shown.max) return false;
  const ws = wm.workspace();
  const next = keyBox(shown, key, size, fine);
  if (!next) return false;
  // As a drag can't lose the title bar, neither can a key: the box stays inside the workspace.
  if (ws) {
    next.w = Math.min(next.w, ws.width);
    next.h = Math.min(next.h, ws.height);
    next.x = Math.max(0, Math.min(next.x, ws.width - next.w));
    next.y = Math.max(0, Math.min(next.y, ws.height - next.h));
  }
  if (size) wm.resized(id, next);
  else wm.place(id, next);
  return true;
}

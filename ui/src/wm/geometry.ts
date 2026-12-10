// Window geometry as pure functions, from the UI spike (test/spikes/ui/src/fit.ts), where they were tested by
// bounding box. A window keeps the geometry the user gave it; what is drawn is that geometry fitted to the
// workspace, worked out fresh each time, so fitting to a small screen never changes what is saved
// (06-webui.md, Windows are never off screen).

export interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}
export interface Size {
  width: number;
  height: number;
}

/** The smallest a window may be made by hand. */
export const MIN_W = 240;
export const MIN_H = 120;
/** How far apart cascaded or separated windows sit: enough to leave a title bar showing. */
export const CASCADE = 28;
/** Below this workspace width the UI is the phone layout: every window full screen (D-11). */
export const PHONE_WIDTH = 700;

/** Moves first, and shrinks only if the window can't fit by moving. */
export function fitBox(b: Box, ws: Size): Box {
  const w = Math.max(0, Math.min(b.w, ws.width));
  const h = Math.max(0, Math.min(b.h, ws.height));
  const x = Math.max(0, Math.min(b.x, ws.width - w));
  const y = Math.max(0, Math.min(b.y, ws.height - h));
  return { x, y, w, h };
}

/**
 * Several windows fitted into one corner would land exactly on top of each other, leaving one title bar to
 * see. Steps those apart, only the ones that moved, searching outward in every direction, as fitted windows
 * pile up against the far edges. `boxes` is lowest window first.
 */
export function separate(boxes: { box: Box; moved: boolean }[], ws: Size, step: number): Box[] {
  const key = (x: number, y: number) => `${x},${y}`;
  const taken = new Set<string>(boxes.filter((b) => !b.moved).map((b) => key(b.box.x, b.box.y)));
  return boxes.map(({ box, moved }) => {
    const out = { ...box };
    if (moved && taken.has(key(out.x, out.y))) {
      search: for (let r = 1; r < 64; r++) {
        for (let dx = -r; dx <= r; dx++) {
          const rest = r - Math.abs(dx);
          for (const dy of rest ? [-rest, rest] : [0]) {
            const x = box.x + dx * step;
            const y = box.y + dy * step;
            if (x >= 0 && y >= 0 && x + box.w <= ws.width && y + box.h <= ws.height && !taken.has(key(x, y))) {
              out.x = x;
              out.y = y;
              break search;
            }
          }
        }
      }
    }
    taken.add(key(out.x, out.y));
    return out;
  });
}

/** Fits every window, lowest first, and separates the ones fitting moved. */
export function fitAll(boxes: Box[], ws: Size, step = CASCADE): Box[] {
  const fitted = boxes.map((b) => {
    const box = fitBox(b, ws);
    return { box, moved: box.x !== b.x || box.y !== b.y || box.w !== b.w || box.h !== b.h };
  });
  return separate(fitted, ws, step);
}

/** "Reset window positions": tiles when the tiles stay usable, cascades when not. */
export function arrange(count: number, ws: Size, step = CASCADE): Box[] {
  if (count <= 0) return [];
  const GAP = 8;
  const cols = Math.max(1, Math.ceil(Math.sqrt((count * ws.width) / (ws.height * 1.4))));
  const rows = Math.max(1, Math.ceil(count / cols));
  const cw = Math.floor((ws.width - GAP * (cols + 1)) / cols);
  const ch = Math.floor((ws.height - GAP * (rows + 1)) / rows);
  if (cw >= 300 && ch >= 150) {
    return Array.from({ length: count }, (_, i) => ({
      x: GAP + (i % cols) * (cw + GAP),
      y: GAP + Math.floor(i / cols) * (ch + GAP),
      w: cw,
      h: ch,
    }));
  }
  const w = Math.min(ws.width, Math.max(360, Math.floor(ws.width * 0.6)));
  const h = Math.min(ws.height, Math.max(200, Math.floor(ws.height * 0.6)));
  const down = Math.max(1, Math.floor((ws.height - h) / step) + 1);
  const across = Math.max(1, Math.floor((ws.width - w) / step) + 1);
  return Array.from({ length: count }, (_, i) => ({
    x: (Math.floor(i / down) % across) * step + (i % down) * Math.min(step, Math.floor((ws.width - w) / Math.max(1, down))),
    y: (i % down) * step,
    w,
    h,
  })).map((b) => fitBox(b, ws));
}

export type Snap = 'left' | 'right' | 'top' | 'bottom' | 'max';

/** The box a snap gives: a half of the workspace, or all of it. */
export function snapBox(s: Snap, ws: Size): Box {
  const hw = Math.floor(ws.width / 2);
  const hh = Math.floor(ws.height / 2);
  switch (s) {
    case 'left':
      return { x: 0, y: 0, w: hw, h: ws.height };
    case 'right':
      return { x: hw, y: 0, w: ws.width - hw, h: ws.height };
    case 'top':
      return { x: 0, y: 0, w: ws.width, h: hh };
    case 'bottom':
      return { x: 0, y: hh, w: ws.width, h: ws.height - hh };
    case 'max':
      return { x: 0, y: 0, w: ws.width, h: ws.height };
  }
}

/**
 * Which snap a drag asks for, by where the pointer was let go, in workspace coordinates: within `reach` pixels
 * of the top edge maximises, as is usual; of a side, that half; of the bottom, the lower half. The pointer, not
 * the window, so a window that merely sits against an edge is not snapped by a small move.
 */
export function snapFor(p: { x: number; y: number }, ws: Size, reach = 6): Snap | null {
  // A pointer past an edge (over the top bar or the menu) counts as at it.
  if (p.y <= reach) return 'max';
  if (p.x <= reach) return 'left';
  if (p.x >= ws.width - reach) return 'right';
  if (p.y >= ws.height - reach) return 'bottom';
  return null;
}

/** Where a new window opens: cascaded from the top left, n windows in, fitted. */
export function cascadeAt(n: number, w: number, h: number, ws: Size): Box {
  return fitBox({ x: 24 + (n % 12) * CASCADE, y: 16 + (n % 12) * CASCADE, w, h }, ws);
}

/** The default window size the user may choose in Preferences. Medium is what a window opens at unless chosen. */
export type SizePref = 'small' | 'medium' | 'large';
export const SIZE_PREFS: SizePref[] = ['small', 'medium', 'large'];
/** How much of its base proportion each choice gives. Small is the product's older fixed sizes on a 1600 x 900 workspace. */
export const SIZE_FACTOR: Record<SizePref, number> = { small: 1, medium: 1.2, large: 1.45 };
/** The workspace the base sizes are drawn for. */
export const REF_WORKSPACE: Size = { width: 1600, height: 900 };
/** A default size never goes past this share of the workspace, and never below this many pixels (unless the workspace is smaller). */
export const MAX_SHARE = 0.92;
export const FLOOR: Size = { width: 420, height: 280 };

const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));

/**
 * A kind's default size: its base proportion of the reference workspace, scaled by the actual workspace (a bigger
 * screen gives a bigger window, within 0.75 to 1.6 times) and by the preference, then held between a floor and a share
 * of the workspace so it never exceeds the viewport.
 */
export function defaultSize(base: [number, number], ws: Size, pref: SizePref): [number, number] {
  const f = SIZE_FACTOR[pref];
  const sx = clamp(ws.width / REF_WORKSPACE.width, 0.75, 1.6);
  const sy = clamp(ws.height / REF_WORKSPACE.height, 0.75, 1.6);
  const fit = (v: number, floor: number, room: number) => Math.round(Math.min(room * MAX_SHARE, Math.max(Math.min(floor, room * MAX_SHARE), v)));
  return [fit(base[0] * f * sx, FLOOR.width, ws.width), fit(base[1] * f * sy, FLOOR.height, ws.height)];
}

// Off-screen protection, as a pure function. Windows keep the geometry the user gave
// them. What's drawn is that geometry fitted to the workspace, computed fresh each
// time. So a clamp can never overwrite a saved layout, and a bigger screen brings the
// original back without anyone having to remember it.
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

/** Moves first, and shrinks only if the window can't fit by moving. */
export function fitBox(b: Box, ws: Size): Box {
  const w = Math.min(b.w, ws.width);
  const h = Math.min(b.h, ws.height);
  const x = Math.max(0, Math.min(b.x, ws.width - w));
  const y = Math.max(0, Math.min(b.y, ws.height - h));
  return { x, y, w, h };
}

/**
 * Several windows clamped into one corner would land exactly on top of each other,
 * leaving a single title bar to see. Step those apart, but only the ones that moved.
 * Clamped windows pile up against the far edges, so this searches outward in every
 * direction, not only forward. `boxes` is lowest window first.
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

/** "Reset window positions": tiles when windows would stay usable, cascades when not. */
export function arrange(count: number, ws: Size, step: number): Box[] {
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

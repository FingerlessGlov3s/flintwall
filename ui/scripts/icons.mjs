// The site's icons, made from the brand mark (assets/brand/README.md): favicon.svg as it is (it follows the
// browser's light or dark theme), and for the places that cannot read an SVG a PNG at 32 px, the same inside a
// .ico, and a 180 px touch icon. A PNG cannot follow a theme, so each is the light mark on a dark tile, which
// reads on a light and on a dark tab. Rasterised here from the mark's own geometry, with no tool beyond Node, so
// the same sources give the same bytes. build.mjs writes them to internal/web/icons, which the web process embeds
// and serves for every page it answers, and --check compares them.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { crc32, deflateSync } from 'node:zlib';

const POLY = [[22, 3], [47, 8], [59.5, 30], [52, 56], [24.5, 61], [7, 44], [4.5, 18]];
const JOINTS = [[[2, 22.5], [62, 22.5]], [[2, 41.5], [62, 41.5]], [[30.8, 2], [32, 23.5]], [[19.5, 21.5], [20.8, 42.5]], [[43.2, 21.5], [44.5, 42.5]], [[32, 40.5], [33.2, 62]]];
const HALF = 1.5; // half the joints' width, in the mark's 64 unit box
const TILE = [0x1d, 0x28, 0x33];
const INK = [0xe8, 0xec, 0xef];

function inPoly(x, y) {
  let c = false;
  for (let i = 0, j = POLY.length - 1; i < POLY.length; j = i++) {
    const [xi, yi] = POLY[i], [xj, yj] = POLY[j];
    if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) c = !c;
  }
  return c;
}
function nearSeg(x, y, [[ax, ay], [bx, by]]) {
  const dx = bx - ax, dy = by - ay;
  const t = Math.max(0, Math.min(1, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(x - (ax + t * dx), y - (ay + t * dy)) <= HALF;
}
const inMark = (x, y) => x >= 0 && x < 64 && y >= 0 && y < 64 && inPoly(x, y) && !JOINTS.some((s) => nearSeg(x, y, s));

// size px square; the mark is `markPx` wide, centred; the tile has corners of `radius` px (0 for a full square).
function raster(size, markPx, radius) {
  const SS = 4, px = Buffer.alloc(size * size * 4), off = (size - markPx) / 2, k = 64 / markPx;
  const inTile = (x, y) => {
    if (!radius) return true;
    const cx = Math.min(Math.max(x, radius), size - radius), cy = Math.min(Math.max(y, radius), size - radius);
    return Math.hypot(x - cx, y - cy) <= radius;
  };
  for (let y = 0; y < size; y++)
    for (let x = 0; x < size; x++) {
      let tile = 0, ink = 0;
      for (let sy = 0; sy < SS; sy++)
        for (let sx = 0; sx < SS; sx++) {
          const fx = x + (sx + 0.5) / SS, fy = y + (sy + 0.5) / SS;
          if (!inTile(fx, fy)) continue;
          tile++;
          if (inMark((fx - off) * k, (fy - off) * k)) ink++;
        }
      const n = SS * SS, i = (y * size + x) * 4;
      if (!tile) continue;
      const a = ink / tile;
      for (let c = 0; c < 3; c++) px[i + c] = Math.round(TILE[c] * (1 - a) + INK[c] * a);
      px[i + 3] = Math.round((255 * tile) / n);
    }
  return px;
}

function png(size, rgba) {
  const chunk = (type, data) => {
    const b = Buffer.alloc(12 + data.length);
    b.writeUInt32BE(data.length, 0);
    b.write(type, 4, 'ascii');
    data.copy(b, 8);
    b.writeUInt32BE(crc32(b.subarray(4, 8 + data.length)) >>> 0, 8 + data.length);
    return b;
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}

// An .ico with one image, the 32 px PNG inside it.
function ico(p) {
  const h = Buffer.alloc(22);
  h.writeUInt16LE(1, 2);
  h.writeUInt16LE(1, 4);
  h[6] = 32;
  h[7] = 32;
  h.writeUInt16LE(1, 10);
  h.writeUInt16LE(32, 12);
  h.writeUInt32LE(p.length, 14);
  h.writeUInt32LE(22, 18);
  return Buffer.concat([h, p]);
}

/** Every icon file, as { name: Buffer }. */
export function icons(repoRoot) {
  const p32 = png(32, raster(32, 26, 6));
  return {
    'favicon.svg': readFileSync(join(repoRoot, 'assets', 'brand', 'favicon.svg')),
    'favicon-32.png': p32,
    'favicon.ico': ico(p32),
    'apple-touch-icon.png': png(180, raster(180, 128, 0)),
  };
}

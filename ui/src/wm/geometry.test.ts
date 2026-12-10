import { describe, expect, it } from 'vitest';
import { arrange, fitAll, fitBox, snapBox, snapFor, type Box } from './geometry';
import { WindowManager } from './store';

const ws = { width: 1000, height: 600 };
const inside = (b: Box) => b.x >= 0 && b.y >= 0 && b.x + b.w <= ws.width && b.y + b.h <= ws.height;

describe('fitBox', () => {
  it('leaves a window that fits alone', () => {
    expect(fitBox({ x: 10, y: 20, w: 300, h: 200 }, ws)).toEqual({ x: 10, y: 20, w: 300, h: 200 });
  });
  it('moves a window off the right and bottom edges back, keeping its size', () => {
    expect(fitBox({ x: 900, y: 550, w: 300, h: 200 }, ws)).toEqual({ x: 700, y: 400, w: 300, h: 200 });
  });
  it('moves a window above or left of the workspace back in', () => {
    expect(fitBox({ x: -50, y: -10, w: 300, h: 200 }, ws)).toEqual({ x: 0, y: 0, w: 300, h: 200 });
  });
  it('shrinks only a window bigger than the workspace', () => {
    expect(fitBox({ x: 0, y: 0, w: 1400, h: 900 }, ws)).toEqual({ x: 0, y: 0, w: 1000, h: 600 });
  });
});

describe('fitAll', () => {
  it('separates windows that fitting stacks on one spot, and leaves the rest', () => {
    const boxes = [
      { x: 2000, y: 2000, w: 300, h: 200 },
      { x: 3000, y: 3000, w: 300, h: 200 },
      { x: 10, y: 10, w: 300, h: 200 },
    ];
    const out = fitAll(boxes, ws);
    expect(out.every(inside)).toBe(true);
    expect(`${out[0].x},${out[0].y}`).not.toBe(`${out[1].x},${out[1].y}`);
    expect(out[2]).toEqual(boxes[2]);
  });
});

describe('arrange', () => {
  it('tiles a few windows inside the workspace with no overlap', () => {
    const out = arrange(4, ws);
    expect(out).toHaveLength(4);
    expect(out.every(inside)).toBe(true);
    for (let i = 0; i < out.length; i++)
      for (let j = i + 1; j < out.length; j++) {
        const a = out[i];
        const b = out[j];
        const overlap = a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
        expect(overlap).toBe(false);
      }
  });
  it('cascades many windows on a small workspace, every one inside', () => {
    const small = { width: 640, height: 400 };
    const out = arrange(20, small);
    expect(out.every((b) => b.x >= 0 && b.y >= 0 && b.x + b.w <= small.width && b.y + b.h <= small.height)).toBe(true);
  });
  it('gives nothing for no windows', () => {
    expect(arrange(0, ws)).toEqual([]);
  });
});

describe('snap', () => {
  it('gives halves and the whole', () => {
    expect(snapBox('left', ws)).toEqual({ x: 0, y: 0, w: 500, h: 600 });
    expect(snapBox('right', ws)).toEqual({ x: 500, y: 0, w: 500, h: 600 });
    expect(snapBox('bottom', ws)).toEqual({ x: 0, y: 300, w: 1000, h: 300 });
    expect(snapBox('max', ws)).toEqual({ x: 0, y: 0, w: 1000, h: 600 });
  });
  it('snaps by where the pointer was let go, and not in the middle', () => {
    expect(snapFor({ x: 500, y: 2 }, ws)).toBe('max');
    expect(snapFor({ x: 500, y: -30 }, ws)).toBe('max');
    expect(snapFor({ x: 1, y: 300 }, ws)).toBe('left');
    expect(snapFor({ x: 998, y: 300 }, ws)).toBe('right');
    expect(snapFor({ x: 500, y: 598 }, ws)).toBe('bottom');
    expect(snapFor({ x: 500, y: 300 }, ws)).toBeNull();
  });
});

describe('WindowManager', () => {
  const make = () => {
    const m = new WindowManager();
    m.setWorkspace(ws);
    return m;
  };

  it('opens, focuses, minimises, restores and closes', () => {
    const m = make();
    const a = m.open({ kind: 'list', path: '/firewall/alias-list' });
    const b = m.open({ kind: 'list', path: '/interface' });
    expect(m.active()).toBe(b);
    m.focus(a);
    expect(m.active()).toBe(a);
    expect(m.get().find((w) => w.id === a)!.z).toBeGreaterThan(m.get().find((w) => w.id === b)!.z);
    m.minimise(a);
    expect(m.active()).toBe(b);
    m.taskbarClick(a);
    expect(m.get().find((w) => w.id === a)!.min).toBe(false);
    expect(m.active()).toBe(a);
    m.taskbarClick(a);
    expect(m.get().find((w) => w.id === a)!.min).toBe(true);
    m.close(b);
    expect(m.get().map((w) => w.id)).toEqual([a]);
  });

  it('keeps the taskbar in the order windows were opened, whatever is in front', () => {
    const m = make();
    const ids = [1, 2, 3].map((i) => m.open({ kind: 'list', path: `/p${i}` }));
    m.focus(ids[0]);
    expect(m.taskbar().map((w) => w.id)).toEqual(ids);
  });

  it('opens an object window for a row once, and brings it forward the second time', () => {
    const m = make();
    const a = m.open({ kind: 'object', path: '/firewall/alias-list', row: 'office' });
    m.open({ kind: 'list', path: '/interface' });
    const again = m.open({ kind: 'object', path: '/firewall/alias-list', row: 'office' });
    expect(again).toBe(a);
    expect(m.get()).toHaveLength(2);
    expect(m.active()).toBe(a);
  });

  it('fits a window on a smaller screen without changing what is saved, and brings it back on a bigger one', () => {
    const m = make();
    const id = m.open({ kind: 'list', path: '/interface' }, { x: 700, y: 400, w: 300, h: 200 });
    const before = JSON.stringify(m.saved());
    m.setWorkspace({ width: 640, height: 400 });
    const shown = m.layout().find((w) => w.id === id)!;
    expect(shown.x + shown.w).toBeLessThanOrEqual(640);
    expect(shown.y + shown.h).toBeLessThanOrEqual(400);
    expect(JSON.stringify(m.saved())).toBe(before);
    m.setWorkspace(ws);
    expect(m.layout().find((w) => w.id === id)).toMatchObject({ x: 700, y: 400 });
  });

  it('stores a click on a fitted window as no change, and a real move as one', () => {
    const m = make();
    const id = m.open({ kind: 'list', path: '/interface' }, { x: 700, y: 400, w: 300, h: 200 });
    m.setWorkspace({ width: 640, height: 400 });
    const shown = m.layout().find((w) => w.id === id)!;
    let saves = 0;
    m.onSave = () => saves++;
    m.place(id, { x: shown.x, y: shown.y, w: shown.w, h: shown.h });
    expect(saves).toBe(0);
    expect(m.get()[0].x).toBe(700);
    m.place(id, { x: 10, y: 10, w: shown.w, h: shown.h });
    expect(saves).toBe(1);
    expect(m.get()[0].x).toBe(10);
  });

  it('resets positions to tiles inside the workspace, leaving minimised windows alone', () => {
    const m = make();
    const ids = [1, 2, 3].map((i) => m.open({ kind: 'list', path: `/p${i}` }, { x: 5000, y: 5000 }));
    m.minimise(ids[2]);
    m.resetPositions();
    const got = m.get();
    expect(got.filter((w) => !w.min).every(inside)).toBe(true);
    expect(got.find((w) => w.id === ids[2])!.x).toBe(5000);
  });

  it('brings a lost window into view, whole and centred', () => {
    const m = make();
    const id = m.open({ kind: 'list', path: '/interface' }, { x: 9000, y: 9000, w: 300, h: 200 });
    m.bringIntoView(id);
    expect(m.get()[0]).toMatchObject({ x: 350, y: 200, w: 300, h: 200, min: false });
  });

  it('snaps to a half, and maximises from the top', () => {
    const m = make();
    const id = m.open({ kind: 'list', path: '/interface' });
    m.snap(id, 'left');
    expect(m.get()[0]).toMatchObject({ x: 0, y: 0, w: 500, h: 600, max: false });
    m.snap(id, 'max');
    expect(m.get()[0].max).toBe(true);
  });

  it('saves and loads a layout, and refuses what is not one', () => {
    const m = make();
    m.open({ kind: 'list', path: '/interface' }, { x: 1, y: 2, w: 300, h: 200 });
    m.open({ kind: 'object', path: '/firewall/alias-list', row: 'office' });
    const saved = m.saved();
    const n = new WindowManager();
    n.setWorkspace(ws);
    expect(n.load(JSON.parse(JSON.stringify(saved)))).toBe(true);
    expect(n.saved()).toEqual(saved);
    expect(n.load({ version: 2, windows: [] })).toBe(false);
    expect(n.load({ version: 1, windows: [{ kind: 'shell', path: '/x', x: 0, y: 0, w: 1, h: 1, z: 1, min: false, max: false }] })).toBe(false);
    expect(n.load({ version: 1, windows: [{ kind: 'list', path: 'javascript:alert(1)', x: 0, y: 0, w: 1, h: 1, z: 1, min: false, max: false }] })).toBe(false);
    expect(n.saved()).toEqual(saved);
  });
});

import { afterEach, describe, expect, it } from 'vitest';
import { defaultColumns, defaultWidth, statusId, type ColumnDef } from './schema/columns';
import type { ObjectMeta, TypeMeta } from './schema/types';
import { sizeKey, WindowManager } from './wm/store';
import { setSizeHint } from './wm/sizehint';
import { bindViewOptions } from './wm/viewopts';
import { formHeight, listWidth, wantOf } from './windows/sizewant';
import { rowTitle } from './special/commit/DiffView';
import { kindWords, sensorOf } from './special/dash/Dashboard';
import { placeCards } from './special/net/NetMap';
import { MAX_SHARE } from './wm/geometry';
import { columnsFor } from './fw/columns';
import type { FwEvent } from './fw/model';

// Default columns and their widths, the window size that follows the content, the diff's row titles,
// the dashboard's alarm and temperature words, the network map's wrapping. Each check has its control.

const f = (name: string, kind = 'string', extra: Partial<TypeMeta> = {}) => ({ name, type: { kind, ...extra }, impact: 'live', help: name });
const st = (name: string, kind = 'string', extra: Partial<TypeMeta> = {}) => ({ name, type: { kind, ...extra }, help: name });
const col = (name: string, type: TypeMeta, status = false): ColumnDef => ({ id: status ? statusId(name) : name, name, status, type });

describe('column widths', () => {
  it('never narrower than the header, so no header is cut', () => {
    const c = col('inactivity-timeout', { kind: 'duration' });
    const w = defaultWidth(c, 'compact', undefined, 'inactivity-timeout');
    expect(w).toBeGreaterThanOrEqual('inactivity-timeout'.length * 7);
    // The control: without the header the width is the type's alone, which cuts that header.
    expect(defaultWidth(c, 'compact')).toBeLessThan(w);
  });
  it('gives a sentence (an alarm cause) a wide column and a time its full date', () => {
    const cause = col('cause', { kind: 'string', 'max-len': 4096 }, true);
    const short = col('source', { kind: 'string', 'max-len': 32 }, true);
    expect(defaultWidth(cause, 'compact')).toBeGreaterThanOrEqual(360);
    expect(defaultWidth(short, 'compact')).toBeLessThan(200);
    expect(defaultWidth(col('since', { kind: 'time' }, true), 'compact')).toBeGreaterThanOrEqual(150);
  });
});

describe('an object reference column', () => {
  // A-5435: a trigger action's object is a path and a name, so it gets the room for both (it was a short word's 140).
  const ref = col('object', { kind: 'string', 'max-len': 256, pattern: '^/[a-z0-9][a-z0-9/_-]*(/[A-Za-z0-9._:@-]+)?$' });
  it('is wide enough for a path and a name, and a plain short string is not', () => {
    expect(defaultWidth(ref, 'compact')).toBeGreaterThanOrEqual(280);
    expect(defaultWidth(ref, 'comfortable')).toBeGreaterThan(defaultWidth(ref, 'compact'));
    // The control: a string with another pattern keeps the short default.
    expect(defaultWidth(col('comment', { kind: 'string', 'max-len': 256, pattern: '^[a-z]+$' }), 'compact')).toBeLessThan(200);
  });
});

describe('the window size follows the content', () => {
  const o = (cols: string[], extra: Partial<ObjectMeta> = {}): ObjectMeta =>
    ({ path: '/x/y', title: 'Ys', help: '', kind: 'collection', key: 'name', fields: [f('name'), f('group'), f('comment')], status: [st('last-logged-in', 'time'), st('cause', 'string', { 'max-len': 4096 })], 'list-columns': cols, ...extra }) as unknown as ObjectMeta;
  it('a list is as wide as its default columns, and a list with more columns is wider', () => {
    const few = listWidth(o(['name', 'group']), 'compact', []);
    const many = listWidth(o(['name', 'group', 'comment', statusId('last-logged-in'), statusId('cause')]), 'compact', []);
    expect(many).toBeGreaterThan(few + 500);
    expect(few).toBeGreaterThan(300);
  });
  it('a column the user chose and sized counts as theirs', () => {
    const base = listWidth(o(['name']), 'compact', []);
    const mine = listWidth(o(['name']), 'compact', ['/x/y=name:700']);
    expect(mine).toBeGreaterThan(base + 400);
  });
  it('a form is taller for more common fields, and advanced or conditional fields do not count', () => {
    const fields = Array.from({ length: 8 }, (_, i) => f(`f${i}`));
    const tall = formHeight(o([], { fields } as unknown as Partial<ObjectMeta>));
    const short = formHeight(o([], { fields: fields.slice(0, 2) } as unknown as Partial<ObjectMeta>));
    const hidden = formHeight(o([], { fields: fields.map((x) => ({ ...x, advanced: true })) } as unknown as Partial<ObjectMeta>));
    expect(tall).toBeGreaterThan(short + 250);
    expect(hidden).toBeLessThan(tall);
  });
  it('asks nothing for a tool, or for a path with no schema', () => {
    const by = new Map([['/tool/ping', o([], { path: '/tool/ping' } as Partial<ObjectMeta>)]]);
    expect(wantOf({ kind: 'object', path: '/tool/ping', row: '' }, by, 'compact', [])).toBeNull();
    expect(wantOf({ kind: 'list', path: '/nope' }, by, 'compact', [])).toBeNull();
    expect(wantOf({ kind: 'list', path: '/tool/ping' }, by, 'compact', [])?.w).toBeGreaterThan(0);
  });
  describe('in the window manager', () => {
    afterEach(() => setSizeHint(null));
    const mk = () => {
      bindViewOptions({ entries: () => [], set: () => {} });
      const wm = new WindowManager();
      wm.setWorkspace({ width: 1600, height: 900 });
      return wm;
    };
    const spec = { kind: 'list', path: '/x/y' };
    it('a list opens as wide as it asks, never past the share of the screen, and the user\'s own size wins', () => {
      const wm = mk();
      const plain = wm.sizeFor(spec);
      setSizeHint(() => ({ w: 1100 }));
      expect(wm.sizeFor(spec)[0]).toBe(1100);
      expect(wm.sizeFor(spec)[1]).toBe(plain[1]);
      setSizeHint(() => ({ w: 5000, h: 5000 }));
      expect(wm.sizeFor(spec)).toEqual([Math.round(1600 * MAX_SHARE), Math.round(900 * MAX_SHARE)]);
      // A kind the user sized is opened at that size, whatever the content asks.
      const id = wm.open(spec);
      wm.resized(id, { x: 10, y: 10, w: 500, h: 400 });
      expect(wm.sizeFor(spec)).toEqual([500, 400]);
      expect(wm.sizeFor({ kind: 'list', path: '/other' })[0]).toBeGreaterThan(500);
    });
    it('a window fitted once after it loads is fitted only when new, and never when the kind has a size', () => {
      const wm = mk();
      const a = wm.open({ kind: 'matrix', path: '/firewall/policy' });
      const before = wm.get().find((w) => w.id === a)!;
      wm.fitContent(a, { w: before.w + 100, h: before.h + 50 });
      const after = wm.get().find((w) => w.id === a)!;
      expect(after.w).toBe(before.w + 100);
      expect(after.h).toBe(before.h + 50);
      // Only once: a second ask, as the data refreshes, leaves what the user sees.
      wm.fitContent(a, { w: 1500, h: 800 });
      expect(wm.get().find((w) => w.id === a)!.w).toBe(after.w);
      // A kind the user has sized is left alone.
      const key = sizeKey({ kind: 'list', path: '/firewall/policy' });
      wm.setSizes([`${key}=600x400`]);
      const b = wm.open({ kind: 'list', path: '/firewall/policy' });
      const w0 = wm.get().find((w) => w.id === b)!;
      wm.fitContent(b, { w: 1500, h: 800 });
      expect(wm.get().find((w) => w.id === b)!.w).toBe(w0.w);
    });
  });
});

describe('the list schema defaults', () => {
  it('a list with its own columns opens on them and one without follows the engine\'s rule', () => {
    const own = { path: '/a', title: 'A', kind: 'collection', key: 'name', fields: [f('name'), f('x'), f('y')], status: [st('s')], 'list-columns': ['name', statusId('s')] } as unknown as ObjectMeta;
    expect(defaultColumns(own)).toEqual(['name', statusId('s')]);
    const plain = { ...own, 'list-columns': undefined } as unknown as ObjectMeta;
    expect(defaultColumns(plain)).toContain('x');
  });
});

describe('the diff names a row without its id', () => {
  const o = { path: '/ip/address', title: 'Addresses', help: '', kind: 'collection', fields: [f('address'), f('interface'), f('comment')], 'list-columns': ['address', 'interface', 'comment'] } as unknown as ObjectMeta;
  const id = '01M8ZDDKM85C06VN0PBVZDGGWJ';
  it('uses the values the change carries, for an added and a removed row', () => {
    const add = { path: '/ip/address', id, op: 'add', fields: [{ name: 'address', new: '192.0.2.1/24' }, { name: 'interface', new: 'ether2' }] };
    expect(rowTitle(o, add)).toBe('192.0.2.1/24 ether2');
    const rem = { path: '/ip/address', id, op: 'remove', fields: [{ name: 'address', old: '2001:db8::1/64' }, { name: 'interface', old: 'ether2' }] };
    expect(rowTitle(o, rem)).toBe('2001:db8::1/64 ether2');
  });
  it('says what the row is when the change does not carry its identity, never the id', () => {
    const only = { path: '/ip/address', id, op: 'update', fields: [{ name: 'comment', old: 'a', new: 'b' }] };
    const text = rowTitle(o, only);
    expect(text).toContain('Addresses');
    expect(text).not.toContain(id);
  });
  it('keeps a row\'s name', () => {
    expect(rowTitle(o, { path: '/ip/address', id, op: 'update', name: 'lan' })).toBe('lan');
  });
});

describe('the dashboard', () => {
  it('writes an alarm kind as words when there is no sentence', () => {
    expect(kindWords('sensor-alarm:it8786/it87.2624/fan1')).toBe('Sensor alarm');
    expect(kindWords(undefined)).toBe('');
  });
  it('splits a temperature reading into a sensor and degrees, and leaves what it cannot read', () => {
    expect(sensorOf('coretemp Core 0: 32.0 C')).toEqual({ name: 'coretemp Core 0', value: '32.0 \u00b0C' });
    expect(sensorOf('no reading here')).toBeNull();
  });
});

describe('the network map', () => {
  it('puts cards in rows when the window is narrower than the row, so none is cut', () => {
    const h = [100, 200, 100, 100, 100];
    const one = placeCards(h, 5);
    expect(new Set(one.out.map((p) => p.y)).size).toBe(1);
    const wrapped = placeCards(h, 2);
    expect(new Set(wrapped.out.map((p) => p.y)).size).toBe(3);
    expect(Math.max(...wrapped.out.map((p) => p.x))).toBeLessThan(Math.max(...one.out.map((p) => p.x)));
    // A row is as tall as its tallest card.
    expect(wrapped.out[2].y - wrapped.out[0].y).toBeGreaterThan(200);
  });
});

describe('the History leaves out a column nothing fills', () => {
  const ev = (x: Partial<FwEvent>) => ({ source: 'history', ...x }) as unknown as FwEvent;
  const nat = columnsFor('history').find((c) => c.id === 'nat')!;
  const life = columnsFor('history').find((c) => c.id === 'life')!;
  it('NAT is empty for a record with none or no record of it, and not for one that translated', () => {
    expect(nat.empty!(ev({ nat: 'none' }))).toBe(true);
    expect(nat.empty!(ev({}))).toBe(true);
    expect(nat.empty!(ev({ nat: 'snat' }))).toBe(false);
  });
  it('duration and bytes are empty for an ended record with neither, and not for an open one or one with a duration', () => {
    expect(life.empty!(ev({ state: 'ended' }))).toBe(true);
    expect(life.empty!(ev({ state: 'open' }))).toBe(false);
    expect(life.empty!(ev({ state: 'ended', duration: 3 }))).toBe(false);
  });
  it('the log and connection tabs have no such column to drop', () => {
    expect(columnsFor('log').every((c) => !c.empty)).toBe(true);
  });
});

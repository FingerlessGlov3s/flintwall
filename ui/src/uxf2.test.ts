import { describe, expect, it } from 'vitest';
import { allColumns, defaultColumns, headersOf } from './schema/columns';
import { formatStatus, scaled } from './schema/status';
import { flagsOf } from './windows/ListWindow';
import type { ObjectMeta } from './schema/types';
import { WindowManager } from './wm/store';
import { bindViewOptions } from './wm/viewopts';

// A-4880 to A-4899. Expected values come from what a person says and reads: an MTU is
// 1500 or 9000, a list opens with the name of its rows, and a list has one Flags column.

describe('a packet size is a whole number (A-4880)', () => {
  it('1500, 9000 and 1024 read as written', () => {
    expect(scaled('bytes-whole', 1500)).toBe('1500');
    expect(scaled('bytes-whole', 9000)).toBe('9000');
    expect(scaled('bytes-whole', 1024)).toBe('1024');
    expect(formatStatus({ kind: 'gauge', unit: 'bytes-whole' }, 1500, true)?.text).toBe('1500');
  });
  it('control: a bytes counter still scales, and 1500 of it is the 1.46 KiB nobody says', () => {
    expect(scaled('bytes', 1500)).toBe('1.46 KiB');
    expect(scaled('bytes', 1024)).toBe('1.00 KiB');
    expect(formatStatus({ kind: 'counter', unit: 'bytes' }, 3 * 1024 * 1024, true)?.text).toBe('3.00 MiB');
  });
});

const view: ObjectMeta = {
  path: '/interface',
  title: 'Interfaces',
  help: '',
  kind: 'collection',
  view: true,
  'view-key': 'name',
  fields: [],
  status: [
    { name: 'name', type: { kind: 'string' }, help: '' },
    { name: 'flags', type: { kind: 'string' }, help: '' },
    { name: 'rx-rate', type: { kind: 'gauge', unit: 'bit/s' }, help: '' },
    { name: 'tx-rate', type: { kind: 'gauge', unit: 'bit/s' }, help: '' },
    { name: 'rate-history', type: { kind: 'json' }, help: '' },
  ],
} as unknown as ObjectMeta;

describe('a list opens with what names its rows (A-4881)', () => {
  it('control: with no declared columns, a view of rates shows nothing that names a row', () => {
    expect(defaultColumns(view)).toEqual(['status:rx-rate', 'status:tx-rate', 'status:rate-history']);
  });
  it('declared columns lead with the name, and an unknown one is dropped', () => {
    const o = { ...view, 'list-columns': ['status:name', 'status:nope', 'status:rx-rate'] } as ObjectMeta;
    expect(defaultColumns(o)).toEqual(['status:name', 'status:rx-rate']);
  });
});

describe('one Flags column (A-4885)', () => {
  const both = { ...view, fields: [{ name: 'flags', type: { kind: 'string' }, impact: 'live', help: '' }] } as unknown as ObjectMeta;
  it('neither a field nor a status named flags is offered as a column of its own', () => {
    expect(allColumns(both).map((c) => c.name)).toEqual(['name', 'rx-rate', 'tx-rate', 'rate-history']);
  });
  it('control: any other name that a field and its status share is a column of each, told apart in the header', () => {
    const o = { path: '/x', title: 'x', help: '', kind: 'collection', fields: [{ name: 'rx-rate', type: { kind: 'int' }, impact: 'live', help: '' }], status: [{ name: 'rx-rate', type: { kind: 'int' }, help: '' }] } as unknown as ObjectMeta;
    const h = [...headersOf(allColumns(o)).values()];
    expect(h).toEqual(['rx-rate', 'rx-rate (status)']);
    expect(new Set(h).size).toBe(h.length);
  });
  it('a header never equals the Flags column, and no two read alike', () => {
    const o = { path: '/x', title: 'x', help: '', kind: 'collection', fields: [{ name: 'Flags', type: { kind: 'string' }, impact: 'live', help: '' }] } as unknown as ObjectMeta;
    expect([...headersOf(allColumns(o)).values()]).toEqual(['Flags (field)']);
  });
  it('the kernel words a route reports are in the same column as the marks, and a view of booleans adds none', () => {
    const l = { row: { id: 'r' }, pending: '' as const };
    expect(flagsOf(l, { active: true, flags: ['onlink', 'offload'] }).own).toEqual(['onlink', 'offload']);
    expect(flagsOf(l, { running: true, slave: true, flags: 'RS' }, false).own).toEqual([]);
    expect(flagsOf(l, { running: true, slave: true }, false).letters).toBe('RS');
    expect(flagsOf(l, { flags: [] }).own).toEqual([]);
  });
});

describe('view options are remembered per kind of window (A-4890)', () => {
  // A stand-in for the user's ui-state options, as the store keeps them.
  const mem: string[] = [];
  bindViewOptions({
    entries: () => mem,
    set: (name, v) => {
      const i = mem.findIndex((e) => e.startsWith(`${name}=`));
      if (i >= 0) mem.splice(i, 1);
      if (v !== undefined) mem.push(`${name}=${v}`);
    },
  });
  const reset = () => mem.splice(0, mem.length);
  const args = (m: WindowManager, id: number) => JSON.parse(m.get().find((w) => w.id === id)!.arg ?? '{}') as Record<string, unknown>;

  it('a toggle changed, the window closed and a new one opened: the same, and a never-changed option is its default', () => {
    reset();
    const m = new WindowManager();
    const a = m.open({ kind: 'rules', path: '/firewall/rule' });
    // The window writes its whole state as the user changes it: here, grouping off and the global order.
    m.setArg(a, JSON.stringify({ flat: true, view: 'global' }));
    expect(mem.sort()).toEqual(['view.rules.flat=true', 'view.rules.view="global"']);
    m.close(a);
    const b = m.open({ kind: 'rules', path: '/firewall/rule' });
    expect(args(m, b)).toEqual({ flat: true, view: 'global' });
    // The control: an option nobody changed (the Hit filter, the pairs with no rules) opens at its default.
    expect(args(m, b).hit).toBeUndefined();
    expect(args(m, b).all).toBeUndefined();
  });
  it('putting an option back to its default forgets it', () => {
    reset();
    const m = new WindowManager();
    const a = m.open({ kind: 'rules', path: '/firewall/rule' });
    m.setArg(a, JSON.stringify({ flat: true }));
    expect(mem).toEqual(['view.rules.flat=true']);
    m.setArg(a, JSON.stringify({}));
    expect(mem).toEqual([]);
  });
  it('a window opened with a state of its own, or put back from a layout, keeps that and leaves the choice alone', () => {
    reset();
    const m = new WindowManager();
    const a = m.open({ kind: 'firewall', path: '/firewall' });
    m.setArg(a, JSON.stringify({ tab: 'conn', range: 'last:6h' }));
    expect(mem.sort()).toEqual(['view.firewall.range="last:6h"', 'view.firewall.tab="conn"']);
    const link = m.open({ kind: 'firewall', path: '/firewall', arg: JSON.stringify({ tab: 'history', range: 'last:5m' }) });
    expect(args(m, link)).toMatchObject({ tab: 'history', range: 'last:5m' });
    // The window writing the state it opened with is no change of it.
    m.setArg(link, JSON.stringify({ tab: 'history', range: 'last:5m', repeats: true }));
    expect(mem.sort()).toEqual(['view.firewall.range="last:6h"', 'view.firewall.tab="conn"']);
    const plain = m.open({ kind: 'firewall', path: '/firewall' });
    expect(args(m, plain)).toMatchObject({ tab: 'conn', range: 'last:6h' });
    // What is searched for is not a view option.
    m.setArg(plain, JSON.stringify({ tab: 'conn', range: 'last:6h', query: 'src:192.0.2.1' }));
    expect(mem.some((e) => e.includes('query'))).toBe(false);
  });
  it('two users are independent: another user starts with nothing, and the first is untouched', () => {
    reset();
    const m = new WindowManager();
    m.setArg(m.open({ kind: 'traffic', path: '' }), JSON.stringify({ range: '24h' }));
    const first = [...mem];
    expect(first).toEqual(['view.traffic.range="24h"']);
    reset();
    const other = new WindowManager();
    expect(args(other, other.open({ kind: 'traffic', path: '' })).range).toBeUndefined();
    expect(first).toEqual(['view.traffic.range="24h"']);
  });
  it('a value of the wrong form is ignored, and a kind with no view options is not touched', () => {
    reset();
    mem.push('view.rules.flat="yes"', 'view.log.range=1');
    const m = new WindowManager();
    expect(args(m, m.open({ kind: 'rules', path: '/x' })).flat).toBeUndefined();
    expect(m.get().at(-1)!.arg).toBeUndefined();
    const l = m.open({ kind: 'list', path: '/ip/address' });
    expect(m.get().find((w) => w.id === l)!.arg).toBeUndefined();
  });
});

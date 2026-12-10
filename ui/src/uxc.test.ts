import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { WindowManager, sizeKey } from './wm/store';
import { allColumns, decodeColumns, defaultColumns, encodeColumns, type ColumnState } from './schema/columns';
import { mergedParts, mergedText } from './schema/merged';
import { meansSomething, shown } from './schema/form';
import { PATH_ICON_COMPONENTS, PATH_ICONS, pathIconName } from './shell/pathicons';
import { sharedRead } from './special/rules/data';
import type { FieldMeta, ObjectMeta } from './schema/types';

// Window sizes by kind (A-4540), merged and declared list columns (A-4542, A-4545),
// fields that only show where they mean something (A-4544), window icons by path (A-4550), shared reads (A-4549).

const ws = { width: 1600, height: 900 };
const make = () => {
  const m = new WindowManager();
  m.setWorkspace(ws);
  return m;
};

describe('window sizes by kind (A-4540)', () => {
  it('opens a new window of a kind at the size the last was resized to, and another kind at its default (the control)', () => {
    const m = make();
    const a = m.open({ kind: 'list', path: '/firewall/rule' });
    const dflt = m.get().find((w) => w.id === a)!;
    let saved: string[] = [];
    m.onSizes = (e) => (saved = e);
    m.resized(a, { x: 20, y: 20, w: 1300, h: 640 });
    expect(saved).toEqual(['list:/firewall/rule=1300x640']);
    const b = m.open({ kind: 'list', path: '/firewall/rule' });
    expect(m.get().find((w) => w.id === b)).toMatchObject({ w: 1300, h: 640 });
    // The control: a list of another path, and a kind never resized, open at their defaults.
    const c = m.open({ kind: 'list', path: '/firewall/zone' });
    expect(m.get().find((w) => w.id === c)).toMatchObject({ w: dflt.w, h: dflt.h });
    const d = m.open({ kind: 'log', path: '/log' });
    // The default is the kind's base scaled by the screen and the size preference (Medium: larger than the base 980 x 460)..
    const logDefault = m.sizeFor({ kind: 'log', path: '/log' });
    expect(logDefault[0]).toBeGreaterThan(980);
    expect(m.get().find((w) => w.id === d)).toMatchObject({ w: logDefault[0], h: logDefault[1] });
  });

  it('keeps a move as no size, fits a remembered size to a smaller workspace, and forgets every size on reset', () => {
    const m = make();
    const logDefault = m.sizeFor({ kind: 'log', path: '/log' });
    const a = m.open({ kind: 'log', path: '/log' });
    let n = 0;
    m.onSizes = () => n++;
    m.place(a, { x: 50, y: 50, w: 980, h: 460 });
    expect(n).toBe(0);
    m.resized(a, { x: 0, y: 0, w: 1500, h: 880 });
    expect(n).toBe(1);
    m.setWorkspace({ width: 800, height: 600 });
    const b = m.open({ kind: 'log', path: '/log' });
    const shownB = m.layout().find((w) => w.id === b)!;
    expect(shownB.w).toBeLessThanOrEqual(800);
    expect(shownB.h).toBeLessThanOrEqual(600);
    let after: string[] = ['x'];
    m.onSizes = (e) => (after = e);
    m.resetPositions();
    expect(after).toEqual([]);
    m.setWorkspace(ws);
    const c = m.open({ kind: 'log', path: '/log' });
    expect(m.get().find((w) => w.id === c)).toMatchObject({ w: logDefault[0], h: logDefault[1] });
  });

  it('reads the entries back, leaving out what is not of the form, and a saved layout keeps its own sizes', () => {
    const m = make();
    m.setSizes(['firewall=1000x700', 'list:/ip/address=900x300', 'nonsense', 'nosuchkind=500x500', 'event=5x5']);
    expect(m.sizeEntries()).toEqual(['firewall=1000x700', 'list:/ip/address=900x300']);
    expect(sizeKey({ kind: 'object', path: '/ip/address', row: 'x' })).toBe('object:/ip/address');
    m.load({ version: 1, windows: [{ kind: 'firewall', path: '/firewall', x: 10, y: 10, w: 400, h: 300, z: 1, min: false, max: false }] });
    expect(m.get()[0]).toMatchObject({ w: 400, h: 300 });
    const r = m.open({ kind: 'firewall', path: '/firewall' });
    expect(m.get().find((w) => w.id === r)).toMatchObject({ w: 1000, h: 700 });
  });
});

const f = (name: string, extra: Partial<FieldMeta> = {}): FieldMeta => ({ name, type: { kind: 'string' }, impact: 'live', help: name, ...extra });
const rule: ObjectMeta = {
  path: '/firewall/rule',
  title: 'Rules',
  help: '',
  kind: 'ordered',
  fields: [
    f('name'),
    f('action', { type: { kind: 'enum', values: ['accept', 'drop', 'reject'] }, default: 'accept' }),
    f('reject-with', { type: { kind: 'enum', values: ['icmp-admin-prohibited', 'tcp-reset'] }, default: 'icmp-admin-prohibited', 'show-when': [{ field: 'action', is: ['reject'] }] }),
    f('src-address', { type: { kind: 'list', elem: { kind: 'addr-match' } } }),
    f('src-alias'),
    f('src-port', { type: { kind: 'list', elem: { kind: 'port-range' } } }),
    f('protocol', { type: { kind: 'list', elem: { kind: 'string' } } }),
    f('dst-port', { type: { kind: 'list', elem: { kind: 'port-range' } } }),
  ],
  status: [{ name: 'packets', type: { kind: 'counter' } }],
  merged: [
    { name: 'source', help: 'Where from', fields: ['src-address', 'src-alias', 'src-port'] },
    { name: 'service', help: 'What', fields: ['protocol', 'dst-port'] },
  ],
  'list-columns': ['name', 'action', 'merged:service', 'merged:source', 'status:packets', 'merged:nosuch'],
};

describe('merged and declared list columns (A-4542, A-4545)', () => {
  it('lists a merged column before its first field, each field still a column, and the declared defaults', () => {
    const ids = allColumns(rule).map((c) => c.id);
    expect(ids.indexOf('merged:source')).toBe(ids.indexOf('src-address') - 1);
    expect(ids).toContain('src-alias');
    expect(defaultColumns(rule)).toEqual(['name', 'action', 'merged:service', 'merged:source', 'status:packets']);
    // The control: an object that declares none gets the generated choice, which has no merged column.
    const plain = { ...rule, merged: undefined, 'list-columns': undefined };
    expect(defaultColumns(plain).some((c) => c.startsWith('merged:'))).toBe(false);
  });

  it('keeps a merged column and its width in one ui-state entry', () => {
    const s: ColumnState = { cols: ['name', 'merged:source', 'status:packets'], widths: { 'merged:source': 321 }, sort: { id: 'merged:source', desc: true } };
    const e = encodeColumns('/firewall/rule', s);
    expect(decodeColumns(e, '/firewall/rule', new Set(allColumns(rule).map((c) => c.id)))).toEqual(s);
  });

  it("draws a merged cell from the row's fields, names and ports labelled, blank where the row sets none", () => {
    const src = allColumns(rule).find((c) => c.id === 'merged:source')!;
    const row = { 'src-address': ['192.0.2.0/24', '2001:db8::/32'], 'src-alias': 'admins', 'src-port': ['443'] };
    const parts = mergedParts(rule, src.parts!, row);
    expect(parts.map((p) => p.field)).toEqual(['src-address', 'src-alias', 'src-port']);
    expect(parts.find((p) => p.field === 'src-alias')!.name).toBe(true);
    const text = mergedText(rule, src.parts!, row);
    expect(text).toContain('192.0.2.0/24');
    expect(text).toContain('2001:db8::/32');
    expect(text).toContain('admins');
    expect(text).toContain('port 443');
    expect(mergedText(rule, src.parts!, { name: 'any' })).toBe('');
  });
});

describe('fields that show only where they mean something (A-4544)', () => {
  const rw = rule.fields!.find((x) => x.name === 'reject-with')!;
  it("hides reject-with on an accept rule and shows it on a reject rule (the control)", () => {
    expect(meansSomething(rw, { action: 'accept' }, rule)).toBe(false);
    expect(meansSomething(rw, {}, rule)).toBe(false);
    expect(meansSomething(rw, { action: 'reject' }, rule)).toBe(true);
    expect(shown(rw, { action: 'accept' }, rule)).toBe(false);
    // A stored value is never out of sight in a form, though it does nothing there.
    expect(shown(rw, { action: 'accept', 'reject-with': 'tcp-reset' }, rule)).toBe(true);
  });
});

describe('window icons by path (A-4550)', () => {
  it('finds the longest entry, and every icon named is imported', () => {
    expect(pathIconName('/firewall/rule')).toBe(PATH_ICONS['/firewall/rule']);
    expect(pathIconName('/firewall/alias-list/entry')).toBe(PATH_ICONS['/firewall/alias-list']);
    expect(pathIconName('/firewall/rule')).not.toBe(pathIconName('/firewall/zone'));
    expect(pathIconName('/no-such-area')).toBeUndefined();
    for (const n of Object.values(PATH_ICONS)) expect(PATH_ICON_COMPONENTS[n], n).toBeTruthy();
    expect(Object.values(PATH_ICONS)).not.toContain('TableOutlined');
    expect(Object.values(PATH_ICONS)).not.toContain('FormOutlined');
  });

  it('uses no icon whose drawing carries a style element, which the policy refuses', () => {
    const styled = (n: string) => /<defs|style/.test(readFileSync(`node_modules/@ant-design/icons-svg/lib/asn/${n}.js`, 'utf8'));
    // The control: an icon of the set that does carry one is found.
    expect(styled('LoginOutlined')).toBe(true);
    for (const n of new Set(Object.values(PATH_ICONS))) expect(styled(n), n).toBe(false);
  });
});

describe('shared reads (A-4549)', () => {
  it('answers two asks under way with one read, and a later ask with a new one after a second', async () => {
    let reads = 0;
    const read = () => new Promise<number>((r) => setTimeout(() => r(++reads), 10));
    const [a, b] = await Promise.all([sharedRead('t1', read), sharedRead('t1', read)]);
    expect([a, b, reads]).toEqual([1, 1, 1]);
    // The control: another key is read on its own.
    await sharedRead('t2', read);
    expect(reads).toBe(2);
  });
});

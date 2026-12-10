import { renderToStaticMarkup } from 'react-dom/server';
import { beforeEach, describe, expect, it } from 'vitest';
import type { FieldMeta, ObjectMeta } from './schema/types';
import { fieldControl } from './schema/form';
import { FormView, SHOW_ADVANCED } from './windows/Form';
import { rowSummary } from './windows/rowsummary';
import { setMenuNames, setRowTitle } from './wm/titles';
import { subtitleOf, titleOf } from './wm/store';

// The Enabled switch leaves the form, a form of one section has no header, placeholders are never a
// value, titles are the menu's name and never a row's id. Each check has its control.

const f = (name: string, group: string, extra: Partial<FieldMeta> = {}): FieldMeta => ({ name, type: { kind: 'string' }, impact: 'live', help: 'h', group, ...extra }) as FieldMeta;
const obj = (fields: FieldMeta[], extra: Partial<ObjectMeta> = {}): ObjectMeta => ({ path: '/x/thing', title: 'Thing', help: '', kind: 'collection', groups: [...new Set(fields.map((x) => x.group ?? 'General'))], fields, ...extra }) as ObjectMeta;
const draw = (o: ObjectMeta, over: Record<string, unknown> = {}, extra: { headerFields?: string[]; stored?: Record<string, unknown> } = {}) =>
  renderToStaticMarkup(<FormView o={o} winId="t" stored={extra.stored ?? {}} edited={over} onEdit={() => {}} isNew stateOf={() => ({})} advanced={{ [SHOW_ADVANCED]: false }} onAdvanced={() => {}} headerFields={extra.headerFields} />);
const fieldsOf = (h: string) => [...h.matchAll(/data-field="([^"]+)"/g)].map((m) => m[1]);

describe('the Enabled switch is drawn by the window, not the form', () => {
  const o = obj([f('disabled', 'General', { type: { kind: 'bool' } }), f('name', 'General', { required: true }), f('comment', 'General'), f('mtu', 'Link', { type: { kind: 'int' } })]);
  it('leaves disabled out of the form when the window draws it', () => {
    expect(fieldsOf(draw(o, {}, { headerFields: ['disabled'] }))).toEqual(['name', 'comment', 'mtu']);
  });
  it('still draws it when nothing else does (control), first, as before', () => {
    expect(fieldsOf(draw(o))).toEqual(['disabled', 'name', 'comment', 'mtu']);
  });
});

describe('a form of one section has no header over it', () => {
  const one = obj([f('name', 'General'), f('comment', 'General')]);
  const two = obj([f('name', 'General'), f('mtu', 'Link')]);
  it('draws no header for one section, and keeps its fields', () => {
    const h = draw(one);
    expect(h).not.toContain('data-testid="section-toggle"');
    expect(fieldsOf(h)).toEqual(['name', 'comment']);
  });
  it('draws a header for each of two (control)', () => {
    expect(draw(two).split('data-testid="section-toggle"').length - 1).toBe(2);
  });
  it('counts the sections left once the window has taken its field: a section holding only it is not one', () => {
    const o = obj([f('disabled', 'General', { type: { kind: 'bool' } }), f('name', 'Link'), f('comment', 'Link')]);
    expect(draw(o, {}, { headerFields: ['disabled'] })).not.toContain('data-testid="section-toggle"');
    expect(draw(o).split('data-testid="section-toggle"').length - 1).toBe(2);
  });
});

describe('placeholders are never a value', () => {
  const o = obj([
    f('mtu', 'General', { type: { kind: 'int', example: '1500' }, default: 1500 }),
    f('group', 'General', { type: { kind: 'enum', values: ['full', 'read'], example: 'full' }, default: 'full' }),
    f('name', 'General', { type: { kind: 'string', example: 'example', rule: 'must be 1 to 32 lowercase letters, digits, _, . and -, starting with a letter' } }),
    f('port', 'General', { type: { kind: 'int', example: '0' } }),
    f('hosts', 'General', { type: { kind: 'list', elem: { kind: 'string', example: 'example' } } }),
    f('password', 'General', { secret: true, type: { kind: 'secret' } }),
  ]);
  const h = draw(o);
  it('has no placeholder that is a default, an example or a rule', () => {
    for (const bad of ['placeholder="1500"', 'placeholder="full"', 'placeholder="example"', 'placeholder="0"', 'must be 1 to 32', 'not set']) expect(h).not.toContain(bad);
  });
  it('says what a list takes, as a hint', () => {
    expect(h).toContain('placeholder="Type a value, then press Enter"');
  });
  it('still says a stored secret is there (control: a placeholder is drawn where it tells something)', () => {
    const set = draw(o, {}, { stored: { password: { 'is-set': true } } });
    expect(set).toContain('set: type to replace');
  });
});

describe('a new interface name is typed, not chosen', () => {
  const pick = (extra: Partial<FieldMeta>) => f('name', 'General', { type: { kind: 'string', suggest: { path: '/interface', field: 'name' } }, ...extra });
  it('is a text box for name', () => expect(fieldControl(pick({})).kind).toBe('text'));
  it('stays a pick for the existing name an ethernet row is found by (control)', () => expect(fieldControl(pick({ name: 'default-name' })).kind).toBe('pick'));
});

describe('titles are the menu name, the row a summary, never an id', () => {
  const vlan = { path: '/interface/vlan', title: 'VLAN', help: '', kind: 'collection', key: 'name', fields: [] } as unknown as ObjectMeta;
  const route = { path: '/ip/route', title: '', help: '', kind: 'collection', fields: [{ name: 'dst-address', type: { kind: 'prefix' } }, { name: 'gateway', type: { kind: 'ip' } }], 'list-columns': ['dst-address', 'gateway'] } as unknown as ObjectMeta;
  const id = '01M8ZDDKM85C06VN0PBVZDGGWJ';
  beforeEach(() => setMenuNames([vlan, route]));
  it('titles a list and a new row by the menu name, and keeps the CLI path as the subtitle', () => {
    expect(titleOf({ kind: 'list', path: '/interface/vlan' })).toBe('VLAN');
    expect(titleOf({ kind: 'object', path: '/interface/vlan', row: undefined })).toBe('New VLAN');
    expect(subtitleOf({ kind: 'object', path: '/interface/vlan', row: 'vlan10' })).toBe('/interface/vlan');
    // The control: an object the schema does not know keeps its path, so a missing name is visible.
    expect(titleOf({ kind: 'list', path: '/nothing/here' })).toBe('/nothing/here');
  });
  it('titles a named row by its name', () => expect(titleOf({ kind: 'object', path: '/interface/vlan', row: 'vlan10' })).toBe('VLAN: vlan10'));
  it('never shows an id: a summary when the row was read, the name alone when not', () => {
    expect(titleOf({ kind: 'object', path: '/ip/route', row: id })).toBe('Route');
    setRowTitle('/ip/route', id, '198.51.100.0/24 via 192.0.2.1');
    expect(titleOf({ kind: 'object', path: '/ip/route', row: id })).toBe('Route: 198.51.100.0/24 via 192.0.2.1');
    expect(titleOf({ kind: 'object', path: '/ip/route', row: id })).not.toContain(id);
  });
  it('summarises an unnamed row from its key fields, IPv4 and IPv6', () => {
    expect(rowSummary(route, { id, 'dst-address': '198.51.100.0/24', gateway: '192.0.2.1' })).toBe('198.51.100.0/24 via 192.0.2.1');
    expect(rowSummary(route, { id, 'dst-address': '2001:db8:1::/48', gateway: '2001:db8::1' })).toBe('2001:db8:1::/48 via 2001:db8::1');
    // Control: a row with nothing to say has no summary, and the id is never one.
    expect(rowSummary(route, { id })).toBe('');
    expect(rowSummary(vlan, { id, name: id })).toBe('');
  });
});

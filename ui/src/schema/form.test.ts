import { describe, expect, it } from 'vitest';
import { afterSave, applies, changes, controlFor, formatInput, parseInput, sections } from './form';
import { defaultColumns } from './columns';
import { buildTree, search, segmentLabel } from './tree';
import type { ObjectMeta } from './types';

// A cut-down alias list, in the shape /rest/schema serves (internal/schema/object.go).
const alias: ObjectMeta = {
  path: '/firewall/alias-list',
  title: 'Aliases',
  help: 'A named set of addresses.',
  kind: 'collection',
  key: 'name',
  groups: ['General', 'Feed', 'Database'],
  fields: [
    { name: 'disabled', type: { kind: 'bool' }, default: false, impact: 'live', group: 'General', help: 'h' },
    { name: 'name', type: { kind: 'string', 'max-len': 32, pattern: '^[A-Za-z0-9_-]{1,32}$' }, required: true, impact: 'live', group: 'General', help: 'h' },
    { name: 'type', type: { kind: 'enum', values: ['host', 'network', 'url-import'] }, required: true, immutable: true, impact: 'live', group: 'General', help: 'h' },
    { name: 'family', type: { kind: 'enum', values: ['both', 'ipv4', 'ipv6'] }, default: 'both', impact: 'live', group: 'General', help: 'h' },
    { name: 'entries', type: { kind: 'list', 'max-len': 4096, elem: { kind: 'string' } }, impact: 'live', group: 'General', help: 'h', when: [{ field: 'type', is: ['host', 'network'] }] },
    { name: 'comment', type: { kind: 'string', 'max-len': 1024 }, impact: 'live', group: 'General', help: 'h' },
    { name: 'url', type: { kind: 'string' }, impact: 'live', group: 'Feed', help: 'h', when: [{ field: 'type', is: ['url-import'] }] },
    { name: 'url-auth', type: { kind: 'secret' }, impact: 'live', group: 'Feed', help: 'h', secret: true },
    { name: 'refresh', type: { kind: 'duration' }, default: '1h', impact: 'live', group: 'Feed', help: 'h', advanced: true },
    { name: 'max-entries', type: { kind: 'int', min: 1, max: 1000000 }, default: 65536, impact: 'live', group: 'Limits', help: 'h', advanced: true },
    { name: 'stray', type: { kind: 'bool' }, impact: 'live', help: 'h' },
  ],
};

describe('controlFor', () => {
  it('maps each kind of field to its control', () => {
    expect(controlFor({ kind: 'bool' }).kind).toBe('switch');
    expect(controlFor({ kind: 'enum', values: ['a', 'b'] })).toEqual({ kind: 'select', options: ['a', 'b'] });
    expect(controlFor({ kind: 'int', min: 1, max: 9 })).toMatchObject({ kind: 'number', min: 1, max: 9 });
    expect(controlFor({ kind: 'size', unit: 'bytes' })).toMatchObject({ kind: 'number', unit: 'bytes' });
    expect(controlFor({ kind: 'ref', ref: '/interface' })).toEqual({ kind: 'ref', target: '/interface', words: [] });
    expect(controlFor({ kind: 'or', values: ['none'], elem: { kind: 'ref', ref: '/interface' } })).toEqual({ kind: 'ref', target: '/interface', words: ['none'] });
    expect(controlFor({ kind: 'list', elem: { kind: 'ref', ref: '/interface' } })).toEqual({ kind: 'refs', target: '/interface' });
    expect(controlFor({ kind: 'list', elem: { kind: 'enum', values: ['a', 'b'] } })).toEqual({ kind: 'multi', options: ['a', 'b'] });
    expect(controlFor({ kind: 'secret', values: ['auto', 'none'] })).toEqual({ kind: 'secret', words: ['auto', 'none'] });
    expect(controlFor({ kind: 'string' }, false, true)).toEqual({ kind: 'password' });
    expect(controlFor({ kind: 'secret' }).kind).toBe('secret');
    expect(controlFor({ kind: 'string' }, true).kind).toBe('secret');
    expect(controlFor({ kind: 'ip' })).toMatchObject({ kind: 'text', mono: true });
    expect(controlFor({ kind: 'duration' })).toMatchObject({ kind: 'text', mono: false });
    expect(controlFor({ kind: 'list', elem: { kind: 'prefix' } })).toMatchObject({ kind: 'list', inner: { kind: 'text', mono: true } });
    expect(controlFor({ kind: 'or', values: ['auto'], elem: { kind: 'size' } })).toMatchObject({ kind: 'or', words: ['auto'], inner: { kind: 'number' } });
  });
  it('gives an unknown kind a text box, so a new type in the schema is still editable', () => {
    expect(controlFor({ kind: 'some-new-kind' }).kind).toBe('text');
  });
});

describe('sections', () => {
  it('follows the group order, puts groups it leaves out last, ungrouped fields in General, and advanced apart', () => {
    const s = sections(alias);
    expect(s.map((x) => x.group)).toEqual(['General', 'Feed', 'Limits']);
    expect(s[0].fields.map((f) => f.name)).toEqual(['disabled', 'name', 'type', 'family', 'entries', 'comment', 'stray']);
    expect(s[1].fields.map((f) => f.name)).toEqual(['url', 'url-auth']);
    expect(s[1].advanced.map((f) => f.name)).toEqual(['refresh']);
    expect(s[2]).toMatchObject({ fields: [], advanced: [{ name: 'max-entries' }] });
  });
  it('takes the order from the groups the schema gives, not from the order the fields come in', () => {
    const o: ObjectMeta = { ...alias, groups: ['Feed', 'General'] };
    expect(sections(o).map((x) => x.group)).toEqual(['Feed', 'General', 'Limits']);
  });
  it('drops a group with no fields (Database), and every field is in exactly one section', () => {
    const s = sections(alias);
    expect(s.some((x) => x.group === 'Database')).toBe(false);
    const names = s.flatMap((x) => [...x.fields, ...x.advanced].map((f) => f.name)).sort();
    expect(names).toEqual(alias.fields!.map((f) => f.name).sort());
  });
});

describe('applies', () => {
  const entries = alias.fields!.find((f) => f.name === 'entries')!;
  const url = alias.fields!.find((f) => f.name === 'url')!;
  it('shows a field only where its condition holds', () => {
    expect(applies(entries, { type: 'host' }, alias)).toBe(true);
    expect(applies(entries, { type: 'url-import' }, alias)).toBe(false);
    expect(applies(url, { type: 'url-import' }, alias)).toBe(true);
    expect(applies(url, { type: 'host' }, alias)).toBe(false);
  });
  it('reads an unset field as its default, and handles is-not', () => {
    const o: ObjectMeta = { ...alias, fields: [...alias.fields!, { name: 'v6only', type: { kind: 'bool' }, impact: 'live', help: 'h', when: [{ field: 'family', 'is-not': ['ipv4'] }] }] };
    const f = o.fields!.at(-1)!;
    expect(applies(f, {}, o)).toBe(true); // family unset is "both"
    expect(applies(f, { family: 'ipv4' }, o)).toBe(false);
  });
});

describe('changes', () => {
  const stored = { id: 'r1', name: 'office', type: 'host', entries: ['192.0.2.10', '2001:db8::10'], 'url-auth': { 'is-set': true } };
  it('sends only what changed, and nothing for a field put back as it was', () => {
    expect(changes(alias, stored, { comment: 'desk', entries: ['192.0.2.10', '2001:db8::10'] }, false)).toEqual({ comment: 'desk' });
  });
  it('leaves an untouched field unset: no default is ever sent', () => {
    expect(changes(alias, {}, { name: 'lab', type: 'network' }, true)).toEqual({ name: 'lab', type: 'network' });
  });
  it('unsets a cleared field with null, and sends nothing for one that was not set', () => {
    expect(changes(alias, stored, { entries: [] }, false)).toEqual({ entries: null });
    expect(changes(alias, {}, { entries: [] }, false)).toEqual({});
    expect(changes(alias, stored, { entries: null }, false)).toEqual({ entries: null });
    expect(changes(alias, stored, { comment: '' }, false)).toEqual({});
  });
  it('never sends an immutable field for a row that exists, and does for a new one', () => {
    expect(changes(alias, stored, { type: 'network' }, false)).toEqual({});
    expect(changes(alias, {}, { type: 'network' }, true)).toEqual({ type: 'network' });
  });
  it('sends a typed secret, and ignores a field not in the schema', () => {
    expect(changes(alias, stored, { 'url-auth': 'Bearer x', nope: 1 }, false)).toEqual({ 'url-auth': 'Bearer x' });
  });
});

describe('parseInput and formatInput', () => {
  const num = controlFor({ kind: 'int', min: 1, max: 10 });
  it('makes a whole number a number, and leaves anything else for the core to refuse', () => {
    expect(parseInput(num, ' 42 ')).toBe(42);
    expect(parseInput(num, '4.2')).toBe('4.2');
    expect(parseInput(num, 'ten')).toBe('ten');
  });
  it('reads a list one item a line, dropping blank lines, and writes it back the same', () => {
    const list = controlFor({ kind: 'list', elem: { kind: 'prefix' } });
    const v = parseInput(list, '192.0.2.0/24\n\n 2001:db8::/32 \n');
    expect(v).toEqual(['192.0.2.0/24', '2001:db8::/32']);
    expect(formatInput(list, v)).toBe('192.0.2.0/24\n2001:db8::/32');
  });
  it('keeps the words of an or type, and parses the rest by its other type', () => {
    const or = controlFor({ kind: 'or', values: ['auto'], elem: { kind: 'size' } });
    expect(parseInput(or, 'auto')).toBe('auto');
    expect(parseInput(or, '1024')).toBe(1024);
  });
});

describe('defaultColumns', () => {
  it('starts with the key and leaves out advanced, secret and list fields, keeping the comment', () => {
    const c = defaultColumns(alias);
    expect(c[0]).toBe('name');
    expect(c).not.toContain('refresh');
    expect(c).not.toContain('url-auth');
    expect(c).not.toContain('disabled');
    expect(c).toContain('comment');
  });
});

describe('the menu tree and search', () => {
  const objs: ObjectMeta[] = [
    alias,
    { path: '/interface', title: 'Interfaces', help: '', kind: 'collection', fields: [{ name: 'mtu', type: { kind: 'int' }, impact: 'flap', help: 'h' }] },
    { path: '/interface/vlan', title: 'VLAN interfaces', help: '', kind: 'collection', fields: [{ name: 'mtu', type: { kind: 'int' }, impact: 'flap', help: 'h' }] },
    { path: '/ip/dns', title: 'DNS', help: '', kind: 'singleton', fields: [] },
  ];
  it('builds the path tree with branches for paths that are not objects', () => {
    const t = buildTree(objs);
    expect(t.map((n) => n.path)).toEqual(['/ip', '/firewall', '/interface'].sort((a, b) => segmentLabel(a.slice(1)).localeCompare(segmentLabel(b.slice(1)))));
    const fw = t.find((n) => n.path === '/firewall')!;
    expect(fw.object).toBeUndefined();
    expect(fw.children[0]).toMatchObject({ path: '/firewall/alias-list', label: 'Aliases' });
    const ifc = t.find((n) => n.path === '/interface')!;
    expect(ifc.object?.path).toBe('/interface');
    expect(ifc.children.map((c) => c.path)).toEqual(['/interface/vlan']);
  });
  it('labels segments as words, with acronyms in capitals', () => {
    expect(segmentLabel('alias-list')).toBe('Alias list');
    expect(segmentLabel('ip')).toBe('IP');
    expect(segmentLabel('dhcp-server')).toBe('DHCP server');
  });
  it('finds every object with a field of that name, as "mtu" does', () => {
    const hits = search(objs, 'mtu');
    expect(hits.map((h) => h.object.path)).toEqual(['/interface', '/interface/vlan']);
    expect(hits[0].fields).toEqual(['mtu']);
  });
  it('ranks a title or path match above a field match, and finds nothing for an empty query', () => {
    expect(search(objs, 'alias')[0].object.path).toBe('/firewall/alias-list');
    expect(search(objs, '  ')).toEqual([]);
    expect(search(objs, 'zzzz')).toEqual([]);
  });
});

// A save drops only what it carried: an edit typed while it was going is kept for the next Save. The control is
// the edits the save did carry, which are gone, so a field put back after a save is not sent again.
describe('afterSave', () => {
  it('keeps an edit made while the save was going', () => {
    const sent = { comment: 'old', family: 'both' };
    expect(afterSave({ comment: 'typed meanwhile', family: 'both' }, sent)).toEqual({ comment: 'typed meanwhile' });
    expect(afterSave({ family: 'both', addresses: ['192.0.2.1', '2001:db8::1'] }, sent)).toEqual({ addresses: ['192.0.2.1', '2001:db8::1'] });
  });
  it('drops what the save carried (the control)', () => {
    const sent = { comment: 'old', addresses: ['198.51.100.0/24', '2001:db8:1::/48'] };
    expect(afterSave({ ...sent }, sent)).toEqual({});
    expect(afterSave({ comment: 'old', addresses: ['198.51.100.0/24', '2001:db8:1::/48'] }, sent)).toEqual({});
  });
});

import { describe, expect, it } from 'vitest';
import { changes, shown } from './form';
import { fwHidden, fwRuleApplies } from './fwrule';
import { age, duration, formatStatus, scale, toneOf } from './status';
import { enumHelp, valueHelp } from './enumhelp';
import { cliForAction, cliForSave, goQuote, quoteWord, valueText } from './cli';
import { decodeColumns, defaultColumns, defaultWidth, encodeColumns, putColumns, statusId } from './columns';
import { covered, stableOrder } from '../windows/live';
import { diffRows, flagsOf, selectorOf, withEffective } from '../windows/ListWindow';
import { trafficSeries } from '../windows/Traffic';
import { actionsFor } from '../windows/Actions';
import type { ObjectMeta } from './types';
import type { Win } from '../wm/store';

// The firewall rule's matches, cut down to the fields the protocol rule reads.
const rule: ObjectMeta = {
  path: '/firewall/rule',
  title: 'Rules',
  help: '',
  kind: 'ordered',
  fields: [
    { name: 'protocol', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
    { name: 'dst-service', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
    { name: 'src-service', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
    { name: 'dst-port', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
    { name: 'src-port', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
    { name: 'tcp-flags', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
    { name: 'tcp-mss', type: { kind: 'string' }, impact: 'live', help: 'h' },
    { name: 'icmp-type', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
    { name: 'comment', type: { kind: 'string' }, impact: 'live', help: 'h' },
  ],
};
const f = (o: ObjectMeta, n: string) => o.fields!.find((x) => x.name === n)!;

describe('the firewall protocol rule (A-3611)', () => {
  it('applies to an object with a protocol list and a dst-service, and to no other', () => {
    expect(fwRuleApplies(rule)).toBe(true);
    expect(fwRuleApplies({ ...rule, fields: rule.fields!.filter((x) => x.name !== 'dst-service') })).toBe(false);
  });
  it('hides ports without a protocol with ports, as E-FW-18 refuses them, and shows them with one or with a service', () => {
    expect(fwHidden(rule, f(rule, 'dst-port'), {})).toBe(true);
    expect(fwHidden(rule, f(rule, 'dst-port'), { protocol: ['icmp'] })).toBe(true);
    expect(fwHidden(rule, f(rule, 'dst-port'), { protocol: ['tcp', 'icmp'] })).toBe(true);
    expect(fwHidden(rule, f(rule, 'dst-port'), { protocol: ['tcp', 'udp'] })).toBe(false);
    expect(fwHidden(rule, f(rule, 'src-port'), { protocol: ['17'] })).toBe(false);
    expect(fwHidden(rule, f(rule, 'dst-port'), { 'dst-service': ['https'] })).toBe(false);
    expect(fwHidden(rule, f(rule, 'dst-port'), { protocol: ['!tcp'] })).toBe(true);
  });
  it('hides TCP matches only where the protocols named have no TCP, as nft implies TCP from them', () => {
    expect(fwHidden(rule, f(rule, 'tcp-flags'), {})).toBe(false);
    expect(fwHidden(rule, f(rule, 'tcp-flags'), { protocol: ['udp'] })).toBe(true);
    expect(fwHidden(rule, f(rule, 'tcp-mss'), { protocol: ['udp', '6'] })).toBe(false);
  });
  it('never hides a field that holds a value, nor a field the rule is not about (the control)', () => {
    expect(shown(f(rule, 'dst-port'), { 'dst-port': ['443'] }, rule)).toBe(true);
    expect(shown(f(rule, 'dst-port'), {}, rule)).toBe(false);
    expect(shown(f(rule, 'icmp-type'), { protocol: ['tcp'] }, rule)).toBe(true);
    expect(shown(f(rule, 'comment'), {}, rule)).toBe(true);
  });
});

describe('typed status values', () => {
  it('scales by the declared unit, as the CLI does', () => {
    expect(formatStatus({ kind: 'counter', unit: 'bytes' }, 1536)!.text).toBe('1.50 KiB');
    expect(formatStatus({ kind: 'gauge', unit: 'bit/s' }, 912_000_000)!.text).toBe('912 Mbit/s');
    expect(formatStatus({ kind: 'gauge', unit: 'percent', places: 1 }, 41.5)!.text).toBe('41.5 %');
    expect(formatStatus({ kind: 'gauge', unit: 'celsius' }, 48)!.text).toBe('48 °C');
    expect(formatStatus({ kind: 'counter', unit: 'packets' }, 1234567)!.text).toBe('1,234,567');
    expect(scale(999, 1000, ['a', 'ka'])).toBe('999 a');
  });
  it('writes an id as the number it is, never scaled', () => {
    expect(formatStatus({ kind: 'id' }, 123456)!.text).toBe('123456');
  });
  it('writes a length of time as the core writes durations, and keeps unlimited', () => {
    expect(duration(4 * 86400 + 7200)).toBe('4d2h');
    expect(duration(90)).toBe('1m30s');
    expect(formatStatus({ kind: 'timespan', unit: 'ms' }, 1500)!.text).toBe('1s500ms');
    expect(formatStatus({ kind: 'timespan', unit: 's', values: ['unlimited'] }, 'unlimited')!.text).toBe('unlimited');
  });
  it('shows a time as an age in a cell, and in full otherwise', () => {
    const now = Date.parse('2026-11-29T12:00:00Z');
    expect(age('2026-11-29T11:30:00Z', now)).toBe('30m ago');
    expect(formatStatus({ kind: 'time', precision: 's' }, '2026-11-29T11:59:30Z', true, now)!.text).toBe('now');
    expect(formatStatus({ kind: 'time', precision: 's' }, '2026-11-29T11:30:00Z')!.text).toMatch(/^2026-11-29 \d\d:30:00$/);
  });
  it('gives a state its tone, and a detailed state the tone of its word', () => {
    const st = { kind: 'state', states: [{ value: 'running', tone: 'ok' }, { value: 'failed', tone: 'error' }], detail: true };
    expect(formatStatus(st, 'running')!.tone).toBe('ok');
    expect(toneOf(st, 'failed: no route')).toBe('error');
    expect(toneOf({ ...st, detail: false }, 'failed: no route')).toBe('unknown');
    expect(toneOf(st, 'failedx')).toBe('unknown');
  });
  it('says nothing for a value the core did not give, not 0 or blank', () => {
    expect(formatStatus({ kind: 'counter', unit: 'bytes' }, undefined)).toBeNull();
    expect(formatStatus({ kind: 'string' }, null)).toBeNull();
  });
  it('shows a list of lines as lines, and addresses as monospace', () => {
    const s = formatStatus({ kind: 'list', format: 'lines', elem: { kind: 'string' } }, ['a b', 'c']);
    expect(s!.lines).toEqual(['a b', 'c']);
    expect(formatStatus({ kind: 'list', elem: { kind: 'ip' } }, ['192.0.2.1', '2001:db8::1'])).toMatchObject({ text: '192.0.2.1, 2001:db8::1', mono: true });
  });
});

describe('enum value help', () => {
  const help = 'How the engine id is made: generated is random and kept; mac has snmpd build it from engine-id-interface. Either way it changes what clients cached.';
  it('takes the sentences that name a value as a word', () => {
    expect(valueHelp(help, 'generated')).toBe('generated is random and kept;');
    expect(valueHelp(help, 'mac')).toBe('mac has snmpd build it from engine-id-interface.');
  });
  it('does not take a value inside another word or a field name, and says when none names it (the control)', () => {
    expect(valueHelp('engine-id-interface is used.', 'interface')).toBe('');
    expect(valueHelp('macro is not mac-address.', 'mac')).toBe('');
    expect(enumHelp({ name: 'x', type: { kind: 'enum' }, impact: 'live', help }, ['generated', 'other'])[1].help).toBe('');
  });
  it("prefers the type's own help for a value to the field's sentences, and falls back to them for a value it does not cover", () => {
    const f = { name: 'x', type: { kind: 'enum', values: ['generated', 'mac', 'other'], 'value-help': { generated: 'Random, and kept.', other: 'Anything else.' } }, impact: 'live', help };
    const got = enumHelp(f, ['generated', 'mac', 'other']);
    expect(got[0].help).toBe('Random, and kept.');
    expect(got[1].help).toBe('mac has snmpd build it from engine-id-interface.');
    expect(got[2].help).toBe('Anything else.');
    // The control: the same field with no value-help takes every one from the sentences.
    const bare = enumHelp({ ...f, type: { kind: 'enum', values: f.type.values } }, ['generated', 'mac', 'other']);
    expect(bare.map((h) => h.help)).toEqual(['generated is random and kept;', 'mac has snmpd build it from engine-id-interface.', '']);
  });
  it("takes a list's enum help from its element", () => {
    const f = { name: 'x', type: { kind: 'list', elem: { kind: 'enum', values: ['a'], 'value-help': { a: 'Alpha.' } } }, impact: 'live', help: 'a is here.' };
    expect(enumHelp(f, ['a'])[0].help).toBe('Alpha.');
  });
});

describe('Copy as CLI', () => {
  it('quotes as schema.QuoteWord and strconv.Quote do', () => {
    expect(quoteWord('office')).toBe('office');
    expect(quoteWord('desk machines')).toBe('"desk machines"');
    expect(quoteWord('')).toBe('""');
    expect(quoteWord('a=b')).toBe('"a=b"');
    expect(quoteWord('2001:db8::10')).toBe('2001:db8::10');
    expect(quoteWord('a,b', true)).toBe('"a,b"');
    expect(quoteWord('a,b', false)).toBe('a,b');
    expect(goQuote('say "hi"\n')).toBe('"say \\"hi\\"\\n"');
    expect(goQuote('a​b')).toBe('"a\\u200bb"');
    expect(goQuote('café')).toBe('"café"');
  });
  it('writes values as the text export does: yes and no, lists by comma, references by name', () => {
    expect(valueText({ kind: 'bool' }, true)).toBe('yes');
    expect(valueText({ kind: 'list', elem: { kind: 'ip' } }, ['192.0.2.10', '2001:db8::10'])).toBe('192.0.2.10,2001:db8::10');
    expect(valueText({ kind: 'ref', ref: '/interface' }, 'r1', (t, id) => (t === '/interface' && id === 'r1' ? 'ether1' : undefined))).toBe('ether1');
    expect(valueText({ kind: 'or', values: ['auto'], elem: { kind: 'int' } }, 'auto')).toBe('auto');
  });
  const alias: ObjectMeta = {
    path: '/firewall/alias-list',
    title: 'Aliases',
    help: '',
    kind: 'collection',
    key: 'name',
    fields: [
      { name: 'name', type: { kind: 'string' }, impact: 'live', help: 'h' },
      { name: 'entries', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
      { name: 'url-auth', type: { kind: 'secret', values: ['none'] }, secret: true, impact: 'live', help: 'h' },
      { name: 'comment', type: { kind: 'string' }, impact: 'live', help: 'h' },
    ],
    actions: [{ name: 'refresh', scope: 'row', args: [{ name: 'force', type: { kind: 'bool' }, impact: 'live', help: 'h' }] }, { name: 'remove', scope: 'row' }],
  };
  it('writes an add, a set and an unset, and never a secret', () => {
    expect(cliForSave(alias, undefined, { name: 'lab', entries: ['198.51.100.0/24', '2001:db8:100::/48'], 'url-auth': 's3cr3t' }, true)).toEqual(['/firewall/alias-list add name=lab entries=198.51.100.0/24,2001:db8:100::/48 url-auth=']);
    expect(cliForSave(alias, 'office', { comment: 'desk machines', entries: null, 'url-auth': 'none' }, false)).toEqual(['/firewall/alias-list set office url-auth=none comment="desk machines"', '/firewall/alias-list unset office entries']);
    expect(cliForSave({ ...alias, kind: 'singleton' }, '', { comment: 'x' }, false)).toEqual(['/firewall/alias-list set comment=x']);
  });
  it('writes an action, by "action" where its name is a verb of the CLI', () => {
    expect(cliForAction(alias, alias.actions![0], 'office', { force: true })).toBe('/firewall/alias-list refresh office force=yes');
    expect(cliForAction(alias, alias.actions![1], 'office', {})).toBe('/firewall/alias-list action remove office');
  });
  // A command's run is written from the schema's runs and positional, not from a list of tools (A-5560).
  const tool = (runs: string | undefined, positional: boolean): ObjectMeta => ({
    path: '/tool/probe',
    title: 'Probe',
    help: '',
    kind: 'singleton',
    runs,
    fields: [],
    actions: [
      {
        name: 'run',
        scope: 'object',
        args: [
          { name: 'target', type: { kind: 'string' }, impact: 'live', help: 'h', positional },
          { name: 'count', type: { kind: 'int' }, impact: 'live', help: 'h' },
        ],
      },
      { name: 'stop', scope: 'object' },
    ],
  });
  it('writes a command as the CLI takes it: the positional argument bare, from the schema', () => {
    const t = tool('run', true);
    expect(cliForAction(t, t.actions![0], undefined, { target: '192.0.2.1', count: 3 })).toBe('/tool/probe 192.0.2.1 count=3');
    expect(cliForAction(t, t.actions![0], undefined, { target: '2001:db8::1' })).toBe('/tool/probe 2001:db8::1');
    // The same action, the schema not saying so: the long form, which is still valid.
    expect(cliForAction(tool('run', false), tool('run', false).actions![0], undefined, { target: '192.0.2.1', count: 3 })).toBe('/tool/probe run target=192.0.2.1 count=3');
    expect(cliForAction(tool(undefined, true), tool(undefined, true).actions![0], undefined, { target: '192.0.2.1' })).toBe('/tool/probe run target=192.0.2.1');
  });
  it('keeps the long form where the bare word would not read back', () => {
    const t = tool('run', true);
    const a = t.actions![0];
    expect(cliForAction(t, a, undefined, { count: 3 })).toBe('/tool/probe run count=3'); // no target
    expect(cliForAction(t, a, undefined, { target: 'stop' })).toBe('/tool/probe run target=stop'); // an action's name
    expect(cliForAction(t, a, undefined, { target: 'json' })).toBe('/tool/probe run target=json');
    expect(cliForAction(t, a, undefined, { target: 'a host' })).toBe('/tool/probe run target="a host"'); // needs quoting
  });
});

describe('columns', () => {
  const o: ObjectMeta = {
    path: '/test/link',
    title: 'Links',
    help: '',
    kind: 'collection',
    key: 'name',
    fields: [
      { name: 'name', type: { kind: 'label' }, impact: 'live', help: 'h' },
      { name: 'address', type: { kind: 'list', elem: { kind: 'prefix' } }, impact: 'live', help: 'h' },
      { name: 'gateway', type: { kind: 'ip' }, impact: 'live', help: 'h' },
    ],
    status: [
      { name: 'running', type: { kind: 'bool' } },
      { name: 'rx', type: { kind: 'counter', unit: 'bytes' } },
      { name: 'samples', type: { kind: 'json' } },
    ],
  };
  it('shows the key, short fields and some status by default, never a json one', () => {
    // A list of addresses among the first fields is what the row is, so it is shown (A-4503).
    expect(defaultColumns(o)).toEqual(['name', 'address', 'gateway', statusId('running'), statusId('rx')]);
  });
  it('sizes an address column for a full [IPv6]:port, 47 characters, at either density', () => {
    const c = { id: 'gateway', name: 'gateway', status: false, type: { kind: 'ip' } };
    expect(defaultWidth(c, 'compact')).toBeGreaterThanOrEqual(47 * 7);
    expect(defaultWidth(c, 'comfortable')).toBeGreaterThan(defaultWidth(c, 'compact'));
    expect(defaultWidth({ ...c, type: { kind: 'string' } }, 'compact')).toBeLessThan(200);
  });
  it('keeps columns, widths and sort in one ui-state entry, and reads it back', () => {
    const known = new Set(['name', 'gateway', statusId('rx')]);
    const s = { cols: ['name', statusId('rx'), 'gateway'], widths: { gateway: 400, [statusId('rx')]: 90 }, sort: { id: statusId('rx'), desc: true } };
    const e = encodeColumns('/test/link', s);
    expect(e).toBe('/test/link=name,status:rx:90,gateway:400,^-status:rx');
    expect(decodeColumns(e, '/test/link', known)).toEqual(s);
    expect(decodeColumns(e, '/test/other', known)).toBeNull();
    expect(decodeColumns('/test/link=nope,name', '/test/link', known)).toEqual({ cols: ['name'], widths: {} });
    expect(putColumns(['/a=x', '/test/link=old'], '/test/link', s)).toEqual(['/a=x', e]);
  });
});

describe('rows that hold still', () => {
  it('keeps places while frozen, leaves a gone row in its place, and adds new rows at the end', () => {
    expect(stableOrder(['a', 'b', 'c'], ['c', 'a', 'b'], false).order).toEqual(['c', 'a', 'b']);
    const r = stableOrder(['a', 'b', 'c'], ['d', 'c', 'a'], true);
    expect(r.order).toEqual(['a', 'b', 'c', 'd']);
    expect([...r.gone]).toEqual(['b']);
  });
  it('knows a window wholly covered by one in front, and not one only partly covered (the control)', () => {
    const w = (id: number, x: number, y: number, ww: number, h: number, z: number, max = false, min = false) => ({ id, x, y, w: ww, h, z, max, min, kind: 'list', path: '/p', seq: id }) as Win;
    expect(covered(w(1, 10, 10, 100, 100, 1), [w(1, 10, 10, 100, 100, 1), w(2, 0, 0, 200, 200, 2)])).toBe(true);
    expect(covered(w(1, 10, 10, 100, 100, 1), [w(1, 10, 10, 100, 100, 1), w(2, 50, 0, 200, 200, 2)])).toBe(false);
    expect(covered(w(1, 10, 10, 100, 100, 3), [w(1, 10, 10, 100, 100, 3), w(2, 0, 0, 200, 200, 2)])).toBe(false);
    expect(covered(w(1, 10, 10, 100, 100, 1), [w(1, 10, 10, 100, 100, 1), w(2, 0, 0, 20, 20, 2, true)])).toBe(true);
    expect(covered(w(1, 10, 10, 100, 100, 1), [w(1, 10, 10, 100, 100, 1), w(2, 0, 0, 200, 200, 2, false, true)])).toBe(false);
  });
});

describe('row flags and published rows', () => {
  it('flags disabled, running, dynamic, managed and pending, in letters and words', () => {
    const l = { row: { id: 'r1', disabled: true }, pending: 'changed' as const, managed: ['mtu'] };
    expect(flagsOf(l, { running: true }).letters).toBe('DRMP');
    expect(flagsOf({ row: { id: 'x' }, pending: '' as const, owner: 'addon:vpn' }).letters).toBe('Y');
    expect(flagsOf({ row: { id: 'x' }, pending: '' as const }).letters).toBe('');
  });
  it('adds rows only the effective view has, as dynamic, and marks managed fields', () => {
    const lines = diffRows([{ id: 'a', name: 'a' }], [{ id: 'a', name: 'a' }]);
    const out = withEffective(lines, [
      { id: 'a', fields: { mtu: { value: 1400, provenance: 'managed:addon:vpn' }, name: { value: 'a', provenance: 'config' } } },
      { id: 'b', owner: 'addon:vpn', fields: { name: { value: 'b', provenance: 'dynamic:addon:vpn' }, mtu: { value: 1500, provenance: 'default' } } },
    ]);
    expect(out).toHaveLength(2);
    expect(out[0].managed).toEqual(['mtu']);
    expect(out[1]).toMatchObject({ owner: 'addon:vpn', row: { id: 'b', name: 'b' } });
    expect(out[1].row.mtu).toBeUndefined();
  });
  it('names a view row by its view key', () => {
    expect(selectorOf({ path: '/log', title: '', help: '', kind: 'collection', view: true, 'view-key': 'id', fields: null }, { id: '42' })).toBe('42');
    expect(selectorOf({ path: '/x', title: '', help: '', kind: 'collection', key: 'name', fields: [] }, { id: 'r1', name: 'office' })).toBe('office');
  });
});

describe('changes with read-only fields', () => {
  const o: ObjectMeta = { path: '/x', title: '', help: '', kind: 'collection', fields: [{ name: 'mtu', type: { kind: 'int' }, impact: 'live', help: 'h' }, { name: 'comment', type: { kind: 'string' }, impact: 'live', help: 'h' }] };
  it('never sends a managed field, and still sends the rest', () => {
    expect(changes(o, {}, { mtu: 1400, comment: 'x' }, false, (n) => n === 'mtu')).toEqual({ comment: 'x' });
  });
});

describe('traffic rates', () => {
  it('makes a rate of a counter of bytes, in bits a second, and skips a reset', () => {
    const st = [{ name: 'rx-byte', type: { kind: 'counter', unit: 'bytes' } }, { name: 'drops', type: { kind: 'counter', unit: 'count' } }];
    const s = trafficSeries(st, [
      { at: 0, values: { 'rx-byte': 0 } },
      { at: 1000, values: { 'rx-byte': 1000 } },
      { at: 2000, values: { 'rx-byte': 10 } },
      { at: 3000, values: { 'rx-byte': 1010 } },
    ]);
    expect(s).toHaveLength(1);
    expect(s[0].points).toEqual([8000, 8000]);
    expect(s[0].now).toBe('8.00 kbit/s');
  });
});

describe('where an action is offered', () => {
  const o = { path: '/routing/table', title: 'Tables', help: '', kind: 'collection', key: 'name', fields: [], actions: [{ name: 'show-routes', scope: 'row' }, { name: 'mrt-dump', scope: 'either' }, { name: 'clear', scope: 'object' }] } as unknown as ObjectMeta;
  it('offers an either action on a row and on the list, and the others in their own place only', () => {
    expect(actionsFor(o, 'row').map((a) => a.name)).toEqual(['show-routes', 'mrt-dump']);
    expect(actionsFor(o, 'object').map((a) => a.name)).toEqual(['mrt-dump', 'clear']);
  });
});

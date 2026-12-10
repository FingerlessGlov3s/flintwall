import { describe, expect, it } from 'vitest';
import { controlFor, optionWhy, pickSource } from './form';
import type { ObjectMeta } from './types';
import { pickOptions } from '../windows/Pickers';
import { checkDrawn, fieldBlock, renderForm } from '../reach/check';

// Names picked from a list, values a row rules out offered disabled with what they
// need (A-4500, A-4501). Each check has its control.

const nat: ObjectMeta = {
  path: '/firewall/nat',
  title: 'NAT',
  help: '',
  kind: 'ordered',
  fields: [
    { name: 'family', type: { kind: 'enum', values: ['both', 'ipv4', 'ipv6'] }, default: 'ipv4', impact: 'live', help: 'h', 'value-when': { both: [{ field: 'action', is: ['masquerade', 'no-nat'] }], ipv4: [{ field: 'action', 'is-not': ['nptv6'] }] } },
    { name: 'action', type: { kind: 'enum', values: ['source-nat', 'masquerade', 'nptv6', 'no-nat'] }, required: true, impact: 'live', help: 'h', 'value-when': { nptv6: [{ field: 'family', is: ['ipv6'] }], 'source-nat': [{ field: 'family', 'is-not': ['both'] }] } },
    { name: 'out-interface', type: { kind: 'string', pattern: '^!?[A-Za-z0-9][A-Za-z0-9._-]{0,14}$', suggest: { path: '/interface', field: 'name' } }, impact: 'live', help: 'h' },
    { name: 'protocol', type: { kind: 'list', elem: { kind: 'string', pattern: '^!?([a-z0-9-]{1,14})$', offer: ['tcp', 'udp', 'icmp'] } }, impact: 'live', help: 'h' },
    { name: 'pool', type: { kind: 'or', values: ['none'], elem: { kind: 'string', suggest: { path: '/ipv6/pool', field: 'name' } } }, impact: 'live', help: 'h' },
    { name: 'note', type: { kind: 'string' }, impact: 'live', help: 'h' },
  ],
};
const field = (n: string) => nat.fields!.find((f) => f.name === n)!;

describe('a value the row rules out', () => {
  it('nptv6 needs family ipv6: ruled out on the default ipv4 and on both, offered on ipv6 (the control)', () => {
    expect(optionWhy(field('action'), 'nptv6', {}, nat)).toBe('family ipv6');
    expect(optionWhy(field('action'), 'nptv6', { family: 'both' }, nat)).toBe('family ipv6');
    expect(optionWhy(field('action'), 'nptv6', { family: 'ipv6' }, nat)).toBeNull();
    // A value with no condition is never ruled out (the control).
    expect(optionWhy(field('action'), 'masquerade', { family: 'both' }, nat)).toBeNull();
  });
  it('an is-not condition, and both ways round: family both needs a masquerade or no-nat action', () => {
    expect(optionWhy(field('action'), 'source-nat', { family: 'both' }, nat)).toBe('family not both');
    expect(optionWhy(field('action'), 'source-nat', { family: 'ipv6' }, nat)).toBeNull();
    expect(optionWhy(field('family'), 'both', { action: 'source-nat' }, nat)).toBe('action masquerade or no-nat');
    expect(optionWhy(field('family'), 'both', { action: 'masquerade' }, nat)).toBeNull();
    expect(optionWhy(field('family'), 'ipv4', { action: 'nptv6' }, nat)).toBe('action not nptv6');
  });
  it('a condition on a required field not chosen yet holds nothing back', () => {
    expect(optionWhy(field('family'), 'both', {}, nat)).toBeNull();
  });
  it('the form draws a field with value conditions as its choice box (the reasons come from optionWhy, above)', () => {
    // The options are in a closed list, so the reasons are read from the function the form calls; the form
    // draws the field as a choice box either way.
    const html = renderForm(nat, { action: 'masquerade' });
    expect(fieldBlock(html, 'action')).toContain('data-control="select"');
  });
});

describe('names picked from a list', () => {
  it('a name of something else is a picker, a list of them a picker of many, an or with words a picker with the words', () => {
    expect(controlFor(field('out-interface').type)).toMatchObject({ kind: 'pick', src: { target: '/interface', field: 'name', negate: true } });
    expect(controlFor(field('protocol').type)).toMatchObject({ kind: 'picks', src: { words: ['tcp', 'udp', 'icmp'], negate: true } });
    expect(controlFor(field('pool').type)).toMatchObject({ kind: 'pick', src: { target: '/ipv6/pool', words: ['none'] } });
    // A word or a list of names (flow-offload-devices: auto, or interfaces) is a picker of many, with the word.
    expect(controlFor({ kind: 'or', values: ['auto'], elem: { kind: 'list', elem: { kind: 'string', suggest: { path: '/interface', field: 'name' } } } })).toMatchObject({ kind: 'picks', src: { words: ['auto'] } });
    // A plain string is still a box to type in (the control).
    expect(controlFor(field('note').type)).toMatchObject({ kind: 'text' });
    expect(pickSource(field('note').type)).toBeNull();
  });
  it('offers the names and words that match what is typed, and with ! the negated ones', () => {
    const src = controlFor(field('out-interface').type);
    if (src.kind !== 'pick') throw new Error('not a picker');
    const vals = (q: string) => pickOptions(['ether1', 'ether2', 'wan0'], new Set(), src.src, q, false).map((o) => o.value);
    expect(vals('')).toEqual(['ether1', 'ether2', 'wan0']);
    expect(vals('eth')).toEqual(['ether1', 'ether2']);
    expect(vals('!wan')).toEqual(['!wan0']);
    // A type with no ! takes no negated choices (the control).
    const plain = { ...src.src, negate: false };
    expect(pickOptions(['wan0'], new Set(), plain, '!wan', false).map((o) => o.value)).toEqual([]);
  });
  it('the reach policy holds a named field to a picker, and fails one drawn as a box (the control)', () => {
    for (const n of ['out-interface', 'protocol', 'pool']) {
      const html = renderForm(nat, {});
      expect(checkDrawn(field(n), fieldBlock(html, n)), n).toEqual([]);
    }
    const asText = renderForm({ ...nat, fields: nat.fields!.map((f) => (f.name === 'out-interface' ? { ...f, type: { kind: 'string' } } : f)) }, {});
    expect(checkDrawn(field('out-interface'), fieldBlock(asText, 'out-interface'))).toContain('it is drawn as text, the policy says pick');
  });
  it('draws the picker with the field id on a combobox', () => {
    const html = renderForm(nat, { protocol: ['tcp'] });
    expect(html).toMatch(/id="fw-reach-protocol"[^>]*role="combobox"|role="combobox"[^>]*id="fw-reach-protocol"/);
  });
});

import { defaultColumns } from './columns';
import { derivedStatus, emptyColumns } from '../windows/derived';
import { refTargetOf, namedTargetOf } from '../windows/RefCell';

const address: ObjectMeta = {
  path: '/ip/address',
  title: 'Addresses',
  help: '',
  kind: 'collection',
  fields: [
    { name: 'address', type: { kind: 'host' }, required: true, impact: 'flap', help: 'h' },
    { name: 'interface', type: { kind: 'string', suggest: { path: '/interface', field: 'name' } }, required: true, impact: 'flap', help: 'h' },
    { name: 'network', type: { kind: 'ip' }, impact: 'flap', help: 'h' },
    { name: 'label', type: { kind: 'string' }, impact: 'flap', help: 'h' },
    { name: 'broadcast', type: { kind: 'or', values: ['auto'], elem: { kind: 'ip' } }, default: 'auto', impact: 'flap', help: 'h' },
  ],
  status: [
    { name: 'present', type: { kind: 'bool' } },
    { name: 'effective-network', type: { kind: 'string' } },
  ],
};

describe('an address list shows the network each address covers', () => {
  it('the default columns show effective-network in place of the far end field, which is rarely set', () => {
    const cols = defaultColumns(address);
    expect(cols).toContain('status:effective-network');
    expect(cols).not.toContain('network');
    // The control: an object with no effective status keeps its field.
    expect(defaultColumns({ ...address, status: [{ name: 'present', type: { kind: 'bool' } }] })).toContain('network');
  });
  it('works the network out from the prefix, IPv4 and IPv6, and the far end where it is point-to-point', () => {
    expect(derivedStatus(address, 'effective-network', { address: '192.0.2.17/28' })).toBe('192.0.2.16/28');
    expect(derivedStatus(address, 'effective-network', { address: '2001:DB8:11:0::1/64' })).toBe('2001:db8:11::/64');
    expect(derivedStatus(address, 'effective-network', { address: '198.51.100.2' })).toBe('198.51.100.2/32');
    expect(derivedStatus(address, 'effective-network', { address: '192.0.2.1/32', network: '192.0.2.2' })).toBe('192.0.2.2');
    // No rule for another status field, or another object (the controls).
    expect(derivedStatus(address, 'present', { address: '192.0.2.1/28' })).toBeUndefined();
    expect(derivedStatus({ ...address, path: '/ip/other' }, 'effective-network', { address: '192.0.2.1/28' })).toBeUndefined();
  });
  it('leaves out a default field column no row has a value in, and keeps one any row has (the control)', () => {
    const rows = [{ address: '192.0.2.1/28', interface: 'e-trust' }, { address: '2001:db8::1/64', interface: 'e-trust', label: 'e-trust:a' }];
    expect([...emptyColumns(address, ['address', 'interface', 'network', 'label', 'broadcast', 'status:present'], rows)]).toEqual(['network']);
    expect([...emptyColumns(address, ['network'], [])]).toEqual([]);
  });
});

describe('references shown by name', () => {
  it('knows a reference by id in a ref, an or and a list, and a name of another object in a string and a list', () => {
    expect(refTargetOf({ kind: 'or', values: ['self', 'any'], elem: { kind: 'ref', ref: '/firewall/zone' } })).toBe('/firewall/zone');
    expect(refTargetOf({ kind: 'list', elem: { kind: 'ref', ref: '/x' } })).toBe('/x');
    expect(namedTargetOf({ kind: 'list', elem: { kind: 'string', suggest: { path: '/firewall/zone', field: 'name' } } })).toBe('/firewall/zone');
    // A plain value points at nothing (the control).
    expect(refTargetOf({ kind: 'string' })).toBeUndefined();
    expect(namedTargetOf({ kind: 'string' })).toBeUndefined();
  });
});

import { bySource, pairsOfRules, ruleFill, ruleMatches } from '../special/rules/rules';

describe('the rules window by from zone', () => {
  const byId = new Map([
    ['Z1', 'TRUST'],
    ['Z2', 'INTERNET'],
    ['Z3', 'DMZ'],
  ]);
  it('groups pairs by from zone in the order they come', () => {
    const g = bySource([
      { from: 'TRUST', to: 'INTERNET' },
      { from: 'DMZ', to: 'INTERNET' },
      { from: 'TRUST', to: 'DMZ' },
    ]);
    expect(g.map((x) => `${x.zone}:${x.pairs.map((p) => p.to).join(',')}`)).toEqual(['TRUST:INTERNET,DMZ', 'DMZ:INTERNET']);
  });
  it('a search finds a rule by name, zone or match, every word, and an empty search finds every rule', () => {
    const r = { id: 'r', name: 'web-out', from: 'Z3', to: 'Z2', protocol: ['tcp'], 'dst-port': ['443'] };
    expect(ruleMatches(r, 'web', byId)).toBe(true);
    expect(ruleMatches(r, 'dmz 443', byId)).toBe(true);
    expect(ruleMatches(r, '', byId)).toBe(true);
    expect(ruleMatches(r, 'trust', byId)).toBe(false);
    expect(ruleMatches(r, 'dmz 22', byId)).toBe(false);
  });
  it('a new rule is filled in from a pair, from a zone alone, and from nowhere with nothing (the control)', () => {
    const idOf = (z: string) => ({ TRUST: 'Z1', INTERNET: 'Z2' })[z];
    expect(ruleFill('TRUST', 'INTERNET', idOf)).toEqual({ from: 'Z1', to: 'Z2' });
    expect(ruleFill('TRUST', undefined, idOf)).toEqual({ from: 'Z1' });
    expect(ruleFill('self', 'any', idOf)).toEqual({ from: 'self', to: 'any' });
    expect(ruleFill(undefined, undefined, idOf)).toEqual({});
    // A zone whose id is not known is left for the user, never written as its name.
    expect(ruleFill('NEW', undefined, idOf)).toEqual({});
  });
  it('without the matrix, the pairs the rules name, a rule of both directions its reverse too', () => {
    const ps = pairsOfRules([{ id: 'a', from: 'Z1', to: 'Z2' }, { id: 'b', from: 'Z1', to: 'Z2' }, { id: 'c', from: 'Z3', to: 'self', 'both-directions': true }], byId);
    expect(ps.map((p) => `${p.from}>${p.to}`)).toEqual(['TRUST>INTERNET', 'DMZ>self', 'self>DMZ']);
  });
});

describe('an effective value the box has not said', () => {
  const rule: ObjectMeta = { path: '/firewall/rule', title: 'r', help: '', kind: 'ordered', fields: [{ name: 'family', type: { kind: 'enum', values: ['both', 'ipv4', 'ipv6'] }, default: 'both', impact: 'live', help: 'h' }], status: [{ name: 'effective-family', type: { kind: 'string' } }] };
  it('is the field as configured, or its default, until the box says it', () => {
    expect(derivedStatus(rule, 'effective-family', { family: 'ipv6' })).toBe('ipv6');
    expect(derivedStatus(rule, 'effective-family', {})).toBe('both');
    // A status field with no field of its name is not made up (the control).
    expect(derivedStatus(rule, 'effective-zone', {})).toBeUndefined();
  });
});

describe('a route list shows its gateways', () => {
  it('a list of addresses among the first fields is a default column, one further down is not (the control)', () => {
    const route: ObjectMeta = {
      path: '/ip/route',
      title: 'r',
      help: '',
      kind: 'collection',
      fields: [
        { name: 'dst-address', type: { kind: 'prefix' }, required: true, impact: 'live', help: 'h' },
        { name: 'gateway', type: { kind: 'list', elem: { kind: 'gateway' } }, impact: 'live', help: 'h' },
        { name: 'type', type: { kind: 'enum', values: ['unicast'] }, impact: 'live', help: 'h' },
        { name: 'distance', type: { kind: 'int' }, impact: 'live', help: 'h' },
        { name: 'more', type: { kind: 'list', elem: { kind: 'ip' } }, impact: 'live', help: 'h' },
      ],
    };
    const cols = defaultColumns(route);
    expect(cols).toContain('gateway');
    expect(cols).not.toContain('more');
  });
});

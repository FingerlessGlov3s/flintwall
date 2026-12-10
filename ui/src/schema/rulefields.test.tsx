import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { optionWhy, sections, shown, startsClosed } from './form';
import type { ObjectMeta } from './types';
import { FormView } from '../windows/Form';
import { pickOptions } from '../windows/Pickers';
import { pickSource } from './form';

// The rule fields round (A-4760, A-4768): a match the place a row compiles into can never see is not offered
// there, with why; and a Logging section starts closed on a stateful rule, with a one-line summary, and open
// when something in it is set or the rule is in a stateless pair. Each check has its control.

const rule: ObjectMeta = {
  path: '/firewall/rule',
  title: 'Firewall rules',
  help: '',
  kind: 'ordered',
  groups: ['General', 'Logging', 'Match'],
  collapsed: [{ group: 'Logging', 'open-when': [{ field: 'stateless', is: [true] }] }],
  fields: [
    { name: 'from', type: { kind: 'or', values: ['self', 'any'], elem: { kind: 'ref', ref: '/firewall/zone' } }, required: true, impact: 'live', help: 'h', group: 'General' },
    { name: 'to', type: { kind: 'or', values: ['self', 'any'], elem: { kind: 'ref', ref: '/firewall/zone' } }, required: true, impact: 'live', help: 'h', group: 'General' },
    { name: 'record-connections', type: { kind: 'enum', values: ['inherit', 'start', 'both', 'no'] }, default: 'inherit', impact: 'live', help: 'Record connections', group: 'Logging' },
    { name: 'log', type: { kind: 'bool' }, default: false, impact: 'live', help: 'h', group: 'Logging' },
    { name: 'src-mac-address', type: { kind: 'string' }, impact: 'live', help: 'h', group: 'Match', when: [{ field: 'from', 'is-not': ['self'] }] },
    {
      name: 'connection-nat-state',
      type: { kind: 'list', elem: { kind: 'enum', values: ['srcnat', 'dstnat'] } },
      impact: 'live',
      help: 'h',
      group: 'Match',
      'value-when': { srcnat: [{ field: 'to', 'is-not': ['self'] }] },
    },
  ],
};
const field = (n: string) => rule.fields!.find((f) => f.name === n)!;
const logging = () => sections(rule).find((s) => s.group === 'Logging')!;
const html = (values: Record<string, unknown>, advanced: Record<string, boolean> = {}) =>
  renderToStaticMarkup(<FormView o={rule} winId="t" stored={values} edited={{}} onEdit={() => {}} isNew={false} stateOf={() => ({})} advanced={advanced} onAdvanced={() => {}} />);

describe('a match that can never be true where the row compiles', () => {
  it('srcnat is not offered on a rule to self, with why; offered on a rule between zones (the control)', () => {
    expect(optionWhy(field('connection-nat-state'), 'srcnat', { from: 'z1', to: 'self' }, rule)).toBe('to not self');
    expect(optionWhy(field('connection-nat-state'), 'srcnat', { from: 'z1', to: 'z2' }, rule)).toBeNull();
    expect(optionWhy(field('connection-nat-state'), 'dstnat', { from: 'z1', to: 'self' }, rule)).toBeNull();
  });
  it('src-mac-address is hidden on a rule from self; shown between zones (the control), and always when it holds a value', () => {
    expect(shown(field('src-mac-address'), { from: 'self', to: 'z2' }, rule)).toBe(false);
    expect(shown(field('src-mac-address'), { from: 'z1', to: 'z2' }, rule)).toBe(true);
    expect(shown(field('src-mac-address'), { from: 'self', to: 'z2', 'src-mac-address': '02:00:5e:00:53:01' }, rule)).toBe(true);
  });
});

describe('a collapsed Logging section', () => {
  it('starts closed on a stateful rule with nothing set, with its summary and no fields', () => {
    expect(startsClosed(rule, logging(), { from: 'z1', to: 'z2', stateless: false })).toBe(true);
    const h = html({ from: 'z1', to: 'z2', stateless: false });
    expect(h).toMatch(/data-group="Logging" data-open="no"/);
    expect(h).toContain('all at their defaults');
    expect(h).not.toContain('data-field="log"');
  });
  it('opens when something in it is set, and the summary would say what', () => {
    expect(startsClosed(rule, logging(), { from: 'z1', to: 'z2', log: true })).toBe(false);
    expect(html({ from: 'z1', to: 'z2', log: true })).toContain('data-field="log"');
  });
  it('opens on a rule in a stateless pair (its status), and a user can open or close it', () => {
    expect(startsClosed(rule, logging(), { from: 'z1', to: 'z2', stateless: true })).toBe(false);
    expect(html({ from: 'z1', to: 'z2' }, { 'open:Logging': true })).toContain('data-field="record-connections"');
    expect(html({ from: 'z1', to: 'z2', log: true }, { 'open:Logging': false })).not.toContain('data-field="log"');
  });
  it('a group the schema does not mark stays open (the control)', () => {
    expect(html({ from: 'z1', to: 'z2' })).toMatch(/data-group="Match" data-open="yes"/);
  });
});

// The NAT form's ICMP types (A-4763): only what can start a connection is offered, and the IPv4-only names only on a
// row of that family, disabled with why on another; a name already chosen stays as it is.
describe('the NAT row offers only ICMP types that can start a connection', () => {
  const nat: ObjectMeta = {
    path: '/firewall/nat',
    title: 'NAT',
    help: '',
    kind: 'ordered',
    fields: [
      { name: 'family', type: { kind: 'enum', values: ['ipv4', 'ipv6', 'both'] }, default: 'ipv4', impact: 'live', help: 'h' },
      {
        name: 'icmp-type',
        type: { kind: 'list', elem: { kind: 'string', pattern: '^!?[a-z0-9:-]{1,38}$', offer: ['echo-request', 'info-request', 'timestamp-request', 'address-mask-request'] } },
        impact: 'live',
        help: 'h',
        'value-when': { 'timestamp-request': [{ field: 'family', is: ['ipv4'] }], 'info-request': [{ field: 'family', is: ['ipv4'] }], 'address-mask-request': [{ field: 'family', is: ['ipv4'] }] },
      },
    ],
  };
  const f = nat.fields![1];
  const src = pickSource(f.type.elem!)!;
  const offered = (family: string) => pickOptions([], new Set(), src, '', false, (w) => optionWhy(f, w, { family }, nat));
  it('offers no reply, error or ICMPv6 name, and nothing is offered that cannot start a connection', () => {
    const values = offered('ipv4').map((o) => o.value);
    for (const never of ['echo-reply', 'destination-unreachable', 'time-exceeded', 'nd-neighbor-solicit', 'packet-too-big']) expect(values).not.toContain(never);
    expect(values.sort()).toEqual(['address-mask-request', 'echo-request', 'info-request', 'timestamp-request']);
  });
  it('disables the IPv4-only names on an IPv6 row, with why, and keeps echo-request (the control)', () => {
    const o6 = offered('ipv6');
    expect(o6.find((o) => o.value === 'echo-request')!.disabled).toBe(false);
    for (const w of ['timestamp-request', 'info-request', 'address-mask-request']) expect(o6.find((o) => o.value === w)!.disabled).toBe(true);
    for (const o of offered('ipv4')) expect(o.disabled).toBe(false);
  });
});

import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { pickSource } from './form';
import { fwHidden } from './fwrule';
import { pickOptions } from '../windows/Pickers';
import type { FieldMeta, ObjectMeta } from './types';

// The rule form: an offered word that is easy to mistake for something else says what it is, and the
// removed either-port field is no longer special to the form. Each check has its control.

const protocol: FieldMeta = {
  name: 'protocol',
  type: {
    kind: 'list',
    elem: {
      kind: 'string',
      pattern: '^!?([a-z0-9-]{1,14})$',
      offer: ['tcp', 'udp', 'icmp', 'ipv6-icmp', 'ipv6'],
      'offer-help': { ipv6: 'IPv6 inside another IP packet (protocol 41). Not the IP family: that is family.', icmp: 'ICMP; ICMPv6 on an IPv6 rule.' },
    },
  },
  impact: 'live',
  help: 'h',
};

describe('an offered protocol says what it is', () => {
  const src = pickSource(protocol.type.elem!)!;
  const drawn = (query = '') => pickOptions([], new Set(), src, query, false).map((o) => ({ value: o.value, html: renderToStaticMarkup(<div>{o.label}</div>) }));
  it('the source carries the help by word', () => {
    expect(src.words).toEqual(['tcp', 'udp', 'icmp', 'ipv6-icmp', 'ipv6']);
    expect(src.help.ipv6).toContain('Not the IP family');
  });
  it('ipv6 shows its note and a title, tcp (no help given) shows neither', () => {
    const by = (v: string) => drawn().find((o) => o.value === v)!.html;
    expect(by('ipv6')).toContain('data-testid="pick-help"');
    expect(by('ipv6')).toContain('inside another IP packet');
    expect(by('ipv6')).toContain('title="IPv6 inside another IP packet (protocol 41). Not the IP family');
    expect(by('tcp')).not.toContain('pick-help');
    expect(by('tcp')).not.toContain('title=');
  });
  it('the words keep their order: tcp, udp, icmp, ipv6-icmp, then ipv6', () => {
    expect(drawn().map((o) => o.value)).toEqual(['tcp', 'udp', 'icmp', 'ipv6-icmp', 'ipv6']);
  });
  it('a type with no offer help has none (the control)', () => {
    const plain = pickSource({ kind: 'string', offer: ['tcp'] })!;
    expect(plain.help).toEqual({});
  });
});

describe('the removed port field is not special', () => {
  const rule: ObjectMeta = {
    path: '/firewall/rule',
    title: 'Rules',
    help: '',
    kind: 'ordered',
    fields: [
      { name: 'protocol', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
      { name: 'dst-service', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
      { name: 'src-port', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
      { name: 'port', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', help: 'h' },
    ],
  };
  it('src-port is hidden without a protocol with ports, and a field called port is never hidden by the rule', () => {
    expect(fwHidden(rule, rule.fields![2], {})).toBe(true);
    expect(fwHidden(rule, rule.fields![3], {})).toBe(false);
  });
});

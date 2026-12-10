import { describe, expect, it } from 'vitest';
import { fixture, officeRanges } from './fixture';
import { addTerm, complete, killArgs, matches, parseQuery, problemsOf, pushdown, wildcard, type SearchContext } from './search';

// One test per operator against the fixture (fixture.ts). Each expected list was worked out by hand from the
// fixture's rows and the syntax's rules, independently of the matcher: it is the policy the code is checked
// against. Every negated case has its positive control beside it.

const ev = fixture();
const names = Object.keys(ev);
const ctx: SearchContext = { alias: (n) => (n === 'office' ? officeRanges : null) };
const hits = (q: string) => names.filter((n) => matches(parseQuery(q), ev[n], ctx));

describe('the parsers feed the search', () => {
  it('reads each source into the one shape', () => {
    expect(ev.L3).toMatchObject({ action: 'reject', rule: 'block scan', from: 'INTERNET', to: 'DMZ', src: '2001:db8:5::7', sport: 61000, dst: '2001:db8:100::80', dport: 22, ttl: 58 });
    expect(ev.L3.nat).toBeUndefined();
    expect(ev.C1).toMatchObject({ nat: 'source', xsrc: '203.0.113.1', xsport: 40001, xdst: undefined, bytes: 12001000 });
    expect(ev.C2).toMatchObject({ nat: 'destination', xdst: '2001:db8:100::80', xdport: 8443, srcCountry: 'GB' });
    expect(ev.H1).toMatchObject({ src: '2001:db8:1::10', sport: 41000, dst: '2001:db8:ffff::20', dport: 443, xsrc: '2001:db8:ffff::1', action: 'accept', commit: 124 });
    expect(ev.H2).toMatchObject({ action: 'drop', count: 3, to: 'self' });
    expect(ev.L1.service).toBe('https');
    expect(ev.L4.service).toBe('dns');
  });
});

describe('each operator', () => {
  const cases: [string, string[]][] = [
    // src: an address, a prefix, a non-canonical IPv6 address, an endpoint, a wildcard, and negated
    ['src:192.0.2.10', ['L1', 'C1']],
    ['src:192.0.2.0/24', ['L1', 'L2', 'L4', 'C1', 'H3']],
    ['src:2001:db8:5::/48', ['L3', 'C2']],
    ['src:2001:0db8:0005:0000::7', ['L3', 'C2']],
    ['src:[2001:db8:5::7]:61000', ['L3']],
    ['src:192.0.2.1*', ['L1', 'L4', 'C1']],
    ['-src:192.0.2.0/24', ['L3', 'C2', 'C3', 'H1', 'H2']],
    // dst: before destination NAT only
    ['dst:198.51.100.20', ['L1', 'C1']],
    ['dst:2001:db8:100::80', ['L3']],
    ['!dst:198.51.100.20', ['L2', 'L3', 'L4', 'C2', 'C3', 'H1', 'H2', 'H3']],
    // port: either side, ranges, lists
    ['port:443', ['L1', 'L2', 'C1', 'C2', 'H1']],
    ['port:22', ['L3', 'H2']],
    ['port:5000-6000', ['L4', 'H2']],
    ['port:53,5353', ['L4', 'C3']],
    ['-port:443', ['L3', 'L4', 'C3', 'H2', 'H3']],
    // service: by name, wildcards
    ['service:https', ['L1', 'L2', 'C1', 'C2', 'H1']],
    ['service:d*', ['L4', 'C3']],
    ['-service:https', ['L3', 'L4', 'C3', 'H2', 'H3']],
    // zone: a pair, one side, either side, case
    ['zone:TRUST>INTERNET', ['L1', 'C1', 'C3', 'H1']],
    ['zone:*>DMZ', ['L3', 'C2']],
    ['zone:INTERNET', ['L1', 'L2', 'L3', 'C1', 'C2', 'C3', 'H1', 'H2', 'H3']],
    ['zone:iot>*', ['L4']],
    ['-zone:INTERNET', ['L4']],
    // rule: names, quoted, wildcards
    ['rule:web-out', ['L2', 'C1', 'H1', 'H3']],
    ['rule:"block scan"', ['L3']],
    ['rule:default*', ['L1', 'H2']],
    ['-rule:web-out', ['L1', 'L3', 'L4', 'C2', 'C3', 'H2']],
    // action: the three, and a synonym
    ['action:drop', ['L1', 'L4', 'H2']],
    ['action:deny', ['L1', 'L4', 'H2']],
    ['action:reject', ['L3']],
    ['action:accept', ['L2', 'C1', 'C2', 'C3', 'H1', 'H3']],
    ['-action:accept', ['L1', 'L3', 'L4', 'H2']],
    // interface: either side, a pair, a wildcard
    ['interface:wan0', ['L1', 'L2', 'L3', 'C1', 'C2', 'C3', 'H1', 'H2', 'H3']],
    ['interface:vlan10>wan0', ['L1', 'C1', 'C3', 'H1']],
    ['interface:vlan3?', ['L4']],
    ['-interface:wan0', ['L4']],
    // country: either side; the log records none, so its lines match no country and every negation
    ['country:GB', ['C1', 'C2']],
    ['country:fr', ['C3', 'H2']],
    ['-country:GB', ['L1', 'L2', 'L3', 'L4', 'C3', 'H1', 'H2', 'H3']],
    // as: a number with or without AS, a wildcard
    ['as:64500', ['C1', 'H1']],
    ['as:AS6450?', ['C1', 'C2', 'C3', 'H1', 'H2', 'H3']],
    ['-as:64500', ['L1', 'L2', 'L3', 'L4', 'C2', 'C3', 'H2', 'H3']],
    // nat: the kinds, and a NAT rule's name; the log records no NAT
    ['nat:source', ['C1', 'H1', 'H3']],
    ['nat:destination', ['C2']],
    ['nat:none', ['C3', 'H2']],
    ['nat:yes', ['C1', 'C2', 'H1', 'H3']],
    ['nat:wan-masq', ['H1', 'H3']],
    ['-nat:yes', ['L1', 'L2', 'L3', 'L4', 'C3', 'H2']],
    // alias: either address in the alias's ranges, both families; one not known matches nothing
    ['alias:office', ['L1', 'L4', 'C1', 'C3', 'H1']],
    ['alias:not-loaded', []],
    ['-alias:office', ['L2', 'L3', 'C2', 'H2', 'H3']],
    // free text, and terms together
    ['wan-masq', ['H1', 'H3']],
    ['198.51.100', ['L1', 'C1', 'H2', 'H3']],
    ['zone:TRUST>INTERNET action:accept', ['C1', 'C3', 'H1']],
    ['rule:web-out -nat:source', ['L2']],
    ['', names],
  ];
  for (const [q, want] of cases) it(q || '(empty)', () => expect(hits(q)).toEqual(want));
});

describe('the syntax', () => {
  it('counts NAT both ways under source and destination', () => {
    // A record translated both ways, written out here: nat:source and nat:destination each find it, nat:none not.
    const both = { ...ev.H1, nat: 'both' };
    expect(['nat:source', 'nat:destination', 'nat:both', 'nat:yes', 'nat:none'].map((q) => matches(parseQuery(q), both))).toEqual([true, true, true, true, false]);
  });

  it('reads negation, quotes, lists, and an IPv6 address that is no key', () => {
    const t = parseQuery('-rule:"a b",c !src:2001:db8::1 2001:db8::9 zone:A>B');
    expect(t.map((x) => [x.key, x.neg, x.values])).toEqual([
      ['rule', true, ['a b', 'c']],
      ['src', true, ['2001:db8::1']],
      ['', false, ['2001:db8::9']],
      ['zone', false, ['A>B']],
    ]);
  });

  it('matches wildcards whole and literally otherwise', () => {
    expect(wildcard('a.b*').test('a.bcd')).toBe(true);
    expect(wildcard('a.b*').test('axbcd')).toBe(false);
    expect(wildcard('w?b').test('web')).toBe(true);
    expect(wildcard('w?b').test('webs')).toBe(false);
  });

  it('adds include and exclude terms, the one replacing the other', () => {
    expect(addTerm('', 'src', '2001:db8::1', false)).toBe('src:2001:db8::1');
    expect(addTerm('src:2001:db8::1', 'src', '2001:db8::1', false)).toBe('src:2001:db8::1');
    expect(addTerm('action:drop src:192.0.2.10', 'src', '192.0.2.10', true)).toBe('action:drop -src:192.0.2.10');
    expect(addTerm('rule:x', 'rule', 'block scan', false)).toBe('rule:x rule:"block scan"');
  });

  it('says what a query asks that cannot be', () => {
    const p = problemsOf(parseQuery('src:not-an-address port:http action:maybe nat:both'), 'log');
    expect(p.map((x) => x.why)).toEqual(['bad-address', 'bad-port', 'bad-action', 'not-recorded']);
    // the control: the same query of good values says nothing on a source that records NAT
    expect(problemsOf(parseQuery('src:192.0.2.0/24 port:80 action:drop nat:both'), 'conn')).toEqual([]);
  });

  it('hands the core only what its filters mean exactly', () => {
    const names = { zones: new Set(['TRUST', 'A', 'B']), rules: new Set(['web-out']) };
    expect(pushdown(parseQuery('src:192.0.2.0/24 zone:TRUST>* rule:web-out'), 'conn', names)).toEqual({ 'src-address': '192.0.2.0/24', 'from-zone': 'TRUST' });
    expect(pushdown(parseQuery('-src:192.0.2.10 src:192.0.2.1* dst:2001:db8::1,2001:db8::2'), 'conn', names)).toEqual({});
    expect(pushdown(parseQuery('dst:2001:db8::1 zone:A>B'), 'history', names)).toEqual({ dst: '2001:db8::1', 'from-zone': 'A', 'to-zone': 'B' });
    expect(pushdown(parseQuery('rule:web-out'), 'log', names)).toEqual({ object: 'web-out' });
    // a name written in another case, or not the box's, stays with the search: the core compares exactly
    expect(pushdown(parseQuery('zone:trust>* rule:WEB-OUT'), 'conn', names)).toEqual({});
    expect(pushdown(parseQuery('rule:WEB-OUT'), 'log', names)).toEqual({});
  });

  it('kills by the core only what the search says exactly, and never more', () => {
    expect(killArgs(parseQuery('src:[2001:db8:5::7]:50000 zone:INTERNET>DMZ nat:destination action:accept'))).toEqual({
      'src-address': '2001:db8:5::7',
      'src-port': 50000,
      'from-zone': 'INTERNET',
      'to-zone': 'DMZ',
      dstnat: true,
    });
    for (const q of ['', 'src:192.0.2.1*', 'zone:TR*>INTERNET', '-src:192.0.2.10', 'port:443', 'country:GB', 'zone:TRUST', 'https', 'action:drop', 'src:a,b']) expect(killArgs(parseQuery(q)), q).toBeNull();
  });

  it('gives kill its arguments typed, as the core takes them: ports as numbers, NAT as yes or no', () => {
    // The core refuses a port written as text ("must be a whole number"); these are the action's declared types.
    const a = killArgs(parseQuery('dst:192.0.2.80:80 src:[2001:db8::7]:443 nat:none'))!;
    expect(a).toEqual({ 'dst-address': '192.0.2.80', 'dst-port': 80, 'src-address': '2001:db8::7', 'src-port': 443, srcnat: false, dstnat: false });
    for (const k of ['dst-port', 'src-port']) expect(typeof a[k], k).toBe('number');
    for (const k of ['srcnat', 'dstnat']) expect(typeof a[k], k).toBe('boolean');
  });

  it('completes keys and then values', () => {
    expect(complete('ru', 2, {}).options).toEqual(['rule:']);
    expect(complete('-z', 2, {}).options).toEqual(['-zone:']);
    expect(complete('zone:TR', 7, { zone: ['TRUST', 'DMZ', 'TRANSIT'] }).options).toEqual(['zone:TRUST', 'zone:TRANSIT']);
    expect(complete('action:', 7, {}).options).toEqual(['action:accept', 'action:drop', 'action:reject']);
    expect(complete('port:80,4', 9, { port: ['443', '8443'] }).options).toEqual(['port:80,443']);
    expect(complete('rule:', 5, { rule: ['block scan'] }).options).toEqual(['rule:"block scan"']);
  });
});

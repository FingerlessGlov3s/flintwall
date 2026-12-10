import { describe, expect, it } from 'vitest';
import { dropMove, inPair, sharedWith, matchSummary, sectionRows, shownPairs, splitPair, stepMove, type ChainRow, type RuleRow } from './rules';
import { rulesTitle } from './title';
import { axes } from './MatrixWindow';

const byId = new Map([
  ['z1', 'TRUST'],
  ['z2', 'INTERNET'],
  ['z3', 'DMZ'],
]);

describe('inPair', () => {
  const r: RuleRow = { id: 'r1', from: 'z1', to: 'z2' };
  it('places a compiled rule by its pairs, which are the kernel\'s', () => {
    expect(inPair(r, { pairs: ['DMZ>INTERNET'] }, 'DMZ', 'INTERNET', byId)).toBe(true);
    // Its from and to say TRUST>INTERNET, but the compiled table did not put it there: not shown there.
    expect(inPair(r, { pairs: ['DMZ>INTERNET'] }, 'TRUST', 'INTERNET', byId)).toBe(false);
  });
  it('places a pending rule by its zones, any matching every zone but the box', () => {
    expect(inPair(r, undefined, 'TRUST', 'INTERNET', byId)).toBe(true);
    expect(inPair(r, undefined, 'INTERNET', 'TRUST', byId)).toBe(false);
    const any: RuleRow = { id: 'r2', from: 'any', to: 'z2' };
    expect(inPair(any, undefined, 'DMZ', 'INTERNET', byId)).toBe(true);
    expect(inPair({ id: 'r3', from: 'z1', to: 'any' }, undefined, 'TRUST', 'self', byId)).toBe(false);
    expect(inPair({ id: 'r4', from: 'z1', to: 'self' }, undefined, 'TRUST', 'self', byId)).toBe(true);
  });
  it('places a both-directions rule in the reverse pair too', () => {
    expect(inPair({ ...r, 'both-directions': true }, undefined, 'INTERNET', 'TRUST', byId)).toBe(true);
  });
});

describe('shownPairs', () => {
  const ps = [
    { from: 'A', to: 'B', explicit: true, 'rule-count': 0 },
    { from: 'B', to: 'A', explicit: false, 'rule-count': 2 },
    { from: 'A', to: 'A', explicit: false, 'rule-count': 0 },
  ];
  it('shows pairs with a policy row or a rule, every pair when asked, and one when filtered', () => {
    expect(shownPairs(ps, false).map((p) => `${p.from}>${p.to}`)).toEqual(['A>B', 'B>A']);
    expect(shownPairs(ps, true)).toHaveLength(3);
    expect(shownPairs(ps, false, 'A>A').map((p) => `${p.from}>${p.to}`)).toEqual(['A>A']);
  });
});

const chain: ChainRow[] = [
  { tag: 'implicit:pair', text: 'counter name "p_A.B.in"', kind: 'implicit', counter: 'p_A.B.in', packets: 9 },
  { tag: 'implicit:established', text: 'ct state established accept', kind: 'implicit', counter: 'p_A.B.established', packets: 5 },
  { tag: 'rule:r1:match', text: 'ip daddr 192.0.2.0/24 goto rl_r1', kind: 'rule', rule: 'r1', part: 'match' },
  { tag: 'rule:r2', text: 'ip6 daddr 2001:db8::/32 drop', kind: 'rule', rule: 'r2' },
  { tag: 'rule:x9', text: 'from an addon', kind: 'rule', rule: 'x9' },
  { tag: 'implicit:default-record', text: 'log', kind: 'implicit' },
  { tag: 'implicit:default', text: 'counter name "p_A.B.default" drop', kind: 'implicit', counter: 'p_A.B.default', packets: 3 },
];

describe('sectionRows', () => {
  const rules: RuleRow[] = [{ id: 'r1' }, { id: 'r2' }, { id: 'r3', disabled: true }];
  it('draws the implicit rows above, the rules in the list\'s order, what only the chain has, the rows below, then the default', () => {
    const rows = sectionRows(rules, chain, 'drop');
    expect(rows.map((r) => (r.kind === 'implicit' ? `i:${r.row.tag}:${r.at}` : r.kind === 'rule' ? `r:${r.rule.id}:${r.compiled}` : r.kind === 'compiled-only' ? `c:${r.id}` : `d:${r.verdict}:${r.packets}`))).toEqual([
      'i:implicit:pair:head',
      'i:implicit:established:head',
      'r:r1:true',
      'r:r2:true',
      'r:r3:false',
      'c:x9',
      'i:implicit:default-record:tail',
      'd:drop:3',
    ]);
  });
  it('without the chain, the rules and the default, and nothing said of being compiled', () => {
    expect(sectionRows(rules, null, 'deny (no row)').map((r) => r.kind)).toEqual(['rule', 'rule', 'rule', 'default']);
    expect((sectionRows(rules, null, 'x')[0] as { compiled: boolean | null }).compiled).toBeNull();
  });
  it('with a chain of no rules, the implicit rows and the default at the end', () => {
    const rows = sectionRows([], [chain[0], chain[6], chain[1]], 'drop');
    expect(rows.map((r) => r.kind)).toEqual(['implicit', 'implicit', 'default']);
    expect(rows[2]).toMatchObject({ kind: 'default', packets: 3 });
  });
});

describe('moves', () => {
  const order = ['a', 'b', 'c', 'd'];
  it('drags down to land after the target, and up to land before it', () => {
    expect(dropMove(order, 'a', 'c')).toEqual({ id: 'a', after: 'c' });
    expect(dropMove(order, 'd', 'b')).toEqual({ id: 'd', before: 'b' });
  });
  it('does nothing on itself or a rule not in the pair', () => {
    expect(dropMove(order, 'b', 'b')).toBeNull();
    expect(dropMove(order, 'b', 'z')).toBeNull();
  });
  it('steps with the keyboard, and not past either end', () => {
    expect(stepMove(order, 'c', -1)).toEqual({ id: 'c', before: 'b' });
    expect(stepMove(order, 'b', 1)).toEqual({ id: 'b', after: 'c' });
    expect(stepMove(order, 'a', -1)).toBeNull();
    expect(stepMove(order, 'd', 1)).toBeNull();
  });
});

describe('the rest', () => {
  it('splits a pair, and refuses half of one', () => {
    expect(splitPair('TRUST>INTERNET')).toEqual({ from: 'TRUST', to: 'INTERNET' });
    expect(splitPair('TRUST>')).toBeNull();
    expect(splitPair('>X')).toBeNull();
  });
  it('titles a pair opened alone, and the whole list otherwise', () => {
    expect(rulesTitle(JSON.stringify({ pair: 'A>B', only: true }))).toBe('Firewall rules: A > B');
    expect(rulesTitle(JSON.stringify({ pair: 'A>B' }))).toBe('Firewall rules');
    expect(rulesTitle('not json')).toBe('Firewall rules');
  });
  it('summarises a rule\'s matches of both families', () => {
    expect(matchSummary({ id: 'x', family: 'both', protocol: ['tcp'], 'dst-address': ['192.0.2.0/24', '2001:db8::/32'], 'dst-port': ['443'] })).toBe('tcp dst 192.0.2.0/24,2001:db8::/32 dport 443');
  });
  it('lays the matrix out by the zones it names, self last', () => {
    expect(axes([{ from: 'B', to: 'A' }, { from: 'B', to: 'self' }, { from: 'self', to: 'C' }])).toEqual(['B', 'A', 'C', 'self']);
  });
});

describe('sharedWith', () => {
  it('maps each later row of a counter to the first, and leaves rows with a counter of their own alone (the control)', () => {
    const rows: ChainRow[] = [
      { tag: 'implicit:established', text: 'original', kind: 'implicit', counter: 'p_A.B.established', packets: 945 },
      { tag: 'implicit:established', text: 'reply', kind: 'implicit', counter: 'p_A.B.established', packets: 945 },
      { tag: 'implicit:invalid-drop', text: 'x', kind: 'implicit', counter: 'p_A.B.invalid', packets: 1 },
      { tag: 'implicit:icmp-errors', text: 'v4', kind: 'implicit', counter: 'p_A.B.icmp-errors', packets: 4 },
      { tag: 'implicit:icmp-errors', text: 'v6', kind: 'implicit', counter: 'p_A.B.icmp-errors', packets: 4 },
      { tag: 'implicit:record-zones', text: 'y', kind: 'implicit' },
    ];
    const m = sharedWith(rows);
    expect(m.size).toBe(2);
    expect(m.get(rows[1])).toBe(rows[0]);
    expect(m.get(rows[4])).toBe(rows[3]);
    expect(m.has(rows[0]) || m.has(rows[2]) || m.has(rows[5])).toBe(false);
  });
});

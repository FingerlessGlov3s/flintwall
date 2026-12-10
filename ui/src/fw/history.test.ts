import { describe, expect, it } from 'vitest';
import { mergeHistory } from './data';
import { fromHistory } from './model';
import { matches, parseQuery, problemsOf, pushdown } from './search';
import { collapseRepeats } from './shape';

// The History's rows on the page (A-4721): the core merges the two sources; the page reads its rows, filters them by
// kind, folds a pushed end into its start, and collapses identical denied attempts. Expected values are worked out
// from the rows below by hand. IPv4 and IPv6 rows of each kind.

const t0 = Date.parse('2026-12-02T10:00:00Z');
const at = (s: number) => new Date(t0 + s * 1000).toISOString();
const row = (id: string, s: number, kind: string, extra: Record<string, unknown> = {}) =>
  fromHistory({ id, time: at(s), kind, decision: kind === 'connection' ? 'allowed' : kind === 'denied' ? 'denied' : 'allowed', action: kind === 'denied' ? 'drop' : 'accept', protocol: 'tcp', 'from-zone': 'LAN', 'to-zone': 'WAN', rule: 'r', src: '192.0.2.10:1000', dst: '198.51.100.1:443', ...extra });

const rows = {
  open4: row('c1', 1, 'connection', { state: 'open', age: 259200, 'connection-id': '11', logged: true, 'log-lines': 2, 'log-prefix': 'fw:LAN>WAN:r', 'log-text': 'action=accept rule=r' }),
  ended6: row('c2', 2, 'connection', { state: 'ended', duration: 60, 'orig-bytes': 10, 'reply-bytes': 90, src: '[2001:db8::10]:1000', dst: '[2001:db8:ff::1]:443' }),
  denied6: row('p3', 3, 'denied', { src: '[2001:db8:bad::1]:6000', dst: '[2001:db8::10]:23' }),
  packet4: row('p4', 4, 'packet', { decision: 'denied', action: 'drop', rule: 'invalid-drop' }),
};

describe('a History row', () => {
  it('reads what the core merged', () => {
    expect(rows.open4).toMatchObject({ key: 'c1', kind: 'connection', decision: 'allowed', state: 'open', age: 259200, logged: true, logLines: 2, logPrefix: 'fw:LAN>WAN:r' });
    expect(rows.ended6).toMatchObject({ key: 'c2', state: 'ended', duration: 60, bytes: 100, src: '2001:db8::10', sport: 1000 });
    expect(rows.denied6).toMatchObject({ key: 'p3', kind: 'denied', decision: 'denied', action: 'drop' });
    // Control: a row with no log line says nothing about one.
    expect(rows.ended6.logged).toBe(false);
    expect(rows.ended6.logPrefix).toBeUndefined();
  });
  it('is filtered by kind, and the core is asked for the same', () => {
    const all = Object.values(rows);
    const keys = (q: string) => all.filter((e) => matches(parseQuery(q), e)).map((e) => e.key);
    expect(keys('kind:allowed')).toEqual(['c1', 'c2']);
    expect(keys('kind:open')).toEqual(['c1']);
    expect(keys('kind:denied')).toEqual(['p3']);
    expect(keys('kind:packet')).toEqual(['p4']);
    expect(keys('kind:denied,packet')).toEqual(['p3', 'p4']);
    expect(keys('-kind:packet')).toEqual(['c1', 'c2', 'p3']);
    expect(pushdown(parseQuery('kind:denied,packet'), 'history')).toEqual({ kind: 'denied,packet' });
    expect(pushdown(parseQuery('-kind:packet'), 'history')).toEqual({});
    expect(problemsOf(parseQuery('kind:blocked'), 'history').map((p) => p.why)).toEqual(['bad-kind']);
    expect(problemsOf(parseQuery('kind:open'), 'history')).toEqual([]);
  });
});

describe('the live tail on the page', () => {
  it('replaces a row sent again and folds an end into its start', () => {
    const start = row('c9', 10, 'connection', { state: 'open', 'connection-id': '99' });
    let list = mergeHistory([start], Object.values(rows));
    expect(list.map((e) => e.key)).toEqual(['c9', 'p4', 'p3', 'c2', 'c1']);
    // The same id again (now logged): one row, the newer.
    list = mergeHistory([row('c9', 10, 'connection', { state: 'open', 'connection-id': '99', logged: true })], list);
    expect(list.filter((e) => e.key === 'c9')).toHaveLength(1);
    expect(list.find((e) => e.key === 'c9')!.logged).toBe(true);
    // Its end: folded into it, not a row.
    list = mergeHistory([fromHistory({ id: 'c12', time: at(10), kind: 'end', 'connection-id': '99', ended: at(70), duration: 60, 'orig-bytes': 5, 'reply-bytes': 7 })], list);
    const c9 = list.find((e) => e.key === 'c9')!;
    expect(list.map((e) => e.key)).not.toContain('c12');
    expect(c9).toMatchObject({ state: 'ended', duration: 60, bytes: 12 });
    // Control: an end whose start is not held changes nothing.
    const before = list.length;
    list = mergeHistory([fromHistory({ id: 'c13', time: at(500), kind: 'end', 'connection-id': '1234', duration: 1 })], list);
    expect(list.length).toBe(before);
  });
  it('collapses identical denied attempts and not an allowed and a denied one', () => {
    const d = (id: string, s: number) => row(id, s, 'denied', { src: '[2001:db8:bad::1]:6000', dst: '[2001:db8::10]:23' });
    const shown = collapseRepeats([d('p10', 30), d('p11', 31), d('p12', 32), row('c13', 33, 'connection', { src: '[2001:db8:bad::1]:6000', dst: '[2001:db8::10]:23' })], true);
    expect(shown.map((s) => s.repeats)).toEqual([3, 1]);
  });
});

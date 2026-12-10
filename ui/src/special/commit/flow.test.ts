import { describe, expect, it } from 'vitest';
import { ackCodes, allAcked, askedAfter, autoMessage, byObject, bySubsystem, decide, disruptive, impactLines, impactRank, outcome, standingWarnings, type Report } from './flow';

// The commit flow's rules (06-webui.md, Commit flow): straight through only when nothing disturbs and nothing warns;
// review otherwise, saying why. Each refusal has its control beside it: the same report without the one thing.

const clean: Report = {
  status: 'ok',
  rows: [{ path: '/firewall/alias-list', id: 'r1', name: 'office', op: 'update', fields: [{ name: 'comment', old: 'a', new: 'b', impact: 'live' }], impact: 'live' }],
  plan: [{ subsystem: 'firewall', kind: 'update', object: 'set l_office_v4', impact: 'live' }],
  impact: { max: 'live', count: { live: 1 } },
};

describe('decide', () => {
  it('commits straight through a clean, live change (the control for every case below)', () => {
    expect(decide(clean)).toEqual({ kind: 'direct' });
  });
  it('says nothing to do for no change', () => {
    expect(decide({ ...clean, status: 'no-change' })).toEqual({ kind: 'nothing' });
  });
  it('reviews a disruptive change: a flap in the plan', () => {
    const r = { ...clean, impact: { max: 'flap' }, plan: [{ subsystem: 'iface', kind: 'flap', object: 'ether3', impact: 'flap' }] };
    expect(decide(r)).toEqual({ kind: 'review', why: ['disruptive'] });
  });
  it('reviews a row whose own impact is above live, though the summary says live', () => {
    expect(decide({ ...clean, rows: [{ ...clean.rows![0], impact: 'peer' }] })).toEqual({ kind: 'review', why: ['disruptive'] });
  });
  it('reviews an op that destroys something, though its impact is live', () => {
    expect(decide({ ...clean, plan: [{ ...clean.plan![0], destroys: [{ subsystem: 'routing', object: 'route 2001:db8::/48' }] }] }).kind).toBe('review');
  });
  it('reviews warnings, and an unknown impact class as the worst', () => {
    expect(decide({ ...clean, status: 'needs-ack', problems: [{ severity: 'warning', code: 'W-FW-1', message: 'x' }] })).toEqual({ kind: 'review', why: ['warnings'] });
    expect(decide({ ...clean, impact: { max: 'galactic' } }).kind).toBe('review');
    expect(impactRank('galactic')).toBeGreaterThan(impactRank('recreate'));
    expect(impactRank('live')).toBe(0);
  });
  it('reviews errors and a status it does not know, never committing blind', () => {
    expect(decide({ ...clean, status: 'rejected', problems: [{ severity: 'error', code: 'E-X', message: 'bad' }] })).toEqual({ kind: 'review', why: ['errors'] });
    expect(decide({ ...clean, status: 'something-new' })).toEqual({ kind: 'review', why: ['errors'] });
  });
  it('names a needed confirm and the current password apart from other errors', () => {
    const r = { ...clean, status: 'refused', problems: [{ severity: 'error', code: 'E-CONFIRM-1', message: 'needs confirm' }] };
    expect(decide(r)).toEqual({ kind: 'review', why: ['confirm', 'refused'] });
    const p = { ...clean, status: 'rejected', problems: [{ severity: 'error', code: 'E-USER-8', rule: 'current-password', message: 'give your password' }] };
    expect((decide(p) as { why: string[] }).why).toContain('password');
    expect((decide(p) as { why: string[] }).why).not.toContain('errors');
  });
  it('reviews conflicts', () => {
    expect(decide({ ...clean, conflicts: [{ path: '/x', id: '1', field: 'mtu', reason: 'both' }] })).toEqual({ kind: 'review', why: ['conflicts'] });
  });
  it('is not disruptive for a live plan (control)', () => {
    expect(disruptive(clean)).toBe(false);
  });
});

describe('acknowledgements', () => {
  it('asks only for a new warning when a standing one of the same code is in the report (A-5439)', () => {
    const both: Report = { ...clean, status: 'needs-ack', problems: [{ severity: 'warning', code: 'W-FW-73', id: 'r1', standing: true }, { severity: 'warning', code: 'W-DHCP-11', id: 'c1', standing: true }, { severity: 'warning', code: 'W-FW-73', id: 'r2' }] };
    expect(ackCodes(both)).toEqual(['W-FW-73']);
    expect(askedAfter([], both).map((p) => p.id)).toEqual(['r2']);
    expect(standingWarnings(both).map((p) => p.id)).toEqual(['r1', 'c1']);
    // Control: the same warnings with none standing are all asked for.
    const fresh: Report = { ...both, problems: (both.problems ?? []).map((p) => ({ ...p, standing: false })) };
    expect(ackCodes(fresh)).toEqual(['W-FW-73', 'W-DHCP-11']);
    expect(standingWarnings(fresh)).toEqual([]);
  });
  const r: Report = { ...clean, status: 'needs-ack', problems: [{ severity: 'warning', code: 'W-FW-38' }, { severity: 'warning', code: 'W-FW-38' }, { severity: 'warning', code: 'W-FW-2' }, { severity: 'error', code: 'E-1' }] };
  it('lists each warning code once, in order, and no error', () => {
    expect(ackCodes(r)).toEqual(['W-FW-38', 'W-FW-2']);
  });
  it('is acknowledged only when every code is', () => {
    expect(allAcked(ackCodes(r), new Set(['W-FW-38']))).toBe(false);
    expect(allAcked(ackCodes(r), new Set(['W-FW-38', 'W-FW-2']))).toBe(true);
    expect(allAcked(ackCodes(clean), new Set())).toBe(true);
  });
  it('asks nothing of warnings the running config already has: a dry run that passed with them', () => {
    const known: Report = { ...clean, status: 'ok', problems: [{ severity: 'warning', code: 'W-LOG-5', message: 'nothing durable' }] };
    expect(ackCodes(known)).toEqual([]);
    expect(decide(known)).toEqual({ kind: 'direct' });
  });
  it('takes a dry run\'s confirm notice as asking for a confirm, not as an error', () => {
    const n: Report = { ...clean, status: 'ok', problems: [{ severity: 'notice', code: 'E-CONFIRM-1', message: 'changes management' }] };
    expect(decide(n)).toEqual({ kind: 'review', why: ['confirm'] });
    // Any other notice or information is said, and stops nothing.
    expect(decide({ ...clean, problems: [{ severity: 'notice', code: 'N-1', message: 'fyi' }, { severity: 'info', code: 'I-1' }] })).toEqual({ kind: 'direct' });
    // A severity this interface does not know stops the commit (fail closed).
    expect(decide({ ...clean, problems: [{ severity: 'fatal', code: 'E-NEW' }] })).toEqual({ kind: 'review', why: ['errors'] });
  });
});

describe('grouping', () => {
  it('groups pending changes by object, paths in order', () => {
    const g = byObject([
      { path: '/ip/address', id: 'a', op: 'add' },
      { path: '/firewall/rule', id: 'b', op: 'remove' },
      { path: '/ip/address', id: 'c', op: 'update' },
    ]);
    expect(g.map(([p, l]) => [p, l.map((x) => x.id)])).toEqual([
      ['/firewall/rule', ['b']],
      ['/ip/address', ['a', 'c']],
    ]);
  });
  it('groups the plan by subsystem in apply order, with each one\'s worst impact', () => {
    const g = bySubsystem([
      { subsystem: 'firewall', kind: 'update', object: 'chain pair_A.B', impact: 'live' },
      { subsystem: 'interfaces', kind: 'flap', object: 'ether3', impact: 'flap' },
      { subsystem: 'firewall', kind: 'update', object: 'set z_A', impact: 'live' },
      { subsystem: 'interfaces', kind: 'update', object: 'ether4 mtu', impact: 'live' },
    ]);
    expect(g.map((x) => [x.subsystem, x.ops.length, x.max])).toEqual([
      ['firewall', 2, 'live'],
      ['interfaces', 2, 'flap'],
    ]);
  });
  it('says what each disturbing op does, and nothing for live ones', () => {
    expect(impactLines([{ subsystem: 'i', kind: 'flap', object: 'ether3', detail: 'speed', impact: 'flap' }, { subsystem: 'f', kind: 'update', object: 'x', impact: 'live' }])).toEqual(['flap: ether3 (speed)']);
  });
});

describe('outcome', () => {
  it('reads a revert as a failure that put the previous revision back', () => {
    const o = outcome({ status: 'reverted', failed: { step: 'verify', subsystem: 'routing', error: 'route 2001:db8::/48 missing' } });
    expect(o).toMatchObject({ ok: false, reverted: true, failsafe: false, step: 'verify', subsystem: 'routing', error: 'route 2001:db8::/48 missing' });
  });
  it('reads a failed revert as the failsafe', () => {
    expect(outcome({ status: 'revert-failed' })).toMatchObject({ ok: false, reverted: false, failsafe: true });
  });
  it('reads applied as success, with the revision (control)', () => {
    expect(outcome({ status: 'applied', rev: 42 })).toEqual({ ok: true, rev: 42, status: 'applied' });
  });
  it('gives the problems when there is no failed step', () => {
    expect(outcome({ status: 'rejected', problems: [{ code: 'E-1', message: 'mtu too big' }] })).toMatchObject({ ok: false, error: 'mtu too big' });
  });
});

describe('autoMessage', () => {
  it('names the changes in the core\'s order', () => {
    expect(autoMessage([{ path: '/ip/address', id: 'x', name: '192.0.2.1/24', op: 'add' }, { path: '/ip/address', id: 'y', name: '2001:db8::1/64', op: 'update', fields: [{ name: 'comment' }] }])).toBe('add /ip/address 192.0.2.1/24; update /ip/address 2001:db8::1/64 comment');
  });
  it('is cut to its length', () => {
    const m = autoMessage(Array.from({ length: 100 }, (_, i) => ({ path: '/firewall/rule', id: String(i), op: 'add' })), 50);
    expect(m.length).toBe(50);
  });
});

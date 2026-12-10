import { beforeEach, describe, expect, it, vi } from 'vitest';

// The status push's page side (A-4737). The socket is a stand-in: what the page sends is recorded, and the core's
// frames are handed in as the socket would. Each case has its control.
const sent: Record<string, unknown>[] = [];
let caps: string[] = ['status', 'log'];
let state = 'open';
const handlers = new Set<(m: Record<string, unknown>) => void>();
const stateLs = new Set<() => void>();
vi.mock('./events', () => ({
  events: {
    caps: () => (state === 'open' ? caps : []),
    send: (m: Record<string, unknown>) => {
      if (state !== 'open') return false;
      sent.push(JSON.parse(JSON.stringify(m)));
      return true;
    },
    on: (h: (m: Record<string, unknown>) => void) => {
      handlers.add(h);
      return () => handlers.delete(h);
    },
    get: () => ({ state }),
    subscribe: (l: () => void) => {
      stateLs.add(l);
      return () => stateLs.delete(l);
    },
  },
}));

const { applyPatch, canPush, pushState, pushSubs, resetPush, retime, watchLog, watchStatus } = await import('./push');

const frame = (m: Record<string, unknown>) => handlers.forEach((h) => h(m));
const settle = () => new Promise((r) => setTimeout(r, 0));
const subsSent = () => sent.filter((m) => m.type === 'subscribe').flatMap((m) => m.subs as Record<string, unknown>[]);
const setState = (s: string) => {
  state = s;
  stateLs.forEach((l) => l());
};
const listener = (every = 1) => {
  const got: unknown[] = [];
  const errs: string[] = [];
  return { got, errs, l: { every, value: (v: unknown) => got.push(v), error: (m: string) => errs.push(m) } };
};

beforeEach(() => {
  sent.length = 0;
  caps = ['status', 'log'];
  state = 'open';
  resetPush();
});

describe('the subscription manager', () => {
  it('subscribes to one read once for the page, however many windows show it, and ends it with the last', async () => {
    const a = listener(5);
    const b = listener(1);
    const offA = watchStatus('/rest/firewall/rule?view=status&fields=packets', a.l);
    // The same read with its query in another order is the same read.
    const offB = watchStatus('/rest/firewall/rule?fields=packets&view=status', b.l);
    await settle();
    const subs = subsSent();
    // One subscription, at the faster window's interval: the core is told the read is wanted every second.
    expect(subs).toHaveLength(1);
    expect(subs[0]).toMatchObject({ path: '/firewall/rule', query: 'fields=packets&view=status', every: 1 });
    const id = subs[0].id;
    frame({ type: 'status', id, n: 1, full: { rows: [{ id: 'r1', status: { packets: 1 } }] }, at: 't' });
    expect(a.got).toHaveLength(1);
    expect(b.got).toHaveLength(1);
    offB();
    await settle();
    // Control: one window still shows it, so nothing is ended; its interval goes back to 5 s.
    expect(sent.some((m) => m.type === 'unsubscribe')).toBe(false);
    expect(sent.at(-1)).toMatchObject({ subs: [{ every: 5 }] });
    offA();
    expect(sent.at(-1)).toEqual({ type: 'unsubscribe', ids: [id] });
    expect(pushSubs()).toHaveLength(0);
  });

  it('applies patches in order, and asks for the whole answer when a number is missed', async () => {
    const a = listener();
    watchStatus('/rest/interface?limit=1000', a.l);
    await settle();
    const id = subsSent()[0].id;
    frame({ type: 'status', id, n: 1, full: { rows: [{ id: 'eth0', rx: 1 }, { id: 'eth1', rx: 2 }], total: 2 } });
    frame({ type: 'status', id, n: 2, patch: { rows: { put: [{ id: 'eth1', rx: 9 }] } } });
    expect(a.got.at(-1)).toEqual({ rows: [{ id: 'eth0', rx: 1 }, { id: 'eth1', rx: 9 }], total: 2 });
    // n 4 after 2: a frame was missed, so the patch is not applied to an answer it was not made for.
    frame({ type: 'status', id, n: 4, patch: { rows: { put: [{ id: 'eth0', rx: 5 }] } } });
    expect(a.got).toHaveLength(2);
    expect(sent.at(-1)).toEqual({ type: 'resync', ids: [id] });
    frame({ type: 'status', id, n: 5, full: { rows: [{ id: 'eth0', rx: 5 }, { id: 'eth1', rx: 9 }], total: 2 } });
    expect(a.got.at(-1)).toEqual({ rows: [{ id: 'eth0', rx: 5 }, { id: 'eth1', rx: 9 }], total: 2 });
    // Control: the next patch in order is applied.
    frame({ type: 'status', id, n: 6, patch: { rows: { del: ['eth0'] }, set: { total: 1 } } });
    expect(a.got.at(-1)).toEqual({ rows: [{ id: 'eth1', rx: 9 }], total: 1 });
  });

  it('polls while the socket is down, and subscribes everything again, once each, when it is back', async () => {
    const a = listener();
    const b = listener();
    watchStatus('/rest/system/resource/status', a.l);
    watchStatus('/rest/system/resource/status', b.l);
    await settle();
    expect(canPush('status', '/rest/system/resource/status')).toBe(true);
    let bumps = 0;
    pushState.subscribe(() => bumps++);
    setState('down');
    expect(canPush('status', '/rest/system/resource/status')).toBe(false);
    expect(bumps).toBeGreaterThan(0);
    sent.length = 0;
    setState('open');
    frame({ type: 'hello', push: ['status', 'log'] });
    await settle();
    // One subscription for the read the two windows show, not two: no duplicate updates.
    expect(subsSent()).toHaveLength(1);
    const id = subsSent()[0].id;
    frame({ type: 'status', id, n: 1, full: { uptime: 5 } });
    expect(a.got).toEqual([{ uptime: 5 }]);
    expect(b.got).toEqual([{ uptime: 5 }]);
  });

  it('polls a read the core will not push, and only that read', async () => {
    const a = listener();
    watchStatus('/rest/firewall/connection?limit=1000', a.l);
    await settle();
    const id = subsSent()[0].id;
    frame({ type: 'status', id, ended: true, error: { status: 429, code: 'E-EVENTS-3', message: 'the most live reads' } });
    expect(canPush('status', '/rest/firewall/connection?limit=1000')).toBe(false);
    expect(a.errs).toEqual(['the most live reads']);
    // Control: another read is still pushed.
    expect(canPush('status', '/rest/interface?limit=1000')).toBe(true);
    // A socket that starts over tries it again.
    frame({ type: 'hello', push: ['status'] });
    expect(canPush('status', '/rest/firewall/connection?limit=1000')).toBe(true);
  });

  it('is never used by a page whose core does not offer it', () => {
    caps = [];
    expect(canPush('status')).toBe(false);
    caps = ['status'];
    expect(canPush('status')).toBe(true);
    expect(canPush('log')).toBe(false);
  });

  it('follows the log: live, then lines oldest first with what was skipped', async () => {
    const got: { rows: unknown[]; skipped: number; withheld: number }[] = [];
    let live = 0;
    watchLog('topic=firewall', { live: () => live++, lines: (rows, skipped, withheld) => got.push({ rows, skipped, withheld }), error: () => {} });
    await settle();
    const s = subsSent()[0];
    expect(s).toMatchObject({ kind: 'log', path: '/log', query: 'topic=firewall' });
    frame({ type: 'log', id: s.id, n: 1, live: true });
    frame({ type: 'log', id: s.id, n: 2, rows: [{ id: '7' }, { id: '8' }], skipped: 3, withheld: 1 });
    expect(live).toBe(1);
    expect(got).toEqual([{ rows: [{ id: '7' }, { id: '8' }], skipped: 3, withheld: 1 }]);
  });

  it('retimes a read when its window comes to the front', async () => {
    const a = listener(5);
    watchStatus('/rest/firewall/rule?view=status', a.l);
    await settle();
    sent.length = 0;
    a.l.every = 1;
    retime('/rest/firewall/rule?view=status');
    await settle();
    expect(subsSent()).toEqual([expect.objectContaining({ every: 1 })]);
    // Control: no change, nothing sent.
    sent.length = 0;
    retime('/rest/firewall/rule?view=status');
    await settle();
    expect(sent).toHaveLength(0);
  });
});

describe('applyPatch', () => {
  it('makes the new answer: rows put, removed and reordered, keys set and removed', () => {
    const prev = { rows: [{ id: 'a', v: 1 }, { id: 'b', v: 2 }, { id: 'c', v: 3 }], total: 3, more: true };
    const next = applyPatch(prev, { rows: { put: [{ id: 'd', v: 4 }, { id: 'a', v: 9 }], del: ['b'], order: ['d', 'c', 'a'] }, set: { total: 3 }, del: ['more'] });
    expect(next).toEqual({ rows: [{ id: 'd', v: 4 }, { id: 'c', v: 3 }, { id: 'a', v: 9 }], total: 3 });
    // Without an order, new rows follow the old in the order put gives them.
    expect(applyPatch(prev, { rows: { put: [{ id: 'z' }] } })).toEqual({ ...prev, rows: [...prev.rows, { id: 'z' }] });
    // A view's rows with no id (the interface view's) are keyed by their name.
    expect(applyPatch({ rows: [{ name: 'eth0', rx: 1 }, { name: 'eth1', rx: 2 }] }, { rows: { put: [{ name: 'eth1', rx: 5 }], del: ['eth0'] } })).toEqual({ rows: [{ name: 'eth1', rx: 5 }] });
    // Control: the old answer is not changed in place.
    expect(prev.rows).toHaveLength(3);
  });
});

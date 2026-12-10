import { beforeEach, describe, expect, it, vi } from 'vitest';

// The bar's direct commit holds the plan to live in the core (A-4420), and a refusal for it opens the review window
// with the reason, instead of failing silently. The core is faked here; its refusal is tested in Go.

type Sent = { body: Record<string, unknown>; candidate?: string };
const sent: Sent[] = [];
const opened: { arg?: string }[] = [];
let commitAnswer: { status: number; data: unknown } = { status: 200, data: { status: 'applied', rev: 4 } };

vi.mock('../../api/client', async () => {
  class ApiError extends Error {
    constructor(
      readonly status: number,
      readonly problems: { code?: string }[],
      message: string,
    ) {
      super(message);
    }
  }
  return {
    ApiError,
    get: vi.fn(),
    patch: vi.fn(),
    post: vi.fn(),
    request: vi.fn(async (_m: string, _p: string, o: Sent) => {
      sent.push(o);
      if (o.body['dry-run']) {
        return { status: 200, data: { status: 'ok', rows: [{ path: '/firewall/alias', id: 'a' }], plan: [{ subsystem: 'firewall', kind: 'nft', object: 'x', impact: 'live' }], impact: { max: 'live' } } };
      }
      return commitAnswer;
    }),
  };
});
vi.mock('../../api/events', () => ({ events: { on: () => () => {} } }));
vi.mock('../../api/session', () => ({ session: { get: () => ({}) } }));
vi.mock('../../wm/store', () => ({ wm: { open: (o: { arg?: string }) => void opened.push(o) } }));
vi.mock('../../api/stores', async () => {
  let c = { id: 'c1', pending: 3, last: null as unknown, busy: false, error: '' };
  return {
    candidateStore: { get: () => c, set: (p: Partial<typeof c>) => void (c = { ...c, ...p }) },
    refreshPending: vi.fn(),
  };
});

import { candidateStore } from '../../api/stores';
import { startCommit } from './state';

beforeEach(() => {
  sent.length = 0;
  opened.length = 0;
  candidateStore.set({ id: 'c1', pending: 3 });
});

describe('the bar commits straight through held to live', () => {
  it('sends max-impact=live on the commit and not on the dry run, and opens nothing when it applies (control)', async () => {
    commitAnswer = { status: 200, data: { status: 'applied', rev: 4 } };
    const d = await startCommit();
    expect(d.kind).toBe('direct');
    expect(sent).toHaveLength(2);
    expect(sent[0].body['dry-run']).toBe(true);
    expect(sent[0].body['max-impact']).toBeUndefined();
    expect(sent[1].body['max-impact']).toBe('live');
    expect(sent[1].body['dry-run']).toBeUndefined();
    expect(opened).toHaveLength(0);
  });

  it('opens the review window, saying the plan was overtaken, when the core refuses with E-COMMIT-1', async () => {
    commitAnswer = {
      status: 409,
      data: {
        status: 'refused',
        plan: [{ subsystem: 'interface', kind: 'link', object: 'eth3', impact: 'flap' }],
        impact: { max: 'flap' },
        problems: [{ severity: 'error', code: 'E-COMMIT-1', message: 'this commit\'s plan is flap, above the live it was held to, so nothing was applied' }],
      },
    };
    await startCommit();
    expect(sent[1].body['max-impact']).toBe('live');
    expect(opened).toHaveLength(1);
    const why = JSON.parse(opened[0].arg ?? '{}').why as string[];
    expect(why).toContain('overtaken');
    expect(why).toContain('disruptive');
    // The refusal is its own reason, not "the checks found problems".
    expect(why).not.toContain('errors');
  });

  it('a refusal for another reason does not claim the plan was overtaken (control)', async () => {
    commitAnswer = { status: 409, data: { status: 'refused', problems: [{ severity: 'error', code: 'E-CANDIDATE', message: 'x' }] } };
    await startCommit();
    const why = JSON.parse(opened[0]?.arg ?? '{"why":[]}').why as string[];
    expect(why).not.toContain('overtaken');
  });
});

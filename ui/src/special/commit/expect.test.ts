import { beforeEach, describe, expect, it, vi } from 'vitest';

// The commit sends what the check showed: the dry run's candidate digest and the running revision, as expect-digest
// and expect-revision, so a change under the window between the check and the commit is refused (E-COMMIT-2 or
// E-COMMIT-3) and nothing applies. Each case has its control: the same commit with nothing changed.

interface Sent {
  path: string;
  body: Record<string, unknown>;
}
const sent: Sent[] = [];
const opened: string[][] = [];
// What the core answers, by the commit's expect fields: set by each test, standing for the world after a change.
let world = { digest: 'd-1', latest: 7 };
const clean = (digest: string, latest: number) => ({
  status: 'ok',
  digest,
  latest,
  rows: [{ path: '/routing/static', id: 'r1', op: 'add', impact: 'live' }],
  plan: [{ subsystem: 'routing', kind: 'add', object: 'route 198.51.100.0/24', impact: 'live' }],
  impact: { max: 'live' },
});

vi.mock('../../api/client', async () => {
  class ApiError extends Error {
    constructor(
      readonly status: number,
      readonly problems: { code?: string }[],
      message: string,
    ) {
      super(message);
    }
    code() {
      return this.problems[0]?.code ?? '';
    }
  }
  return {
    ApiError,
    get: vi.fn(),
    patch: vi.fn(),
    post: vi.fn(),
    request: vi.fn(async (_m: string, path: string, o: { body: Record<string, unknown> }) => {
      sent.push({ path, body: o.body });
      if (o.body['dry-run']) return { status: 200, data: clean(world.digest, world.latest) };
      // The core's refusal, as the engine makes it: compared on the commit itself.
      if (o.body['expect-digest'] !== undefined && o.body['expect-digest'] !== world.digest)
        return { status: 409, data: { status: 'refused', problems: [{ severity: 'error', code: 'E-COMMIT-2', message: 'the candidate changed' }] } };
      if (o.body['expect-revision'] !== undefined && o.body['expect-revision'] !== world.latest)
        return { status: 409, data: { status: 'refused', problems: [{ severity: 'error', code: 'E-COMMIT-3', message: 'the running configuration changed' }] } };
      return { status: 200, data: { status: 'applied', rev: world.latest + 1 } };
    }),
  };
});
vi.mock('../../api/events', () => ({ events: { on: () => () => {} } }));
vi.mock('../../api/session', () => ({ session: { get: () => ({}) } }));
vi.mock('../../wm/store', () => ({
  wm: {
    open: (w: { arg?: string }) => {
      opened.push(JSON.parse(w.arg ?? '{}').why ?? []);
    },
  },
}));
vi.mock('../../api/stores', async () => {
  let c = { id: 'c1', pending: 1, last: null as unknown, busy: false, error: '', digest: 'd-1' };
  return {
    candidateStore: { get: () => c, set: (p: Partial<typeof c>) => void (c = { ...c, ...p }) },
    refreshPending: vi.fn(),
  };
});

import { candidateStore } from '../../api/stores';
import { commitNow, commitState, dryRun, startCommit } from './state';
import { changedSince, expectOf } from './flow';

const commits = () => sent.filter((s) => !s.body['dry-run']);

beforeEach(() => {
  sent.length = 0;
  opened.length = 0;
  world = { digest: 'd-1', latest: 7 };
  candidateStore.set({ id: 'c1', pending: 1 });
});

describe('expectOf and changedSince', () => {
  it('takes the digest and the running revision from a report, and a rollback report has no digest', () => {
    expect(expectOf({ status: 'ok', digest: 'x', latest: 4 })).toEqual({ digest: 'x', revision: 4 });
    expect(expectOf({ status: 'ok', latest: 0 })).toEqual({ revision: 0 });
    expect(expectOf({ status: 'ok' })).toBeUndefined();
    expect(expectOf(null)).toBeUndefined();
  });
  it('tells the two refusals apart, and nothing else is one', () => {
    expect(changedSince({ status: 'refused', problems: [{ code: 'E-COMMIT-2' }] })).toBe('candidate');
    expect(changedSince({ status: 'refused', problems: [{ code: 'E-COMMIT-3' }] })).toBe('running');
    expect(changedSince({ status: 'refused', problems: [{ code: 'E-COMMIT-1' }] })).toBeNull();
    expect(changedSince({ status: 'applied' })).toBeNull();
  });
});

describe('the commit carries what the check showed', () => {
  it('sends expect-digest and expect-revision from the dry run it acts on', async () => {
    const dry = await dryRun();
    const rep = await commitNow({ expect: expectOf(dry) });
    expect(rep.status).toBe('applied');
    expect(commits()[0].body['expect-digest']).toBe('d-1');
    expect(commits()[0].body['expect-revision']).toBe(7);
  });
  it('sends neither when none were given (the contrast the tests below rely on)', async () => {
    await commitNow({});
    expect('expect-digest' in commits()[0].body).toBe(false);
    expect('expect-revision' in commits()[0].body).toBe(false);
  });
  it('refuses a candidate changed after the check, applying nothing, and keeps the candidate', async () => {
    const dry = await dryRun();
    world = { digest: 'd-2', latest: 7 };
    const rep = await commitNow({ expect: expectOf(dry) });
    expect(rep.status).toBe('refused');
    expect(changedSince(rep)).toBe('candidate');
    expect(candidateStore.get().id).toBe('c1');
  });
  it('refuses a running configuration that moved after the check', async () => {
    const dry = await dryRun();
    world = { digest: 'd-1', latest: 8 };
    const rep = await commitNow({ expect: expectOf(dry) });
    expect(changedSince(rep)).toBe('running');
    expect(candidateStore.get().id).toBe('c1');
  });
  it('the control: nothing changed, the same commit applies and the candidate is gone', async () => {
    const dry = await dryRun();
    const rep = await commitNow({ expect: expectOf(dry) });
    expect(rep.status).toBe('applied');
    expect(candidateStore.get().id).toBe('');
  });
});

describe('the bar commits straight through with them', () => {
  it('commits straight through with the dry run digest and revision when nothing changed (control)', async () => {
    const d = await startCommit();
    expect(d.kind).toBe('direct');
    expect(commits()).toHaveLength(1);
    expect(commits()[0].body).toMatchObject({ 'expect-digest': 'd-1', 'expect-revision': 7, 'max-impact': 'live' });
    expect(commitState.get().last?.status).toBe('applied');
    expect(opened).toHaveLength(0);
  });
  it.each([
    ['candidate', { digest: 'd-2', latest: 7 }],
    ['running', { digest: 'd-1', latest: 8 }],
  ])('a %s changed between the check and the commit opens the review and applies nothing', async (_n, after) => {
    // The change lands as the commit is sent: the dry run saw the old world, the commit meets the new one.
    const { request } = await import('../../api/client');
    const real = (request as unknown as { getMockImplementation(): (...a: unknown[]) => unknown }).getMockImplementation();
    (request as unknown as { mockImplementationOnce(f: (...a: unknown[]) => unknown): void }).mockImplementationOnce(async (...a: unknown[]) => {
      const out = await real(...a);
      world = after;
      return out;
    });
    const d = await startCommit();
    expect(d.kind).toBe('direct');
    expect(commits()).toHaveLength(1);
    expect(commitState.get().last).toBeNull();
    expect(opened).toEqual([['changed']]);
    expect(candidateStore.get().id).toBe('c1');
  });
});

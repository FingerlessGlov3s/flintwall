import { beforeEach, describe, expect, it, vi } from 'vitest';

// Discard asked while the core holds the candidate for a commit or a dry run (the review window's own check, right
// after Diff) is refused 409. It must wait and ask again, say so, never throw, and say plainly when it gave up.

const calls: string[] = [];
let busyFor = 0;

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
    request: vi.fn(async (_m: string, path: string) => {
      calls.push(path);
      if (busyFor > 0) {
        busyFor--;
        throw new ApiError(409, [{ code: 'E-CANDIDATE' }], 'this candidate is being committed');
      }
      return { status: 200, data: {} };
    }),
  };
});
vi.mock('../../api/events', () => ({ events: { on: () => () => {} } }));
vi.mock('../../api/session', () => ({ session: {} }));
vi.mock('../../wm/store', () => ({ wm: { open: () => {} } }));
vi.mock('../../api/stores', async () => {
  let c = { id: 'c1', pending: 3, last: null as unknown, busy: false, error: '' };
  return {
    candidateStore: { get: () => c, set: (p: Partial<typeof c>) => void (c = { ...c, ...p }) },
    refreshPending: vi.fn(),
  };
});

import { candidateStore } from '../../api/stores';
import { commitState, discardOwn, discardWait } from './state';

beforeEach(() => {
  calls.length = 0;
  busyFor = 0;
  discardWait.ms = 1;
  discardWait.tries = 5;
  candidateStore.set({ id: 'c1', pending: 3 });
});

describe('discardOwn', () => {
  it('discards at once when nothing holds the candidate (the control)', async () => {
    expect(await discardOwn()).toBe(true);
    expect(calls).toHaveLength(1);
    expect(candidateStore.get().pending).toBe(0);
    expect(commitState.get().error).toBe('');
  });
  it('waits out a 409 from a commit or dry run in flight, and then discards', async () => {
    busyFor = 2;
    expect(await discardOwn()).toBe(true);
    expect(calls).toHaveLength(3);
    expect(candidateStore.get().pending).toBe(0);
    expect(commitState.get().error).toBe('');
  });
  it('says plainly, and throws nothing, when the candidate stays busy; the changes stay pending', async () => {
    busyFor = 99;
    expect(await discardOwn()).toBe(false);
    expect(calls).toHaveLength(5);
    expect(commitState.get().error).toContain('not discarded');
    expect(candidateStore.get().id).toBe('c1');
    expect(candidateStore.get().pending).toBe(3);
  });
});

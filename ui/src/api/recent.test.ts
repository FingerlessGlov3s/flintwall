import { beforeEach, describe, expect, it, vi } from 'vitest';

// A-4641: a reading shared by two parts of the page. Each case has its control: the same steps without the thing
// under test read again, so a cache that never kept anything, or kept everything, fails.
const calls: string[] = [];
let answer: (path: string) => Promise<unknown> = (p) => Promise.resolve({ path: p, n: calls.length });
vi.mock('./client', () => ({
  get: (path: string) => {
    calls.push(path);
    return answer(path);
  },
}));

const { readRecent, forgetRecent } = await import('./recent');
const { events } = await import('./events');

let t = 1000;
const now = () => t;

beforeEach(() => {
  calls.length = 0;
  forgetRecent();
  t = 1000;
  answer = (p) => Promise.resolve({ path: p, n: calls.length });
});

describe('readRecent', () => {
  it('hands a reader the last reading within the age it accepts, and reads again past it', async () => {
    const a = await readRecent('/rest/interface', 0, now);
    t += 4000;
    const b = await readRecent('/rest/interface', 10_000, now);
    expect(b).toBe(a);
    expect(calls).toHaveLength(1);
    // Control: past its age the reader gets a new reading, not the old one.
    t += 6001;
    const c = await readRecent('/rest/interface', 10_000, now);
    expect(c).not.toBe(a);
    expect(calls).toHaveLength(2);
  });

  it('reads every time for a reader that accepts no age, and joins a read under way', async () => {
    await readRecent('/rest/x', 0, now);
    await readRecent('/rest/x', 0, now);
    expect(calls).toHaveLength(2);
    const [p, q] = [readRecent('/rest/y', 0, now), readRecent('/rest/y', 0, now)];
    expect(await p).toBe(await q);
    expect(calls).toHaveLength(3);
  });

  it('never hands out a reading from before a commit', async () => {
    const a = await readRecent('/rest/interface', 0, now);
    events.inject({ type: 'commit' });
    const b = await readRecent('/rest/interface', 60_000, now);
    expect(b).not.toBe(a);
    expect(calls).toHaveLength(2);
    // Control: another message leaves the reading as it was.
    events.inject({ type: 'alarm' });
    expect(await readRecent('/rest/interface', 60_000, now)).toBe(b);
    expect(calls).toHaveLength(2);
  });

  it('also forgets on a socket that started over, and keeps no failed read', async () => {
    const a = await readRecent('/rest/r', 0, now);
    events.inject({ type: 'hello' });
    expect(await readRecent('/rest/r', 60_000, now)).not.toBe(a);
    answer = () => Promise.reject(new Error('the core is not answering'));
    await expect(readRecent('/rest/f', 0, now)).rejects.toThrow('not answering');
    answer = (p) => Promise.resolve({ path: p, ok: true });
    expect(await readRecent('/rest/f', 60_000, now)).toEqual({ path: '/rest/f', ok: true });
  });

  it('keeps each path apart', async () => {
    const a = await readRecent('/rest/a', 0, now);
    const b = await readRecent('/rest/b', 60_000, now);
    expect(a).not.toBe(b);
    expect(calls).toEqual(['/rest/a', '/rest/b']);
  });
});

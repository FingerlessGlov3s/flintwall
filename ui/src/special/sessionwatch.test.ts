import { describe, expect, it } from 'vitest';
import { idleUp } from './sessionwatch';

describe('idleUp', () => {
  const t0 = 1_000_000;
  it('is up at the limit, with a second allowed either way', () => {
    expect(idleUp(60, 'logout', t0, t0 + 59_000)).toBe(true);
    expect(idleUp(60, 'logout', t0, t0 + 70_000)).toBe(true);
  });
  it('is not up before it (the control)', () => {
    expect(idleUp(60, 'logout', t0, t0 + 58_000)).toBe(false);
  });
  it('is never up with no limit, or a policy of none', () => {
    expect(idleUp(undefined, 'logout', t0, t0 + 1e9)).toBe(false);
    expect(idleUp(60, 'none', t0, t0 + 1e9)).toBe(false);
  });
});

import { describe, expect, it } from 'vitest';
import { en } from '../strings/en';
import { sumTallies, tallyOf } from './kill';

describe('a kill with reset', () => {
  it("reads the core's counts, and a plain kill's answer as nothing reset", () => {
    // The core's answer to kill reset=yes (A-4423), and to a plain kill, which has only killed.
    expect(tallyOf({ killed: 3, reset: 1, 'reset-one-end': 1, 'removed-only': 1 })).toEqual({ killed: 3, reset: 1, oneEnd: 1, only: 1 });
    expect(tallyOf({ killed: 2 })).toEqual({ killed: 2, reset: 0, oneEnd: 0, only: 0 });
  });

  it('adds up the kills of a selection, each field by itself', () => {
    const s = sumTallies([tallyOf({ killed: 1, reset: 1 }), tallyOf({ killed: 1, 'removed-only': 1 }), tallyOf({ killed: 0 })]);
    expect(s).toEqual({ killed: 2, reset: 1, oneEnd: 0, only: 1 });
    expect(sumTallies([])).toEqual({ killed: 0, reset: 0, oneEnd: 0, only: 0 });
  });

  it('says plainly what each choice does, with no internal ids', () => {
    expect(en['fw.kill.reset']).toBe('Reset TCP connections too');
    expect(en['fw.kill.reset.off']).toMatch(/only removed/);
    expect(en['fw.kill.reset.on']).toMatch(/TCP reset/);
    expect(en['fw.kill.reset.on']).toMatch(/UDP/);
    for (const k of ['fw.kill.reset', 'fw.kill.reset.on', 'fw.kill.reset.off', 'fw.kill.done.reset'] as const) expect(en[k]).not.toMatch(/\b[A-Z]-\d+/);
  });
});

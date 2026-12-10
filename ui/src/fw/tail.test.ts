import { describe, expect, it } from 'vitest';
import { QUIET_AFTER, QUIET_SLOWER, tailDue } from './data';

// A-4643: a tail on a quiet log reads less often, and never waits more than QUIET_SLOWER ticks for a new line.
describe('tailDue', () => {
  it('reads at every tick while lines come, and at one in QUIET_SLOWER once quiet', () => {
    // Control: while not quiet, every tick reads.
    for (let t = 0; t < 10; t++) expect(tailDue(QUIET_AFTER - 1, t)).toBe(true);
    const due = Array.from({ length: 12 }, (_, t) => tailDue(QUIET_AFTER, t));
    expect(due.filter(Boolean)).toHaveLength(12 / QUIET_SLOWER);
    // The longest wait between two reads on a quiet log is QUIET_SLOWER ticks.
    let gap = 0;
    let longest = 0;
    for (const d of due) {
      gap = d ? 0 : gap + 1;
      longest = Math.max(longest, gap + 1);
    }
    expect(longest).toBe(QUIET_SLOWER);
  });
});

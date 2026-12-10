import { afterEach, describe, expect, it } from 'vitest';
import { boxNow, setBoxSkew } from './time';
import { age, formatStatus } from '../schema/status';

// A-5407, lab 8 finding 6. An instant the box stamped reads the same age in a table here as in the CLI on the box:
// against the box's clock, whatever this browser's says. The box is 16 minutes behind this browser in the lab's case,
// and a check that changed 30 seconds ago on the box's clock is "now", not "16m ago"; the control is the same instant
// with the clocks in step, and an instant 16 minutes old on the box's clock, which says so with either skew.
describe('ages read against the box clock', () => {
  afterEach(() => setBoxSkew(0));
  const behind = -16 * 60_000;
  it('a fresh change on a box whose clock is behind is fresh', () => {
    setBoxSkew(behind);
    const stamped = new Date(boxNow() - 30_000).toISOString();
    expect(age(stamped)).toBe('now');
    expect(formatStatus({ kind: 'time' }, stamped, true)!.text).toBe('now');
  });
  it('an old change is as old, whichever clock is off', () => {
    for (const skew of [0, behind, -behind]) {
      setBoxSkew(skew);
      const stamped = new Date(boxNow() - 16 * 60_000 - 5_000).toISOString();
      expect(age(stamped)).toBe('16m ago');
    }
  });
  it('control: with the clocks in step the box clock is this one', () => {
    setBoxSkew(0);
    expect(Math.abs(boxNow() - Date.now())).toBeLessThan(50);
  });
});

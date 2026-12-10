import { describe, expect, it } from 'vitest';
import { mergeNewest } from './data';
import type { FwEvent } from './model';

// A-4736: a pushed log line and the same line from the read that fills in before the follow are one line, and the
// list stays newest first whichever came first.
const ev = (k: number) => ({ key: String(k) }) as FwEvent;
const keys = (l: FwEvent[]) => l.map((e) => Number(e.key));

describe('mergeNewest', () => {
  it('puts new lines on top, each once', () => {
    expect(keys(mergeNewest([ev(12), ev(11)], [ev(10), ev(9)]))).toEqual([12, 11, 10, 9]);
    // Lines handed over oldest first (as a pushed batch comes) are put newest first.
    expect(keys(mergeNewest([ev(11), ev(12)], [ev(10)]))).toEqual([12, 11, 10]);
  });
  it('keeps one copy of a line both pushed and read, in its place', () => {
    // The read of what came before the follow returns after pushed lines 14 and 15: 12 and 13 go below them.
    expect(keys(mergeNewest([ev(14), ev(13), ev(12)], [ev(15), ev(14), ev(11)]))).toEqual([15, 14, 13, 12, 11]);
    // Control: nothing in common, nothing lost.
    expect(keys(mergeNewest([ev(3)], [ev(2), ev(1)]))).toEqual([3, 2, 1]);
  });
});

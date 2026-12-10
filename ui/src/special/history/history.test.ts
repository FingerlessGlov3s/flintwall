import { describe, expect, it } from 'vitest';
import { comparePair, withRuns, type Commit } from './history';

const cs: Commit[] = [
  { rev: 10, parent: 9, author: 'alice' },
  { rev: 11, parent: 10, author: 'bob', auto: true, session: 's1' },
  { rev: 12, parent: 11, author: 'bob', auto: true, session: 's1' },
  { rev: 13, parent: 12, author: 'bob', auto: true, session: 's1' },
  { rev: 14, parent: 13, author: 'carol', auto: true, session: 's2' },
  { rev: 15, parent: 14, author: 'bob', auto: true, session: 's1' },
];
const byRev = new Map(cs.map((c) => [c.rev, c]));

describe('comparePair', () => {
  it('compares the older with the newer, whatever order they were picked in', () => {
    expect(comparePair([14, 11], byRev)).toEqual({ from: 11, to: 14 });
    expect(comparePair([11, 14], byRev)).toEqual({ from: 11, to: 14 });
  });
  it('compares one commit with its parent', () => {
    expect(comparePair([12], byRev)).toEqual({ from: 11, to: 12 });
  });
  it('has nothing to compare for none, three, or one it does not know', () => {
    expect(comparePair([], byRev)).toBeNull();
    expect(comparePair([10, 11, 12], byRev)).toBeNull();
    expect(comparePair([99], byRev)).toBeNull();
  });
});

describe('withRuns', () => {
  it('puts a line over a run of two or more auto commits of one session, newest first', () => {
    const l = withRuns(cs);
    expect(l.map((x) => (x.kind === 'run' ? `run:${x.session}:${x.first}-${x.last}:${x.count}` : `${x.c.rev}${x.inRun ? '*' : ''}`))).toEqual(['15', '14', 'run:s1:11-13:3', '13*', '12*', '11*', '10']);
  });
  it('makes no run of one auto commit, or of commits made staged (control)', () => {
    expect(withRuns([{ rev: 1, auto: true, session: 's' }]).map((x) => x.kind)).toEqual(['commit']);
    expect(withRuns([{ rev: 1, session: 's' }, { rev: 2, session: 's' }]).map((x) => x.kind)).toEqual(['commit', 'commit']);
  });
});

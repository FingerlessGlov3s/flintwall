import { describe, expect, it } from 'vitest';
import { describe as describeGuard, findRevert, isMine } from './state';
import { isSafeKey } from './SafeModeToggle';
import { confirmLeft } from '../commit/BarCommit';

const g = { owner: 'alice', session: 'S1', since: '2026-11-29T10:00:00Z', checkpoint: 20, commits: 2, grace: '30s' };

describe('the guard as the top bar says it', () => {
  it('is mine only for the session that holds it', () => {
    expect(isMine(g, 'S1')).toBe(true);
    expect(isMine(g, 'S2')).toBe(false);
    expect(isMine(g, undefined)).toBe(false);
    expect(isMine(null, 'S1')).toBe(false);
  });
  it('is off, mine with its count, another user\'s, or a failed revert', () => {
    expect(describeGuard(null, 'S1')).toEqual({ state: 'off', commits: 0 });
    expect(describeGuard(g, 'S1')).toEqual({ state: 'mine', holder: 'alice', commits: 2 });
    // Another tab of the same session shares it; another session, even of the same user, does not.
    expect(describeGuard(g, 'S9').state).toBe('other');
    expect(describeGuard({ ...g, 'revert-failed': true }, 'S1').state).toBe('failed');
  });
});

describe('findRevert', () => {
  const hist = [
    { rev: 24, source: 'safe-mode-revert', 'revert-to': 20, author: 'system', message: 'session lost: nothing from alice for over 30s', status: 'applied', time: '2026-11-29T10:05:00Z' },
    { rev: 23, source: 'web', author: 'alice', status: 'applied' },
    { rev: 22, source: 'web', author: 'alice', status: 'reverted' },
    { rev: 21, source: 'web', author: 'alice', status: 'applied' },
    { rev: 20, source: 'cli', author: 'bob', status: 'applied' },
  ];
  it('finds the revert to the checkpoint and counts the user\'s own applied commits it undid', () => {
    expect(findRevert(hist, 'alice', 20)).toEqual({ kind: 'reverted', at: '2026-11-29T10:05:00Z', reason: 'session lost: nothing from alice for over 30s', commits: 2, rev: 24 });
  });
  it('finds none for another checkpoint', () => {
    expect(findRevert(hist, 'alice', 19)).toBeNull();
  });
  it('after a login, tells only a user whose commits it undid', () => {
    expect(findRevert(hist, 'alice')?.commits).toBe(2);
    expect(findRevert(hist, 'bob')).toBeNull();
  });
  it('finds nothing in a history with no revert (control)', () => {
    expect(findRevert(hist.slice(1), 'alice')).toBeNull();
  });
});

describe('Ctrl-X', () => {
  const ev = (key: string, target: unknown, mods: Partial<{ ctrlKey: boolean; metaKey: boolean; altKey: boolean; shiftKey: boolean }> = {}) => ({ ctrlKey: true, metaKey: false, altKey: false, shiftKey: false, key, target: target as EventTarget, ...mods });
  const el = (inField: boolean) => ({ closest: (s: string) => (inField && s.includes('input') ? {} : null) });
  it('is the shortcut outside a text field', () => {
    expect(isSafeKey(ev('x', el(false)))).toBe(true);
    expect(isSafeKey(ev('X', el(false)))).toBe(true);
  });
  it('is cut inside one, and other keys are nothing', () => {
    expect(isSafeKey(ev('x', el(true)))).toBe(false);
    expect(isSafeKey(ev('c', el(false)))).toBe(false);
    expect(isSafeKey(ev('x', el(false), { ctrlKey: false }))).toBe(false);
    expect(isSafeKey(ev('x', el(false), { shiftKey: true }))).toBe(false);
  });
});

describe("the confirm's time left", () => {
  it("counts down from the core's own seconds left, from when the question was sent, rounded down", () => {
    const asked = 1_000_000;
    expect(confirmLeft(60, asked, asked)).toBe(60);
    expect(confirmLeft(60, asked, asked + 400)).toBe(59);
    expect(confirmLeft(60, asked, asked + 30_000)).toBe(30);
    expect(confirmLeft(60, asked, asked + 90_000)).toBe(0);
    expect(confirmLeft(undefined, asked, asked)).toBeNull();
  });
  it('never says more than the core has left, whatever the clocks say (A-4318)', () => {
    // The core says 60 s at some instant after the question left and before the answer came: whatever that instant
    // and the travel, the bar is never above the core's true time left at any later moment.
    for (const travel of [0, 150, 900, 2500]) {
      for (const t0 of [0, 333, 999]) {
        const asked = 5_000;
        const coreAt = asked + t0 % (travel + 1); // when the core read its clock
        for (let now = coreAt; now < coreAt + 70_000; now += 97) {
          const coreTrue = 60 - (now - coreAt) / 1000;
          const shown = confirmLeft(60, asked, now)!;
          expect(shown).toBeLessThanOrEqual(Math.max(0, coreTrue));
        }
      }
    }
  });
});

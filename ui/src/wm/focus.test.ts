import { describe, expect, it } from 'vitest';
import { WindowManager } from './store';

const list = (path: string) => ({ kind: 'list' as const, path });

describe('the window a closed window returns to (A-4681)', () => {
  it('goes back to the window that opened it, not the one that happens to be on top', () => {
    const m = new WindowManager();
    const a = m.open(list('/a'));
    const b = m.open(list('/b'));
    m.focus(a);
    const c = m.open({ kind: 'object', path: '/a', row: 'x' });
    // c was opened from a; b is the one at the top of the order below it.
    m.close(c);
    expect(m.active()).toBe(a);
    expect(m.get().find((w) => w.id === a)!.z).toBeGreaterThan(m.get().find((w) => w.id === b)!.z);
  });

  it('control: with no opener left it falls to the window in front', () => {
    const m = new WindowManager();
    const a = m.open(list('/a'));
    const b = m.open(list('/b'));
    m.close(a);
    m.focus(b);
    const c = m.open(list('/c'));
    m.close(b);
    m.close(c);
    expect(m.active()).toBe(0);
  });

  it('a window opened from the one that was closed goes back to that one\'s opener', () => {
    const m = new WindowManager();
    const a = m.open(list('/a'));
    const b = m.open(list('/b'));
    const c = m.open(list('/c'));
    expect([m.active()]).toEqual([c]);
    m.close(b);
    m.close(c);
    expect(m.active()).toBe(a);
  });

  it('opening a window again makes it the one that was opened last, so focus is taken', () => {
    const m = new WindowManager();
    const a = m.open({ kind: 'object', path: '/a', row: 'x' });
    m.open(list('/b'));
    const before = m.focusSeq();
    expect(m.open({ kind: 'object', path: '/a', row: 'x' })).toBe(a);
    expect(m.focusSeq()).toBeGreaterThan(before);
    expect(m.lastOpened()).toBe(a);
    expect(m.active()).toBe(a);
  });
});

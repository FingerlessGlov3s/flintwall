import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';
import { Tip } from './topbar/Tip';
import { defaultSize, FLOOR, MAX_SHARE, REF_WORKSPACE, SIZE_FACTOR } from './wm/geometry';
import { WindowManager } from './wm/store';
import { bindViewOptions, listRowsPref, setListRowsPref, setWindowSizePref, windowSizePref } from './wm/viewopts';
import { rulesText } from './special/prefs/model';
import { t } from './i18n';

// Window sizes scaled by the screen and the size preference, the preferences as ui-state options, the top
// bar's tooltips laid out as a heading and rows, the password rules as a sentence. Each check has its control.

let entries: string[] = [];
const backend = () =>
  bindViewOptions({
    entries: () => entries,
    set: (n, v) => {
      entries = entries.filter((e) => !e.startsWith(`${n}=`));
      if (v !== undefined) entries.push(`${n}=${v}`);
    },
  });
afterEach(() => {
  entries = [];
});

describe('the default window size', () => {
  const base: [number, number] = [560, 520];
  it('is the base on the reference screen at Small, larger at Medium and larger again at Large', () => {
    expect(defaultSize(base, REF_WORKSPACE, 'small')).toEqual(base);
    const m = defaultSize(base, REF_WORKSPACE, 'medium');
    const l = defaultSize(base, REF_WORKSPACE, 'large');
    expect(m[0]).toBeGreaterThan(base[0]);
    expect(l[0]).toBeGreaterThan(m[0]);
    expect(l[1]).toBeGreaterThan(m[1]);
    // The control: the factors are what make them differ.
    expect(SIZE_FACTOR.small).toBe(1);
  });
  it('grows with the screen, within bounds', () => {
    const a = defaultSize(base, { width: 1280, height: 720 }, 'medium');
    const b = defaultSize(base, { width: 1920, height: 1080 }, 'medium');
    const c = defaultSize(base, { width: 3840, height: 2160 }, 'medium');
    expect(b[0]).toBeGreaterThan(a[0]);
    expect(c[0]).toBeGreaterThan(b[0]);
    // Past 1.6 times the reference the window stops growing (the control: it did grow up to there).
    expect(defaultSize(base, { width: 7680, height: 4320 }, 'medium')).toEqual(c);
  });
  it('never exceeds the share of a small screen, and keeps the floor where the screen allows it', () => {
    const tiny = { width: 500, height: 320 };
    const [w, h] = defaultSize([1180, 520], tiny, 'large');
    expect(w).toBeLessThanOrEqual(Math.floor(tiny.width * MAX_SHARE));
    expect(h).toBeLessThanOrEqual(Math.floor(tiny.height * MAX_SHARE));
    const [w2, h2] = defaultSize([200, 100], { width: 1600, height: 900 }, 'small');
    expect(w2).toBeGreaterThanOrEqual(FLOOR.width);
    expect(h2).toBeGreaterThanOrEqual(FLOOR.height);
    // The control: a screen smaller than the floor is not made to hold it.
    expect(defaultSize([200, 100], { width: 300, height: 200 }, 'small')[0]).toBeLessThan(FLOOR.width);
  });
});

describe('the preferences as ui-state options', () => {
  it('reads Medium and Normal when nothing is kept, and what is kept otherwise', () => {
    backend();
    expect(windowSizePref()).toBe('medium');
    expect(listRowsPref()).toBe('normal');
    setWindowSizePref('large');
    setListRowsPref('roomy');
    expect(entries.sort()).toEqual(['pref.list-rows=roomy', 'pref.window-size=large']);
    expect(windowSizePref()).toBe('large');
    expect(listRowsPref()).toBe('roomy');
    // The default is an absent entry, never written.
    setWindowSizePref('medium');
    setListRowsPref('normal');
    expect(entries).toEqual([]);
  });
  it('treats a value it does not know as the default', () => {
    expect(windowSizePref(['pref.window-size=huge'])).toBe('medium');
    expect(listRowsPref(['pref.list-rows=tiny'])).toBe('normal');
    expect(windowSizePref(['pref.window-size=small'])).toBe('small');
  });
});

describe('a window manager with the preference', () => {
  it('opens at the preference scaled to the workspace, and a size dragged to wins until it is forgotten', () => {
    backend();
    const wm = new WindowManager();
    wm.setWorkspace({ width: 1600, height: 900 });
    const spec = { kind: 'object', path: '/firewall/rule', row: '' };
    const med = wm.sizeFor(spec);
    setWindowSizePref('large');
    const lg = wm.sizeFor(spec);
    expect(lg[0]).toBeGreaterThan(med[0]);
    const id = wm.open(spec);
    wm.resized(id, { x: 10, y: 10, w: 500, h: 400 });
    expect(wm.sizeFor(spec)).toEqual([500, 400]);
    // Another kind is not touched by it (the control).
    expect(wm.sizeFor({ kind: 'object', path: '/firewall/nat', row: '' })[0]).toBe(lg[0]);
    wm.forgetSize();
    expect(wm.sizeFor(spec)).toEqual(lg);
  });
  it('fits a larger window to a small screen without changing what is saved', () => {
    backend();
    setWindowSizePref('large');
    const wm = new WindowManager();
    wm.setWorkspace({ width: 1600, height: 900 });
    const id = wm.open({ kind: 'object', path: '/firewall/rule', row: '' });
    const saved = JSON.stringify(wm.saved());
    wm.setWorkspace({ width: 640, height: 400 });
    const shown = wm.layout().find((w) => w.id === id)!;
    expect(shown.w).toBeLessThanOrEqual(640);
    expect(shown.h).toBeLessThanOrEqual(400);
    expect(JSON.stringify(wm.saved())).toBe(saved);
    // The control: the saved window is wider than the screen it was fitted to.
    expect(wm.get().find((w) => w.id === id)!.w).toBeGreaterThan(640);
  });
  it('opens a window on a small screen no larger than the screen', () => {
    backend();
    setWindowSizePref('large');
    const wm = new WindowManager();
    wm.setWorkspace({ width: 640, height: 400 });
    const id = wm.open({ kind: 'firewall', path: '/firewall' });
    const w = wm.get().find((x) => x.id === id)!;
    expect(w.w).toBeLessThanOrEqual(640);
    expect(w.h).toBeLessThanOrEqual(400);
  });
});

describe('the top bar tooltip', () => {
  const rows = [
    { name: 'temp2', value: '40 °C', mark: 'hottest' },
    { name: 'temp1', value: '37 °C' },
  ];
  it('is a heading, one reading a row, then the hint last', () => {
    const h = renderToStaticMarkup(<Tip head="Hottest sensor: temp2, 40 °C." notes={['Warning from 127 °C.']} rows={rows} hint="Select to open Resources." />);
    expect(h.indexOf('fw-tip-head')).toBeLessThan(h.indexOf('fw-tip-rows'));
    expect(h.indexOf('fw-tip-rows')).toBeLessThan(h.indexOf('fw-tip-hint'));
    expect((h.match(/data-testid="tip-row"/g) ?? []).length).toBe(2);
    expect(h).toContain('fw-tip-hot');
    expect(h).toContain('(hottest)');
    // The control: without rows or a hint there are none drawn.
    const bare = renderToStaticMarkup(<Tip head="Only a heading." />);
    expect(bare).not.toContain('fw-tip-rows');
    expect(bare).not.toContain('fw-tip-hint');
  });
});

describe('the password rules sentence', () => {
  it('names the length, the kinds of character and the user name only when the box asks', () => {
    expect(rulesText({ len: 12, cats: 0, name: false })).toBe('The box asks for at least 12 characters.');
    expect(rulesText({ len: 14, cats: 3, name: true })).toBe('The box asks for at least 14 characters, with at least 3 of digits, lowercase, uppercase and symbols, and not your user name.');
    expect(t('pw.rules.unknown')).not.toContain('{');
  });
});

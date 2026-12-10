import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SCROLLERS } from './scrollfocus';

// INT-DASH-SCROLL: every box the stylesheets make scroll is one the shell gives a tab stop (scrollfocus.ts). The list
// is read from the stylesheets, so a new scrolling box with none of it fails here.
const EXEMPT = new Set(['.fw-login', '.fw-login-banner', '.fw-menu > .ant-menu', '.fw-chooser .ant-dropdown-menu', '.fw-ctx-global', '.fw-amenu']); // the login page, and menus that move focus themselves

function scrollingSelectors(): string[] {
  const dir = join(import.meta.dirname, '..', 'styles');
  const out: string[] = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith('.css'))) {
    const css = readFileSync(join(dir, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) if (/overflow(-x|-y)?\s*:\s*(auto|scroll)/.test(m[2])) out.push(...m[1].split(',').map((s) => s.trim().replace(/\s+/g, ' ')));
  }
  return [...new Set(out)];
}

describe('scrolling boxes', () => {
  it('every one in the stylesheets is in the shell’s list or is exempt for a stated reason', () => {
    const found = scrollingSelectors();
    expect(found.length).toBeGreaterThan(15);
    expect(found.filter((s) => !(SCROLLERS as readonly string[]).includes(s) && !EXEMPT.has(s))).toEqual([]);
  });
  it('the check can fail: a made-up scrolling class is reported', () => {
    expect(['.fw-made-up-scroller'].filter((s) => !(SCROLLERS as readonly string[]).includes(s) && !EXEMPT.has(s))).toEqual(['.fw-made-up-scroller']);
  });
  it('the list holds no class the stylesheets do not scroll', () => {
    const found = new Set(scrollingSelectors());
    expect((SCROLLERS as readonly string[]).filter((s) => !found.has(s))).toEqual([]);
  });
});
// The pass itself needs a layout engine: the browser tour drives it (views.mjs, scrollSweep).

import { useEffect, useMemo, useSyncExternalStore } from 'react';
import { theme as antdTheme, type ThemeConfig } from 'antd';
import tokens from './tokens.json';
import type { Density, ThemeChoice } from '../api/stores';

// The theme for Ant Design's JavaScript side. Its CSS is made at build time for all four modes
// (scripts/gen-antd-theme.cjs), so this must give the same tokens and algorithms, in the same order:
// defaultAlgorithm ignores what came before it, so it never follows compactAlgorithm.

export type Mode = 'light' | 'dark';

export function themeConfig(mode: Mode, density: Density): ThemeConfig {
  const algorithm = [
    ...(mode === 'dark' ? [antdTheme.darkAlgorithm] : density === 'compact' ? [] : [antdTheme.defaultAlgorithm]),
    ...(density === 'compact' ? [antdTheme.compactAlgorithm] : []),
  ];
  const t = tokens[density];
  const token = { ...t.token, ...tokens[mode].token, fontFamily: tokens.font };
  // A mode's own component tokens go over the density's, as the generator merges them.
  const own = (tokens[mode] as { components?: Record<string, Record<string, unknown>> }).components ?? {};
  const components: Record<string, Record<string, unknown>> = { ...(t.components as Record<string, Record<string, unknown>>) };
  for (const [k, v] of Object.entries(own)) components[k] = { ...(components[k] ?? {}), ...v };
  // zeroRuntime: no component styles at run time. hashed false and a fixed cssVar key: so the CSS made at build
  // time addresses the components (the strict policy's steps 1 and 2).
  return { algorithm, token, components, zeroRuntime: true, hashed: false, cssVar: { key: 'fw' } } as ThemeConfig;
}

const dark = typeof matchMedia === 'function' ? matchMedia('(prefers-color-scheme: dark)') : null;
const subscribeScheme = (l: () => void) => {
  dark?.addEventListener('change', l);
  return () => dark?.removeEventListener('change', l);
};
export const useSystemDark = () => useSyncExternalStore(subscribeScheme, () => !!dark?.matches);

const narrow = typeof matchMedia === 'function' ? matchMedia('(max-width: 699px)') : null;
const subscribeNarrow = (l: () => void) => {
  narrow?.addEventListener('change', l);
  return () => narrow?.removeEventListener('change', l);
};
/** Below the phone width, comfortable density is forced: the UI is for emergency use there (D-11). */
export const useNarrow = () => useSyncExternalStore(subscribeNarrow, () => !!narrow?.matches);

/** The mode a choice means now: System follows the browser, live. */
export function resolveMode(choice: ThemeChoice, systemDark: boolean): Mode {
  return choice === 'system' ? (systemDark ? 'dark' : 'light') : choice;
}

/** Sets the page's attributes the CSS keys on, and returns Ant Design's config for the same mode. */
export function useAppliedTheme(choice: ThemeChoice, density: Density): ThemeConfig {
  const mode = resolveMode(choice, useSystemDark());
  useEffect(() => {
    const h = document.documentElement;
    h.dataset.theme = mode;
    h.dataset.density = density;
    h.dataset.fw = `${mode}-${density}`;
    // The browser's own chrome follows the user's theme, not only the system's.
    document.querySelectorAll('meta[name="theme-color"]').forEach((m) => {
      m.removeAttribute('media');
      m.setAttribute('content', mode === 'dark' ? '#0c1014' : '#d9dee4');
    });
  }, [mode, density]);
  return useMemo(() => themeConfig(mode, density), [mode, density]);
}

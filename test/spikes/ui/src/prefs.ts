import { useSyncExternalStore } from 'react';
import { readJson, writeJson } from './storage';

export type Theme = 'light' | 'dark';
export type Density = 'compact' | 'comfortable';

const PHONE_WIDTH = 768;
const listeners = new Set<() => void>();
const mq = window.matchMedia(`(max-width: ${PHONE_WIDTH - 1}px)`);

interface Snap {
  theme: Theme;
  /** What the user chose. */
  chosen: Density;
  /** What applies: a phone forces comfortable, per the spec. */
  density: Density;
  phone: boolean;
  forcePhoneComfortable: boolean;
}

const saved = readJson<{ theme: Theme; chosen: Density }>('prefs');

let snap: Snap = {
  theme: saved?.theme ?? 'light',
  chosen: saved?.chosen ?? 'compact', // the spec's default
  density: 'compact',
  phone: mq.matches,
  // The harness can turn this off so that compact can still be looked at on a
  // phone-width screenshot. The product would not offer that.
  forcePhoneComfortable: true,
};

function publish(next: Partial<Snap>) {
  const s = { ...snap, ...next };
  s.density = s.phone && s.forcePhoneComfortable ? 'comfortable' : s.chosen;
  snap = s;
  const el = document.documentElement;
  el.dataset.theme = s.theme;
  el.dataset.density = s.density;
  el.dataset.fw = `${s.theme}-${s.density}`;
  if (s.theme !== saved?.theme || s.chosen !== saved?.chosen) writeJson('prefs', { theme: s.theme, chosen: s.chosen });
  listeners.forEach((l) => l());
}

mq.addEventListener('change', () => publish({ phone: mq.matches }));
publish({});

export const prefs = {
  get: () => snap,
  subscribe(fn: () => void) {
    listeners.add(fn);
    return () => void listeners.delete(fn);
  },
  setTheme: (theme: Theme) => publish({ theme }),
  setDensity: (chosen: Density) => publish({ chosen }),
  setForcePhoneComfortable: (forcePhoneComfortable: boolean) => publish({ forcePhoneComfortable }),
};

export const usePrefs = () => useSyncExternalStore(prefs.subscribe, prefs.get);

/** Numeric sizes for a virtual table. They must match the CSS in ui.css. */
export const ROW_HEIGHT: Record<Density, number> = { compact: 24, comfortable: 32 };
export const HEADER_HEIGHT: Record<Density, number> = { compact: 24, comfortable: 32 };

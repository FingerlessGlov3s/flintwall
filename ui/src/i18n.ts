import { en } from './strings/en';

// The translation layer (06-webui.md, Accessibility and language). English only in v1, but every string the
// UI writes itself goes through t(), so a translation is a new catalogue and nothing else. Schema help and
// values from the box are not strings of ours and are shown as they come.

export type Key = keyof typeof en;
type Catalogue = Record<Key, string>;

const catalogues: Record<string, Partial<Catalogue>> = { en };
let current: Partial<Catalogue> = en;

/** Keys asked for that the catalogue lacks. The browser tour fails on any. */
export const missing = new Set<string>();

export function setLanguage(lang: string) {
  current = catalogues[lang] ?? en;
}

export function t(key: Key, vars?: Record<string, string | number>): string {
  let s = current[key] ?? en[key];
  if (s === undefined) {
    missing.add(key);
    return key;
  }
  if (vars) s = s.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
  return s;
}

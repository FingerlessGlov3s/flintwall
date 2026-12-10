import type { WinSpec } from './store';

// What a window's content asks of its default size (A-5001). The window manager knows no schema; whoever does
// registers a function that answers, from a window's spec, how wide and tall its content wants to be, or null.

export interface SizeWant {
  w?: number;
  h?: number;
}
type Hint = (spec: WinSpec) => SizeWant | null;

let hint: Hint | null = null;

export function setSizeHint(h: Hint | null) {
  hint = h;
}

export function sizeWant(spec: WinSpec): SizeWant | null {
  try {
    return hint?.(spec) ?? null;
  } catch {
    return null;
  }
}

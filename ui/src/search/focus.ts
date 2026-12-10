import { useSyncExternalStore } from 'react';

// A field a window is asked to show, by the search (Ctrl+K "mtu"): the window opens, or comes forward, at that
// field. Kept by window until the window has shown it, so a window already open takes it as well as a new one
// (A-4365).

const want = new Map<number, string>();
let version = 0;
const ls = new Set<() => void>();

export function requestFocus(winId: number, field: string) {
  want.set(winId, field);
  version++;
  ls.forEach((l) => l());
}

/** The field this window should show, until it says it has. */
export function useFocusField(winId: number | undefined): [string | undefined, () => void] {
  useSyncExternalStore(
    (l) => {
      ls.add(l);
      return () => void ls.delete(l);
    },
    () => version,
  );
  const f = winId === undefined ? undefined : want.get(winId);
  return [f, () => winId !== undefined && want.delete(winId)];
}

/** Brings a field into view and gives it focus, marked for a moment. Returns whether it was there. */
export function showField(root: ParentNode, field: string): boolean {
  const el = root.querySelector<HTMLElement>(`[data-field="${CSS.escape(field)}"], [data-column="${CSS.escape(field)}"]`);
  if (!el) return false;
  el.scrollIntoView({ block: 'center', inline: 'center' });
  const input = el.querySelector<HTMLElement>('input, textarea, [role="combobox"], [role="switch"], button') ?? el;
  if (input === el && !el.hasAttribute('tabindex')) el.setAttribute('tabindex', '-1');
  input.focus({ preventScroll: true });
  el.classList.add('fw-found');
  setTimeout(() => el.classList.remove('fw-found'), 2500);
  return true;
}

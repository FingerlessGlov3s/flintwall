import { useEffect } from 'react';
import { wm } from '../wm/store';

// Focus follows the window in front (A-4681). A window opened from another, from a menu, from Ctrl+K, a link, a
// context menu or a pop-out's return takes keyboard focus: its title bar, and for a form the first field, so Esc closes
// it and not the window that opened it. After a close, the window that opened it, or the one in front, has focus.
// Nothing here takes focus from an overlay that is open (a menu, a dialog, the search), or from a control the person
// is already using in that window.

const OVERLAYS = ['.ant-select-dropdown', '.ant-dropdown', '.ant-picker-dropdown', '.ant-popover', '.ant-modal-wrap', '.ant-cascader-dropdown', '.fw-ctx', '.fw-palette'].join(', ');

function overlayOpen(): boolean {
  for (const e of document.querySelectorAll<HTMLElement>(OVERLAYS)) {
    if (e.checkVisibility ? e.checkVisibility({ checkVisibilityCSS: true }) : e.offsetParent !== null) return true;
  }
  return false;
}

const FIELD = '[data-testid="field"] input:not([disabled]):not([readonly]):not([type="hidden"]):not([type="checkbox"]), [data-testid="field"] textarea:not([disabled]):not([readonly])';

/** The control a window's keyboard starts at: the first editable field of a form, else the title bar. */
export function startingPoint(win: HTMLElement, fresh = true): HTMLElement | null {
  if (fresh && win.getAttribute('data-kind') === 'object') {
    const f = win.querySelector<HTMLElement>(FIELD);
    if (f) return f;
  }
  return win.querySelector<HTMLElement>('.fw-win-title');
}

/** One try at it: returns true when the window has focus where it should, and no more tries are wanted. */
export function focusActive(id: number, doc: Document = document): boolean {
  if (wm.active() !== id) return true;
  const win = doc.querySelector<HTMLElement>(`[data-testid="window"][data-winid="${id}"]`);
  if (!win) return false;
  if (overlayOpen()) return false;
  const a = doc.activeElement as HTMLElement | null;
  const inside = !!a && win.contains(a);
  const onTitle = !!a && a.classList.contains('fw-win-title') && inside;
  // In a control of the window already, or in a terminal: leave it.
  if (inside && !onTitle) return true;
  const fresh = wm.lastOpened() === id;
  const target = startingPoint(win, fresh);
  if (!target) return false;
  const isTitle = target.classList.contains('fw-win-title');
  const form = fresh && win.getAttribute('data-kind') === 'object';
  if (onTitle && isTitle) return !form;
  target.focus({ preventScroll: true });
  // A form not drawn yet has only its title bar to take focus: try again for its first field.
  return !(isTitle && form);
}

const DELAYS = [0, 60, 150, 350, 800, 1500];

/** Runs when the window in front changes, or one is opened again: the tries stop once focus is where it should be. */
export function useFocusFollow(activeId: number, seq: number) {
  useEffect(() => {
    if (!activeId) return;
    const timers: ReturnType<typeof setTimeout>[] = [];
    let done = false;
    DELAYS.forEach((d) =>
      timers.push(
        setTimeout(() => {
          if (!done && focusActive(activeId)) done = true;
        }, d),
      ),
    );
    return () => timers.forEach(clearTimeout);
  }, [activeId, seq]);
}

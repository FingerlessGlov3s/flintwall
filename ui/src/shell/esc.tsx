import { useEffect, useState } from 'react';
import { Button, Modal } from 'antd';
import { t } from '../i18n';
import { wm } from '../wm/store';

// Esc closes the window that has focus (A-4481). It is the last to have Esc: a dropdown, a menu, a popover, a
// dialog or the search that is open takes it first, and closes; a terminal keeps it, as the shell needs it; a window
// with changes not yet saved asks before it closes. After a close, focus goes to the title bar of the window that is
// now in front, so Esc again closes that one.

// Windows with changes not saved, by window: how many. A window says so itself (an object window's form).
const dirty = new Map<number, number>();
export function setUnsaved(winId: number, n: number) {
  if (n > 0) dirty.set(winId, n);
  else dirty.delete(winId);
}
export const unsavedOf = (winId: number) => dirty.get(winId) ?? 0;

/** The overlays that take Esc before a window does: shown ones only. */
const OVERLAYS = ['.ant-select-dropdown', '.ant-dropdown', '.ant-picker-dropdown', '.ant-popover', '.ant-modal-wrap', '.ant-cascader-dropdown', '.fw-ctx'].join(', ');

/** Whether something other than the window has Esc now. Pure enough to test: it reads the document given. */
export function escTakenElsewhere(doc: Document): boolean {
  for (const e of doc.querySelectorAll<HTMLElement>(OVERLAYS)) {
    // Opacity is not asked: a menu fading in is open already, and a key pressed then is meant for it.
    if (e.checkVisibility ? e.checkVisibility({ checkVisibilityCSS: true }) : e.offsetParent !== null) return true;
  }
  const a = doc.activeElement as HTMLElement | null;
  if (a?.getAttribute('aria-expanded') === 'true') return true;
  // The terminal's keys are the shell's.
  if (a?.closest('.xterm, [data-kind="terminal"]')) return true;
  return false;
}

/** The window Esc closes: the one with focus, or the one in front when focus is nowhere in particular. */
export function escTarget(doc: Document): number | null {
  const a = doc.activeElement as HTMLElement | null;
  const w = a?.closest<HTMLElement>('[data-testid="window"]');
  if (w) {
    if (w.getAttribute('data-kind') === 'terminal') return null;
    const id = Number(w.getAttribute('data-winid'));
    return Number.isFinite(id) && id > 0 ? id : null;
  }
  if (!a || a === doc.body) {
    const id = wm.active();
    const win = id ? wm.get().find((x) => x.id === id) : undefined;
    return win && !win.min && win.kind !== 'terminal' ? win.id : null;
  }
  return null;
}

function closeAndFocusNext(id: number) {
  wm.close(id);
  // The window now in front takes focus at its title bar, once it is drawn.
  requestAnimationFrame(() => {
    const next = wm.active();
    if (next) document.querySelector<HTMLElement>(`[data-testid="window"][data-winid="${next}"] .fw-win-title`)?.focus({ preventScroll: true });
  });
}

export function EscClose() {
  const [ask, setAsk] = useState<{ id: number; n: number } | null>(null);
  useEffect(() => {
    // Two phases. In the capture phase, what is open is read before a dropdown's own Esc closes it, so the same Esc
    // does not also close the window. In the bubble phase, a control that used Esc itself (a list's row clearing its
    // selection) has said so by preventDefault, and the window stays.
    let taken = false;
    const capture = (e: KeyboardEvent) => {
      if (e.key === 'Escape') taken = escTakenElsewhere(document);
    };
    const bubble = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.ctrlKey || e.altKey || e.metaKey || e.shiftKey || e.isComposing) return;
      if (taken || e.defaultPrevented) return;
      const id = escTarget(document);
      if (!id) return;
      e.preventDefault();
      const n = unsavedOf(id);
      if (n > 0) setAsk({ id, n });
      else closeAndFocusNext(id);
    };
    window.addEventListener('keydown', capture, true);
    window.addEventListener('keydown', bubble);
    return () => {
      window.removeEventListener('keydown', capture, true);
      window.removeEventListener('keydown', bubble);
    };
  }, []);
  if (!ask) return null;
  const done = () => setAsk(null);
  return (
    <Modal
      open
      title={t('esc.unsaved.title')}
      onCancel={done}
      footer={[
        <Button key="keep" autoFocus onClick={done} data-testid="esc-keep">
          {t('esc.unsaved.keep')}
        </Button>,
        <Button
          key="close"
          danger
          onClick={() => {
            setUnsaved(ask.id, 0);
            done();
            closeAndFocusNext(ask.id);
          }}
          data-testid="esc-discard"
        >
          {t('esc.unsaved.close')}
        </Button>,
      ]}
    >
      <p data-testid="esc-unsaved">{t('esc.unsaved.text', { n: ask.n })}</p>
    </Modal>
  );
}

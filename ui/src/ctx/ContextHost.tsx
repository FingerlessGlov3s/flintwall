import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { t } from '../i18n';
import { ctxMenu, useCtxMenu } from './registry';

// The one context menu (A-4363): fixed at the pointer, kept inside the page, and a real menu for the keyboard:
// focus moves into it, the arrows, Home and End go through its items, Enter or Space runs one, Escape or Tab
// closes it and gives focus back to what had it (WAI-ARIA menu pattern).
export function ContextHost() {
  const m = useCtxMenu();
  const ref = useRef<HTMLDivElement>(null);
  const [at, setAt] = useState<{ x: number; y: number } | null>(null);

  useLayoutEffect(() => {
    if (!m || !ref.current) return setAt(null);
    const r = ref.current.getBoundingClientRect();
    const x = Math.max(4, Math.min(m.x, innerWidth - r.width - 4));
    const y = Math.max(4, Math.min(m.y, innerHeight - r.height - 4));
    setAt({ x, y });
  }, [m]);
  // Focus goes into the menu once it is placed and shown: a hidden element takes no focus.
  useEffect(() => {
    if (m && at) ref.current?.querySelector<HTMLButtonElement>('[role="menuitem"]:not([disabled])')?.focus();
  }, [m, at]);

  useEffect(() => {
    if (!m) return;
    const away = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && ctxMenu.close(false);
    const blur = () => ctxMenu.close(false);
    document.addEventListener('mousedown', away, true);
    window.addEventListener('blur', blur);
    window.addEventListener('resize', blur);
    return () => {
      document.removeEventListener('mousedown', away, true);
      window.removeEventListener('blur', blur);
      window.removeEventListener('resize', blur);
    };
  }, [m]);

  if (!m) return null;
  const onKey = (e: React.KeyboardEvent) => {
    const items = [...(ref.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not([disabled])') ?? [])];
    const i = items.indexOf(document.activeElement as HTMLButtonElement);
    const go = (n: number) => items[(n + items.length) % items.length]?.focus();
    switch (e.key) {
      case 'ArrowDown':
        go(i + 1);
        break;
      case 'ArrowUp':
        go(i - 1);
        break;
      case 'Home':
        go(0);
        break;
      case 'End':
        go(items.length - 1);
        break;
      case 'Escape':
      case 'Tab':
        ctxMenu.close();
        break;
      default:
        return;
    }
    e.preventDefault();
    e.stopPropagation();
  };
  return (
    <div
      ref={ref}
      className="fw-ctx fw-ctx-global"
      role="menu"
      aria-label={m.title ?? t('ctx.label')}
      style={{ left: at?.x ?? m.x, top: at?.y ?? m.y, visibility: at ? 'visible' : 'hidden' }}
      data-testid="context-menu"
      onKeyDown={onKey}
      onContextMenu={(e) => e.preventDefault()}
    >
      {m.items.map((it) => (
        <button
          key={it.key}
          type="button"
          role="menuitem"
          tabIndex={-1}
          disabled={it.disabled}
          className={`fw-ctx-item${it.danger ? ' fw-ctx-danger' : ''}`}
          data-key={it.key}
          onClick={() => {
            ctxMenu.close();
            it.onClick();
          }}
        >
          {it.label}
        </button>
      ))}
    </div>
  );
}

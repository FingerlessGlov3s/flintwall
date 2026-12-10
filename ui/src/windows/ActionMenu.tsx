import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Button } from 'antd';
import { DownOutlined } from '@ant-design/icons';

// A menu button (A-5250): Enter, Space or ArrowDown opens it on the first item (ArrowUp on the last), the arrows move,
// Home and End jump, typing a letter goes to the next item that starts with it, Escape closes it and returns to the
// button, and Tab leaves. An item that cannot be used stays in the list, with its reason said on hover and to a screen
// reader, and does nothing when chosen. The menu is drawn on the page, not inside the window, so a window's edge
// never cuts it.

export interface MenuEntry {
  key: string;
  label: string;
  /** The hover text: what the item does. */
  title?: string;
  /** In the danger colour: it disrupts or destroys. */
  danger?: boolean;
  /** Why it cannot be used; set means disabled. */
  disabled?: string;
  /** The panel it opened is still open. */
  on?: boolean;
  /** A divider is drawn above it. */
  divider?: boolean;
}

export function MenuButton({ label, entries, onPick, ariaLabel, testid, icon, pressed, className }: { label: ReactNode; entries: MenuEntry[]; onPick: (key: string) => void; ariaLabel?: string; testid?: string; icon?: ReactNode; pressed?: boolean; className?: string }) {
  const [open, setOpen] = useState(false);
  const [at, setAt] = useState<{ left: number; top: number; minWidth: number } | null>(null);
  const btn = useRef<HTMLElement>(null);
  const pop = useRef<HTMLDivElement>(null);
  const id = useId();
  const typed = useRef({ text: '', at: 0 });
  const focusAfter = useRef<'first' | 'last' | 'none'>('none');

  const items = () => Array.from(pop.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? []);
  const close = (back: boolean) => {
    setOpen(false);
    if (back) btn.current?.focus();
  };

  // Placed under the button, flipped above or kept inside the page when it would run off.
  useLayoutEffect(() => {
    if (!open) return;
    const b = btn.current?.getBoundingClientRect();
    const p = pop.current?.getBoundingClientRect();
    if (!b || !p) return;
    const left = Math.max(4, Math.min(b.left, window.innerWidth - p.width - 4));
    const below = b.bottom + 2;
    const top = below + p.height > window.innerHeight - 4 && b.top - p.height - 2 > 4 ? b.top - p.height - 2 : below;
    setAt({ left, top, minWidth: b.width });
  }, [open, entries.length]);

  useEffect(() => {
    if (!open) {
      setAt(null);
      return;
    }
    const f = focusAfter.current;
    const list = items();
    (f === 'last' ? list[list.length - 1] : list[0])?.focus();
    const away = (e: Event) => {
      const n = e.target as Node;
      if (pop.current?.contains(n) || btn.current?.contains(n)) return;
      setOpen(false);
    };
    const scrolled = (e: Event) => {
      if (!pop.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', away, true);
    window.addEventListener('scroll', scrolled, true);
    window.addEventListener('resize', away);
    return () => {
      document.removeEventListener('mousedown', away, true);
      window.removeEventListener('scroll', scrolled, true);
      window.removeEventListener('resize', away);
    };
  }, [open]);

  const openWith = (f: 'first' | 'last' | 'none') => {
    focusAfter.current = f;
    setOpen(true);
  };

  const onButtonKey = (e: KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      openWith('first');
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      openWith('last');
    }
  };

  const onMenuKey = (e: KeyboardEvent) => {
    const list = items();
    const i = list.indexOf(document.activeElement as HTMLElement);
    const go = (n: number) => {
      e.preventDefault();
      list[(n + list.length) % list.length]?.focus();
    };
    if (e.key === 'ArrowDown') go(i + 1);
    else if (e.key === 'ArrowUp') go(i < 0 ? list.length - 1 : i - 1);
    else if (e.key === 'Home') go(0);
    else if (e.key === 'End') go(list.length - 1);
    else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      close(true);
    } else if (e.key === 'Tab') close(false);
    else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey && e.key !== ' ') {
      // Type-ahead: the letters typed within a second pick the next item that starts with them.
      const now = Date.now();
      const tp = typed.current;
      tp.text = now - tp.at > 1000 ? e.key.toLowerCase() : tp.text + e.key.toLowerCase();
      tp.at = now;
      const names = list.map((x) => (x.dataset.label ?? '').toLowerCase());
      const from = tp.text.length === 1 ? i + 1 : Math.max(i, 0);
      for (let k = 0; k < names.length; k++) {
        const j = (from + k) % names.length;
        if (names[j].startsWith(tp.text)) {
          go(j);
          return;
        }
      }
    }
  };

  const pick = (en: MenuEntry) => {
    if (en.disabled) return;
    close(true);
    onPick(en.key);
  };

  return (
    <>
      <Button
        ref={btn as never}
        size="small"
        className={className}
        icon={icon}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        aria-label={ariaLabel}
        aria-pressed={pressed || undefined}
        data-testid={testid}
        onKeyDown={onButtonKey}
        onClick={() => (open ? close(false) : openWith('none'))}
      >
        {label} {!icon && <DownOutlined aria-hidden />}
      </Button>
      {open &&
        createPortal(
          <div ref={pop} id={id} role="menu" aria-label={ariaLabel} className="fw-amenu" data-testid="action-menu" style={at ? { left: at.left, top: at.top, minWidth: at.minWidth } : { opacity: 0, left: 0, top: 0 }} onKeyDown={onMenuKey}>
            {entries.map((en) => (
              <div key={en.key} role="none">
                {en.divider && <div role="separator" className="fw-amenu-sep" data-testid="action-menu-divider" />}
                <button
                  type="button"
                  role="menuitem"
                  tabIndex={-1}
                  className={`fw-amenu-item${en.danger ? ' fw-amenu-danger' : ''}${en.disabled ? ' fw-amenu-off' : ''}${en.on ? ' fw-amenu-on' : ''}`}
                  aria-disabled={en.disabled ? true : undefined}
                  title={en.disabled ?? en.title}
                  data-label={en.label}
                  data-testid="action"
                  data-action={en.key}
                  data-danger={en.danger ? 'yes' : undefined}
                  onClick={() => pick(en)}
                >
                  {en.label}
                  {en.disabled && <span className="fw-uis-sr">{`. ${en.disabled}`}</span>}
                </button>
              </div>
            ))}
          </div>,
          document.body,
        )}
    </>
  );
}

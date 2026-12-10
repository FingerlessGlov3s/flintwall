import { useCallback, useLayoutEffect, useRef, useState, type ReactNode, type ThHTMLAttributes } from 'react';
import { t } from '../i18n';
import { columnWidths, rememberColumnWidths } from '../wm/viewopts';

// Columns a person can drag (A-5080) in the tables the product draws as plain tables: the commit history, the answers an
// action gives as a table, the sessions, the traffic table. A header has a grip on its right edge: drag it, or focus it
// and press the left and right arrows (Shift for a larger step), and double-click it for the automatic width again.
// The widths are kept per table in the user's view options, so a table opens as it was left. A table nobody resized
// keeps the browser's own automatic layout; the first drag fixes every column at the width it has, then changes the one.

export const MIN_WIDTH = 48;
const STEP = 16;
const BIG_STEP = 64;

export interface ColWidths {
  widths: Record<string, number>;
  tableRef: React.RefObject<HTMLTableElement | null>;
  /** The table's own class and style: fixed layout at the sum of the widths once any column has one. */
  table: { className: string; style: React.CSSProperties | undefined };
  /** Set one column's width (undefined for automatic) and keep it. */
  set: (id: string, w: number | undefined, keep?: boolean) => void;
  /** Every column's width as drawn now, read from the headers. */
  measure: () => Record<string, number>;
  keep: () => void;
}

export function useColWidths(table: string): ColWidths {
  const [widths, setWidths] = useState<Record<string, number>>(() => columnWidths(table));
  const live = useRef(widths);
  const tableRef = useRef<HTMLTableElement>(null);

  const measure = useCallback(() => {
    const out: Record<string, number> = {};
    // A column that takes the room that is left (flex) is not fixed by the first drag: it goes on taking what is left.
    tableRef.current?.querySelectorAll<HTMLElement>('thead th[data-colid]:not([data-flex])').forEach((th) => {
      out[th.dataset.colid ?? ''] = Math.round(th.getBoundingClientRect().width);
    });
    return out;
  }, []);

  const keep = useCallback(() => rememberColumnWidths(table, live.current), [table]);

  const set = useCallback(
    (id: string, w: number | undefined, persist = true) => {
      // The first change fixes every column where it is, so only the one dragged moves.
      const next = Object.keys(live.current).length ? { ...live.current } : w === undefined ? {} : measure();
      if (w === undefined) delete next[id];
      else next[id] = Math.max(MIN_WIDTH, Math.round(w));
      live.current = next;
      setWidths(next);
      if (persist) keep();
    },
    [keep, measure],
  );

  const active = Object.keys(widths).length > 0;
  const sum = Object.values(widths).reduce((a, b) => a + b, 0);
  // Every column has a width, or one was put back to automatic and takes what the others leave.
  const [complete, setComplete] = useState(true);
  useLayoutEffect(() => {
    const ids = [...(tableRef.current?.querySelectorAll<HTMLElement>('thead th[data-colid]') ?? [])].map((th) => th.dataset.colid ?? '');
    const all = ids.every((id) => widths[id] !== undefined);
    setComplete((c) => (c === all ? c : all));
  }, [widths]);
  return {
    widths,
    tableRef,
    table: { className: active ? 'fw-resized' : '', style: active ? (complete ? { tableLayout: 'fixed', width: sum } : { tableLayout: 'fixed', width: '100%', minWidth: sum + MIN_WIDTH * 2 }) : undefined },
    set,
    measure,
    keep,
  };
}

/** A column header with a grip: drag it, arrow keys when it has the focus, a double-click for automatic width. */
export function ResizableTh({ cw, id, flex, children, className, title, ...rest }: { cw: ColWidths; id: string; flex?: boolean; children?: ReactNode } & ThHTMLAttributes<HTMLTableCellElement>) {
  const drag = useRef<{ x: number; w: number } | null>(null);
  const w = cw.widths[id];
  // A separator you can focus states its value (the window-splitter pattern): the set width, or the width the automatic layout gave.
  const [auto, setAuto] = useState(0);
  const thRef = useRef<HTMLTableCellElement>(null);
  const readAuto = () => setAuto(Math.round(thRef.current?.getBoundingClientRect().width ?? 0));
  useLayoutEffect(readAuto, [w, children]);
  const now = (el: HTMLElement) => w ?? Math.round(el.closest('th')?.getBoundingClientRect().width ?? 0);
  return (
    <th {...rest} ref={thRef} className={`fw-th-rs${className ? ` ${className}` : ''}`} style={w ? { width: w } : undefined} title={title} data-colid={id} data-flex={flex && w === undefined ? '' : undefined}>
      {children}
      <span
        className="fw-col-resize"
        role="separator"
        aria-orientation="vertical"
        aria-label={t('list.resize')}
        aria-valuenow={w ?? auto}
        aria-valuemin={MIN_WIDTH}
        tabIndex={0}
        onFocus={readAuto}
        data-testid="col-resize"
        onPointerDown={(e) => {
          e.stopPropagation();
          e.preventDefault();
          drag.current = { x: e.clientX, w: now(e.currentTarget) };
          e.currentTarget.setPointerCapture(e.pointerId);
        }}
        onPointerMove={(e) => {
          const d = drag.current;
          if (d) cw.set(id, d.w + e.clientX - d.x, false);
        }}
        onPointerUp={() => {
          if (drag.current) cw.keep();
          drag.current = null;
        }}
        onClick={(e) => e.stopPropagation()}
        onDoubleClick={(e) => {
          e.stopPropagation();
          cw.set(id, undefined);
        }}
        onKeyDown={(e) => {
          if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
            e.preventDefault();
            e.stopPropagation();
            const step = e.shiftKey ? BIG_STEP : STEP;
            cw.set(id, now(e.currentTarget) + (e.key === 'ArrowRight' ? step : -step));
          } else if (e.key === 'Delete' || e.key === 'Backspace') {
            e.preventDefault();
            e.stopPropagation();
            cw.set(id, undefined);
          }
        }}
      />
    </th>
  );
}

import { useEffect, useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { usePrefs } from '../api/stores';
import { t } from '../i18n';
import { MIN_COL } from '../schema/columns';
import { stableOrder } from '../windows/live';
import type { Ctx, FwCol } from './columns';
import type { FwEvent } from './model';
import type { Shown } from './shape';

const ROW_PX = { compact: 24, comfortable: 32 } as const;

export interface TableProps {
  rows: Shown[];
  cols: FwCol[];
  ctx: Ctx;
  width: number;
  height: number;
  sort?: { id: string; desc: boolean };
  onSort: (id: string) => void;
  widths: Record<string, number>;
  onWidth: (id: string, w: number | undefined) => void;
  selected: Set<string>;
  onSelect: (key: string, add: boolean) => void;
  onOpen: (s: Shown, i: number) => void;
  onOpenAddress: (addr: string) => void;
  /** Right-click on a value (col), or the menu key on a row (no col): the window opens the menu (A-4363). */
  onContext: (e: React.MouseEvent, s: Shown, col: FwCol | null) => void;
  /** Told whether the list is scrolled to its top: scrolling back pauses a live tail. */
  onAtTop: (top: boolean) => void;
  /** Told which rows are on screen, for the flags' lookups. */
  onVisible: (events: FwEvent[]) => void;
  testid: string;
  /** What an empty list says, in place of the plain words. */
  empty?: React.ReactNode;
}

/**
 * The events, a virtual table: only the rows on screen are drawn. Rows hold still under the pointer and while one
 * is selected (06-webui.md, Live tables). Double-click a row for its details, an address for its own; right-click
 * any value to filter by it.
 */
export function EventTable(p: TableProps) {
  const prefs = usePrefs();
  const rowPx = ROW_PX[prefs.density];
  const [hover, setHover] = useState(false);
  const frozen = hover || p.selected.size > 0;
  const prevOrder = useRef<string[]>([]);
  const byKey = useMemo(() => new Map(p.rows.map((r) => [rowKey(r), r])), [p.rows]);
  const gone = useRef(new Map<string, Shown>());
  const lastSeen = useRef(new Map<string, Shown>());
  const { order, gone: goneNow } = stableOrder(prevOrder.current, p.rows.map(rowKey), frozen);
  for (const k of goneNow) {
    const was = gone.current.get(k) ?? lastSeen.current.get(k);
    if (was) gone.current.set(k, was);
  }
  if (!frozen) gone.current.clear();
  prevOrder.current = order;
  const drawn = order.map((k) => byKey.get(k) ?? gone.current.get(k)).filter((r): r is Shown => !!r);
  for (const r of p.rows) lastSeen.current.set(rowKey(r), r);
  if (!frozen && lastSeen.current.size > 4 * p.rows.length + 100) lastSeen.current = new Map(p.rows.map((r) => [rowKey(r), r]));

  const scroller = useRef<HTMLDivElement>(null);
  const virt = useVirtualizer({ count: drawn.length, getScrollElement: () => scroller.current, estimateSize: () => rowPx, overscan: 6 });
  useEffect(() => virt.measure(), [rowPx, virt]);
  const items = virt.getVirtualItems();
  const first = items.length ? items[0].index : 0;
  const last = items.length ? items[items.length - 1].index : -1;
  const visibleKey = drawn
    .slice(first, last + 1)
    .map(rowKey)
    .join(',');
  useEffect(() => {
    p.onVisible(drawn.slice(first, last + 1).map((r) => r.e));
    // what is on screen is named by visibleKey
  }, [visibleKey]);

  const [scrollX, setScrollX] = useState(0);
  const w = (c: FwCol) => p.widths[c.id] ?? c.width(prefs.density);
  const totalW = p.cols.reduce((a, c) => a + w(c), 0);
  const resizing = useRef<{ id: string; x: number; w: number } | null>(null);
  const [liveW, setLiveW] = useState<Record<string, number>>({});
  const ww = (c: FwCol) => liveW[c.id] ?? w(c);

  return (
    <div className="fw-grid fw-ev-grid" role="grid" aria-rowcount={drawn.length} data-testid={p.testid} data-rows={drawn.length}
      onPointerMove={(e) => {
        const r = resizing.current;
        if (r) setLiveW({ [r.id]: Math.max(MIN_COL, Math.round(r.w + e.clientX - r.x)) });
      }}
      onPointerUp={() => {
        const r = resizing.current;
        resizing.current = null;
        if (r && liveW[r.id]) p.onWidth(r.id, liveW[r.id]);
        setLiveW({});
      }}
    >
      <div className="fw-grid-head" role="row">
        <div className="fw-grid-row-inner" style={{ width: Math.max(totalW, p.width), transform: `translateX(${-scrollX}px)` }}>
          {p.cols.map((c) => {
            const dir = p.sort?.id === c.id ? (p.sort.desc ? 'desc' : 'asc') : undefined;
            return (
              <div key={c.id} role="columnheader" className="fw-grid-cell fw-grid-hcell fw-sortable" style={{ width: ww(c) }} onClick={() => c.sort && p.onSort(c.id)} aria-sort={dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : undefined} data-column={c.id}>
                {t(c.label)}
                {dir === 'asc' ? ' ▴' : dir === 'desc' ? ' ▾' : ''}
                <span
                  className="fw-col-resize"
                  role="separator"
                  aria-orientation="vertical"
                  aria-label={t('list.resize')}
                  onPointerDown={(e) => {
                    e.stopPropagation();
                    e.preventDefault();
                    resizing.current = { id: c.id, x: e.clientX, w: ww(c) };
                    (e.target as HTMLElement).setPointerCapture(e.pointerId);
                  }}
                  onClick={(e) => e.stopPropagation()}
                  // The keyboard's way to resize, and a double-click for the automatic width again (A-5080).
                  tabIndex={0}
                  aria-valuenow={ww(c)}
                  aria-valuemin={MIN_COL}
                  data-testid="col-resize"
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    p.onWidth(c.id, undefined);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
                      e.preventDefault();
                      e.stopPropagation();
                      p.onWidth(c.id, Math.max(MIN_COL, ww(c) + (e.key === 'ArrowRight' ? 1 : -1) * (e.shiftKey ? 64 : 16)));
                    } else if (e.key === 'Delete' || e.key === 'Backspace') {
                      e.preventDefault();
                      e.stopPropagation();
                      p.onWidth(c.id, undefined);
                    }
                  }}
                />
              </div>
            );
          })}
        </div>
      </div>
      <div
        className="fw-grid-body"
        ref={scroller}
        style={{ height: Math.max(0, p.height - rowPx), width: p.width }}
        onPointerEnter={() => setHover(true)}
        onPointerLeave={() => setHover(false)}
        onScroll={(e) => {
          setScrollX(e.currentTarget.scrollLeft);
          p.onAtTop(e.currentTarget.scrollTop < rowPx / 2);
        }}
      >
        {drawn.length === 0 && (
          <div className="fw-empty" role="row" data-testid="list-empty">
            <div role="gridcell" aria-colspan={Math.max(1, p.cols.length)}>
              {p.empty ?? t('fw.no-events')}
            </div>
          </div>
        )}
        <div style={{ height: virt.getTotalSize(), width: Math.max(totalW, p.width), position: 'relative' }}>
          {items.map((vi) => {
            const s = drawn[vi.index];
            const k = rowKey(s);
            const isGone = !byKey.has(k);
            const sel = p.selected.has(k);
            return (
              <div
                key={k}
                role="row"
                aria-selected={sel}
                tabIndex={0}
                data-testid="ev-row"
                data-key={k}
                data-action={s.e.action}
                data-kind={s.e.kind}
                data-decision={s.e.decision}
                data-state={s.e.state}
                className={`fw-grid-row fw-ev-row fw-ev-${s.e.action || 'other'}${sel ? ' fw-selected' : ''}${isGone ? ' fw-gone' : ''}`}
                style={{ transform: `translateY(${vi.start}px)`, height: rowPx, width: Math.max(totalW, p.width) }}
                onClick={(e) => p.onSelect(k, e.ctrlKey || e.metaKey || e.shiftKey)}
                onDoubleClick={() => p.onOpen(s, vi.index)}
                onContextMenu={(e) => p.onContext(e, s, null)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') p.onOpen(s, vi.index);
                  // Esc clears a selection first, and says it used the key, so the window stays (A-4481).
                  else if (e.key === 'Escape' && p.selected.size > 0) {
                    e.preventDefault();
                    p.onSelect('', false);
                  }
                }}
              >
                {p.cols.map((c) => (
                  <div
                    key={c.id}
                    role="gridcell"
                    className={`fw-grid-cell${c.addr ? ' fw-addr' : ''}`}
                    style={{ width: ww(c) }}
                    data-column={c.id}
                    onContextMenu={(e) => {
                      e.stopPropagation();
                      p.onContext(e, s, c);
                    }}
                    onDoubleClick={(e) => {
                      const a = c.address?.(s.e);
                      if (a) {
                        e.stopPropagation();
                        p.onOpenAddress(a);
                      }
                    }}
                  >
                    <span className="fw-cell-in">{c.render(s, p.ctx)}</span>
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

export const rowKey = (s: Shown) => `${s.e.source}:${s.e.key}`;

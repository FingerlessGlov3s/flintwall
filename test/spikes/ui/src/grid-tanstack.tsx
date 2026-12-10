import { memo, useMemo, useRef, useSyncExternalStore } from 'react';
import { createSortedRowModel, rowSortingFeature, tableFeatures, useTable } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { COLUMNS, totalWidth, widthOf, type Col } from './columns';
import { setVisibleHint, store, type Row } from './data';
import { ROW_HEIGHT, usePrefs } from './prefs';
import type { GridProps } from './app';

// An experiment flag, for the frame-rate comparison in RESULTS.md.
const OVERSCAN = Number(new URLSearchParams(location.search).get('overscan') ?? 2);
const features = tableFeatures({ rowSortingFeature, sortedRowModel: createSortedRowModel() });

const GridRow = memo(function GridRow({ row, y, widths, index }: { row: Row; y: number; widths: number[]; index: number }) {
  return (
    <div className="fw-grid-row" role="row" aria-rowindex={index + 2} style={{ transform: `translateY(${y}px)`, width: widths.reduce((a, b) => a + b, 0) }}>
      {COLUMNS.map((c: Col, i) => (
        <div key={c.key} role="gridcell" className={`fw-grid-cell${c.right ? ' right' : ''}`} style={{ width: widths[i] }}>
          {c.render(row)}
        </div>
      ))}
    </div>
  );
});

export default function TanstackGrid({ width, height }: GridProps) {
  const rows = useSyncExternalStore(store.subscribe, store.getRows);
  const { density } = usePrefs();
  const comfortable = density === 'comfortable';
  const rowH = ROW_HEIGHT[density];
  const scroller = useRef<HTMLDivElement>(null);

  const columns = useMemo(
    () =>
      COLUMNS.map((c) => ({
        id: c.key,
        header: c.title,
        accessorFn: c.sort ?? ((r: Row) => r.id),
        enableSorting: !!c.sort,
      })),
    [],
  );
  const table = useTable({
    features,
    columns,
    data: rows,
    getRowId: (r: Row) => String(r.id),
  });
  const model = table.getRowModel().rows;

  const v = useVirtualizer({
    count: model.length,
    getScrollElement: () => scroller.current,
    estimateSize: () => rowH,
    overscan: OVERSCAN,
    // The header is sticky inside the scroller, so rows start below it.
    scrollMargin: 0,
    initialRect: { width, height },
  });

  // A density switch changes every row's size at once.
  const lastRowH = useRef(rowH);
  if (lastRowH.current !== rowH) {
    lastRowH.current = rowH;
    v.measure();
  }

  const widths = useMemo(() => {
    const base = COLUMNS.map((c) => widthOf(c, comfortable));
    const sum = totalWidth(comfortable);
    if (width > sum) base[base.length - 1] += width - sum - 1;
    return base;
  }, [width, comfortable]);
  const total = widths.reduce((a, b) => a + b, 0);

  return (
    <div
      ref={scroller}
      className="fw-grid"
      role="grid"
      aria-rowcount={model.length + 1}
      data-testid="grid"
      onScroll={(e) => setVisibleHint(Math.floor(e.currentTarget.scrollTop / rowH))}
    >
      <div className="fw-grid-head" role="row" style={{ width: total }}>
        {COLUMNS.map((c, i) => {
          const col = table.getColumn(c.key);
          const dir = col?.getIsSorted();
          return (
            <div
              key={c.key}
              role="columnheader"
              title={c.hint}
              data-column={c.key}
              aria-sort={dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : undefined}
              className={`fw-grid-cell${c.right ? ' right' : ''}${c.sort ? ' sortable' : ''}`}
              style={{ width: widths[i] }}
              onClick={c.sort ? () => col?.toggleSorting() : undefined}
            >
              {c.title}{dir === 'asc' ? ' ^' : dir === 'desc' ? ' v' : ''}
            </div>
          );
        })}
      </div>
      <div style={{ height: v.getTotalSize(), width: total, position: 'relative' }}>
        {v.getVirtualItems().map((item) => {
          const row = model[item.index];
          if (!row) return null;
          return <GridRow key={row.id} index={item.index} row={row.original} y={item.start} widths={widths} />;
        })}
      </div>
    </div>
  );
}

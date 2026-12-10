import { useMemo, useSyncExternalStore } from 'react';
import { Table, type TableProps } from 'antd';
import { COLUMNS, totalWidth, widthOf } from './columns';
import { setVisibleHint, store, type Row } from './data';
import { HEADER_HEIGHT, ROW_HEIGHT, usePrefs } from './prefs';
import type { GridProps } from './app';

// Not in Ant Design's public types, but it passes through to the virtual list.
// Without it the list estimates row height from a formula that doesn't match
// these tokens, so the scroll height drifts until every row has been measured.
type VirtualExtras = { listItemHeight?: number };

export default function AntdGrid({ width, height }: GridProps) {
  const rows = useSyncExternalStore(store.subscribe, store.getRows);
  const { density } = usePrefs();
  const comfortable = density === 'comfortable';
  const columns = useMemo<TableProps<Row>['columns']>(
    () =>
      COLUMNS.map((c) => ({
        key: c.key,
        title: c.hint ? <span title={c.hint}>{c.title}</span> : c.title,
        width: widthOf(c, comfortable),
        align: c.right ? ('right' as const) : undefined,
        className: c.key === 'spark' ? 'fw-spark-cell' : c.right ? 'fw-right' : undefined,
        ellipsis: c.key !== 'spark',
        sorter: c.sort ? (a: Row, b: Row) => c.sort!(a) - c.sort!(b) : undefined,
        showSorterTooltip: false,
        // Only cells whose row object changed re-render.
        shouldCellUpdate: (a: Row, b: Row) => a !== b,
        render: (_: unknown, r: Row) => c.render(r),
      })),
    [comfortable],
  );
  const x = Math.max(width, totalWidth(comfortable));
  const extras: VirtualExtras = { listItemHeight: ROW_HEIGHT[density] };
  return (
    <div
      className="fw-fill fw-antd-table"
      data-testid="grid"
      onScrollCapture={(e) => setVisibleHint(Math.floor((e.target as HTMLElement).scrollTop / ROW_HEIGHT[density]))}
    >
      <Table<Row>
        virtual
        size="small"
        rowKey="id"
        dataSource={rows}
        columns={columns}
        pagination={false}
        scroll={{ x, y: Math.max(40, height - HEADER_HEIGHT[density]) }}
        {...extras}
      />
    </div>
  );
}

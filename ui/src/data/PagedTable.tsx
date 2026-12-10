import { useEffect, useMemo, useState } from 'react';
import { Button, Input, Select } from 'antd';
import { LeftOutlined, RightOutlined } from '@ant-design/icons';
import type { StatusMeta } from '../schema/types';
import { wordsOf } from '../text/sanitize';
import { t } from '../i18n';
import { RecordTable } from './DataView';
import { choice, rememberChoice } from '../wm/viewopts';

// A long answer as a table a person pages through (A-4661): a filter, a page size, Previous and Next, and where the
// page is, "1-100 of 4,210". The table drives the paging: an action's offset, limit, cursor and filter arguments are
// never form fields. A list of words is one column, named, never a column per character.

export const PAGE_SIZES = [25, 50, 100, 250, 1000];

/** One row of a table answer as a record: a row that is a word (an address, a line) is one column, named. */
export function asRecords(rows: unknown[], column = 'value'): Record<string, unknown>[] {
  return rows.map((r) => (r && typeof r === 'object' && !Array.isArray(r) ? (r as Record<string, unknown>) : { [column]: r }));
}

/** The page's place: "1-100 of 4,210", or "101-200" when the whole count is not known. */
export function placeText(first: number, count: number, total?: number): string {
  const g = (n: number) => n.toLocaleString('en-GB');
  if (count === 0) return total === undefined ? t('page.empty') : t('page.none', { total: g(total) });
  const range = `${g(first + 1)}-${g(first + count)}`;
  return total === undefined ? range : t('page.of', { range, total: g(total) });
}

export interface ServerPaging {
  /** The whole count, where the answer gives it. */
  total?: number;
  offset: number;
  limit: number;
  filter: string;
  /** There is a page after this one (a cursor's answer says so; an offset's is known from total). */
  more?: boolean;
  /** Previous is possible (an offset above 0, or a cursor page with one before it). */
  back?: boolean;
  /** The action takes a filter. */
  filterable?: boolean;
  page: (p: { dir: 'first' | 'prev' | 'next'; limit: number; filter: string }) => void;
}

export function PagedTable({ rows, column, fields, server, testid }: { rows: unknown[]; column?: string; fields?: StatusMeta[]; server?: ServerPaging; testid?: string }) {
  // A table the browser pages opens at the size its user last chose; one the box pages is asked for its first page before it is drawn.
  const [size, setSize] = useState(() => server?.limit ?? (PAGE_SIZES.includes(Number(choice<string>('paged', 'size'))) ? Number(choice<string>('paged', 'size')) : 100));
  const [page, setPage] = useState(0);
  const [filter, setFilter] = useState(server?.filter ?? '');
  const recs = useMemo(() => asRecords(rows, column), [rows, column]);
  // In the browser: the filter is over every column's words, and the page is a slice.
  const local = useMemo(() => {
    if (server) return recs;
    const q = filter.trim().toLowerCase();
    return q ? recs.filter((r) => wordsOf(r).toLowerCase().includes(q)) : recs;
  }, [recs, filter, server]);
  useEffect(() => setPage(0), [filter, size]);
  // A filter typed for the box is sent a moment after the typing stops.
  useEffect(() => {
    if (!server || filter === server.filter) return;
    const id = setTimeout(() => server.page({ dir: 'first', limit: size, filter }), 400);
    return () => clearTimeout(id);
  }, [filter]); // eslint-disable-line react-hooks/exhaustive-deps

  const first = server ? server.offset : page * size;
  const shown = server ? local : local.slice(first, first + size);
  const total = server ? server.total : local.length;
  const more = server ? (server.more ?? (server.total !== undefined && first + shown.length < server.total)) : first + size < local.length;
  const back = server ? (server.back ?? first > 0) : page > 0;
  const cols: StatusMeta[] | undefined = fields ?? (column ? [{ name: column, type: { kind: 'string' } }] : undefined);
  const showFilter = !server || server.filterable;

  return (
    <div className="fw-paged" data-testid={testid ?? 'paged-table'}>
      <div className="fw-paged-bar">
        {showFilter && <Input.Search size="small" allowClear className="fw-paged-filter" placeholder={t('page.filter')} aria-label={t('page.filter')} value={filter} onChange={(e) => setFilter(e.target.value)} data-testid="paged-filter" />}
        <span className="fw-paged-place" data-testid="paged-place" aria-live="polite">
          {placeText(first, shown.length, total)}
        </span>
        <span className="fw-paged-nav">
          <label className="fw-paged-size">
            <span>{t('page.size')}</span>
            <Select
              size="small"
              value={size}
              aria-label={t('page.size')}
              options={PAGE_SIZES.map((n) => ({ value: n, label: String(n) }))}
              onChange={(n: number) => {
                setSize(n);
                if (!server) rememberChoice('paged', 'size', String(n));
                server?.page({ dir: 'first', limit: n, filter });
              }}
              data-testid="paged-size"
            />
          </label>
          <Button size="small" icon={<LeftOutlined />} disabled={!back} onClick={() => (server ? server.page({ dir: 'prev', limit: size, filter }) : setPage((p) => Math.max(0, p - 1)))} data-testid="paged-prev">
            {t('page.prev')}
          </Button>
          <Button size="small" disabled={!more} onClick={() => (server ? server.page({ dir: 'next', limit: size, filter }) : setPage((p) => p + 1))} data-testid="paged-next">
            {t('page.next')} <RightOutlined />
          </Button>
        </span>
      </div>
      <RecordTable rows={shown} fields={cols} testid="action-table" />
    </div>
  );
}

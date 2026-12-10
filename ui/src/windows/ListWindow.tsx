import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { App, Button, Dropdown, Input, Modal, Popconfirm, Space, Tooltip } from 'antd';
import { ArrowDownOutlined, ArrowUpOutlined, CheckCircleOutlined, CheckOutlined, DeleteOutlined, EditOutlined, MoreOutlined, PlusOutlined, ReloadOutlined, RollbackOutlined, StopOutlined, TableOutlined } from '@ant-design/icons';
import { createSortedRowModel, rowSortingFeature, tableFeatures, useTable, type SortingState } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ApiError, del, get, patch, post, rowPath } from '../api/client';
import { candidateStore, ensureCandidate, refreshPending, saveColumnsSoon, useCandidate, useColumnsStore, usePrefs } from '../api/stores';
import { events } from '../api/events';
import { useRefVersion } from '../api/refs';
import { cliForComment } from '../schema/cli';
import { allColumns, decodeColumns, defaultColumns, defaultWidth, headersOf, MIN_COL, putColumns, type ColumnDef, type ColumnState } from '../schema/columns';
import { isAddress, isMonoColumn, meansSomething, secretInfo } from '../schema/form';
import { mergedParts, mergedText } from '../schema/merged';
import { formatStatus } from '../schema/status';
import type { ActionMeta, FieldMeta, ObjectMeta, Row } from '../schema/types';
import { t, type Key } from '../i18n';
import { Text } from '../text/Text';
import { wm } from '../wm/store';
import { openRowWindow } from './open';
import { ActionPanel, actionsFor, menuEntries } from './Actions';
import { MenuButton } from './ActionMenu';
import { orderedActions } from './actionlayout';
import { useSession } from '../api/session';
import { dataChanged, onDataChanged } from './bus';
import { CopyCLI } from './CopyCLI';
import { stableOrder, useCadence, useSeen } from './live';
import { useLive } from '../api/useLive';
import { StatusValue } from './StatusView';
import { RowGraph } from '../special/traffic/Spark2';
import { addressesIn, openCtx, type CtxEnv, type CtxTarget } from '../ctx/registry';
import { isAddressText, moveRow } from '../ctx/providers';
import { linkName } from '../special/traffic/history';
import { showField, useFocusField } from '../search/focus';
import { isRefLike, RefCell, refText, refTargetOf } from './RefCell';
import { ObjectRefCell, objectRefName, splitObjectRef } from './ObjectRefCell';
import { ZoneChip } from '../fw/bits';
import { LastHit } from '../fw/LastHit';
import { derivedStatus, emptyColumns } from './derived';
import { madeBy } from './madeby';
import { appliesTo, rowActionsFor, runRowAction } from './rowactions';

/** A list window's own state, kept with the layout and in views: its filter (A-4360). */
export function listArg(arg: string | undefined): { filter: string } {
  try {
    const j = arg ? JSON.parse(arg) : {};
    return { filter: typeof j.filter === 'string' ? j.filter : '' };
  } catch {
    return { filter: '' };
  }
}

/** What a list's row is, for its right-click menu: an interface, a rule of an ordered list, a zone, and a row. */
export function rowTargets(o: ObjectMeta, row: Row, sel: string): CtxTarget[] {
  const out: CtxTarget[] = [];
  const name = typeof row.name === 'string' ? row.name : sel;
  // A row of the Interfaces window: its Edit first, then what the interface itself offers (A-5053).
  if (o.path === '/interface') out.push({ type: 'row', path: o.path, sel, row });
  if ((o.path === '/interface' || (o.path.startsWith('/interface/') && !o.view)) && !o.path.endsWith('/session')) {
    const n = linkName(o.path, row, sel);
    if (n) out.push({ type: 'interface', name: n, path: o.path, sel });
  }
  if (o.kind === 'ordered' && !o.view) out.push({ type: 'rule', path: o.path, sel, name, disabled: row.disabled === true });
  if (o.path === '/firewall/zone') out.push({ type: 'zone', name });
  if (o.path !== '/interface') out.push({ type: 'row', path: o.path, sel, row });
  return out;
}

interface StatusRow {
  id: string;
  status?: Record<string, unknown>;
  problems?: { message?: string }[];
}

interface EffRow {
  id: string;
  owner?: string;
  fields?: Record<string, { value: unknown; provenance: string }>;
}

export interface Line {
  row: Row;
  status?: Record<string, unknown>;
  /** The running row, when the candidate changes this one: the old values a hover shows. */
  running?: Row;
  pending: 'added' | 'changed' | 'removed' | '';
  /** Who published the row, for a row a subsystem or addon made (dynamic). */
  owner?: string;
  /** Fields whose value an owner holds through the managed layer. */
  managed?: string[];
  /** The row has gone while the table was held still. */
  gone?: boolean;
}

const POLL_MS = 1000;
const PAGE = 200;
/** The chooser's key for the flags column, which is not a field. */
const FLAGS_KEY = '@flags';
const features = tableFeatures({ rowSortingFeature, sortedRowModel: createSortedRowModel() });

/** A value as something to sort by: numbers as numbers, the rest as text. */
function sortKey(v: unknown): string | number {
  return typeof v === 'number' ? v : v === undefined || v === null ? '' : typeof v === 'string' ? v : JSON.stringify(v);
}
const ROW_PX = { compact: 24, comfortable: 32 } as const;

/** The selector a row is reached by: its key's value, or its id; for a view, its view key. */
export function selectorOf(o: ObjectMeta, r: Row): string {
  const keyName = o.view ? (o['view-key'] ?? o.key) : o.key;
  const k = keyName ? r[keyName] : undefined;
  return (typeof k === 'string' || typeof k === 'number') && k !== '' ? String(k) : String(r.id ?? '');
}

/** The candidate's rows against the running ones: which are added, changed or removed. */
export function diffRows(candidate: Row[], running: Row[]): Line[] {
  const before = new Map(running.map((r) => [r.id, r]));
  const out: Line[] = candidate.map((r) => {
    const old = before.get(r.id);
    before.delete(r.id);
    if (!old) return { row: r, pending: 'added' };
    return JSON.stringify(old) === JSON.stringify(r) ? { row: r, pending: '' } : { row: r, running: old, pending: 'changed' };
  });
  for (const r of before.values()) out.push({ row: r, running: r, pending: 'removed' });
  return out;
}

/** Rows published by others (in the effective view, not the config), and the managed fields of the rest. */
export function withEffective(lines: Line[], eff: EffRow[]): Line[] {
  const byId = new Map(eff.map((e) => [e.id, e]));
  const out = lines.map((l) => {
    const e = byId.get(String(l.row.id));
    const managed = Object.entries(e?.fields ?? {})
      .filter(([, v]) => v.provenance?.startsWith('managed:'))
      .map(([k]) => k);
    return managed.length ? { ...l, managed } : l;
  });
  const have = new Set(lines.map((l) => String(l.row.id)));
  for (const e of eff) {
    if (!e.owner || have.has(e.id)) continue;
    const row: Row = { id: e.id };
    for (const [k, v] of Object.entries(e.fields ?? {})) if (v.provenance !== 'default') row[k] = v.value;
    out.push({ row, pending: '', owner: e.owner });
  }
  return out;
}

/** The row flags (06-webui.md, List window): disabled, running, slave, dynamic, managed, pending. Letters and words both.
 * An object that reports flags of its own (the kernel's words on a route) has them in the same column, after the
 * letters, as words: one Flags column from both sources (A-4885). */
export function flagsOf(l: Line, status?: Record<string, unknown>, withOwn = true): { letters: string; words: string[]; own: string[] } {
  const f: [boolean, string, Key][] = [
    [l.row.disabled === true, 'D', 'list.flag.disabled'],
    [status?.running === true || status?.active === true, 'R', 'list.flag.running'],
    [status?.slave === true, 'S', 'list.flag.slave'],
    [!!l.owner || status?.dynamic === true, 'Y', 'list.flag.dynamic'],
    [!!l.managed?.length, 'M', 'list.flag.managed'],
    [!!l.pending, 'P', `list.flag.${l.pending || 'changed'}` as Key],
    [!!l.gone, 'G', 'list.flag.gone'],
    // A route's check: C while it passes, F while it fails and holds the route out. Nothing for no check or one that has
    // not answered yet, so a mark is never a guess (A-5441).
    [status?.['check-state'] === 'up', 'C', 'list.flag.check-up'],
    [status?.['check-state'] === 'down', 'F', 'list.flag.check-down'],
  ];
  const on = f.filter(([b]) => b);
  const raw = status?.flags;
  const own = !withOwn ? [] : Array.isArray(raw) ? raw.map(String) : typeof raw === 'string' && raw ? raw.split(/[\s,]+/).filter(Boolean) : [];
  return { letters: on.map(([, c]) => c).join(''), words: on.map(([, , k]) => (k === 'list.flag.dynamic' ? t(k, { owner: madeBy(l.owner ?? (typeof status?.owner === 'string' ? status.owner : '')) }) : t(k))), own };
}

function cellValue(o: ObjectMeta, c: ColumnDef, l: Line): unknown {
  if (c.status) return (o.view ? l.row[c.name] : l.status?.[c.name]) ?? derivedStatus(o, c.name, l.row);
  if (c.parts) return mergedText(o, c.parts, l.row) || undefined;
  if (!applying(o, c, l)) return undefined;
  return l.row[c.name];
}

/** Whether a field's column has something to say for the row: where its conditions fail (reject-with on a rule
 * that accepts) the cell is blank, never the default, as the value does nothing there (A-4544). */
function applying(o: ObjectMeta, c: ColumnDef, l: Line): boolean {
  if (c.status || c.parts || !c.meta || !('impact' in c.meta)) return true;
  return meansSomething(c.meta as FieldMeta, l.row, o);
}

/** A field column's value for a row, its default where unset, or nothing where it does not apply. */
function shownValue(o: ObjectMeta, c: ColumnDef, l: Line, f: FieldMeta | undefined): unknown {
  const v = cellValue(o, c, l);
  if (v !== undefined || c.status || c.parts || !applying(o, c, l)) return v;
  return f?.default;
}

/**
 * What a window that wraps a list adds to it (the Interfaces window, a tunnel's Peers tab): a filter on the rows, a row a new one starts from, the columns it opens with and how a cell or a header
 * reads. The list keeps everything else of its own: staging, confirmations, columns, sorting, live status.
 */
export interface ListExtras {
  rowFilter?: (row: Row) => boolean;
  addFill?: Row;
  columns?: string[];
  headers?: Record<string, string>;
  cell?: (c: ColumnDef, l: Line) => ReactNode | undefined;
  /** What the window keeps in its argument beside the filter (the Interfaces window's scope). */
  argExtra?: Record<string, unknown>;
  onRows?: (rows: Row[]) => void;
  /** Names the rows of this window for the tour and the tests. */
  scope?: string;
  /** The count line counts the rows the filter lets through, not every row read (a tunnel's peers are not all the peers). */
  scopedTotal?: boolean;
  /** Widths for columns the user has not sized, in pixels, by column id. */
  widths?: Record<string, number>;
  /** Rows two lines tall: a column that does not fit is said under the name, in the second line (the peers table, A-5266). */
  tall?: boolean;
  /** Status fields to read though no column shows them: what a folded column says under the name. */
  statusWith?: string[];
  /** A view the window lets the user add to (through New) does not say it is read only. */
  hideReadonly?: boolean;
}

// A generated list window: any collection in the schema, its rows from the core (a view's in pages by its key),
// live status polled while the window is seen, the columns the user chose, and rows with pending changes marked,
// the old value on hover (06-webui.md, The two window types).
export function ListWindow({ object: o, width, height, winId, extras = {} }: { object: ObjectMeta; width: number; height: number; winId?: number; extras?: ListExtras }) {
  const { message } = App.useApp();
  const cand = useCandidate();
  const prefs = usePrefs();
  const colStore = useColumnsStore();
  useRefVersion();
  const seen = useSeen(winId);
  const cadence = useCadence(winId);
  const [lines, setLines] = useState<Line[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [filter, setFilterState] = useState(() => listArg(winId !== undefined ? wm.spec(winId)?.arg : undefined).filter);
  // The filter is the window's own state: kept with the layout, so a view and a pop-out have it.
  const setFilter = (f: string) => {
    setFilterState(f);
    if (winId !== undefined) wm.setArg(winId, f || extras.argExtra ? JSON.stringify({ ...extras.argExtra, ...(f ? { filter: f } : {}) }) : '');
  };
  // The search (Ctrl+K) asking for a field: its column is shown for now (not kept) and brought into view.
  const [focusField, doneFocus] = useFocusField(winId);
  const [extraCol, setExtraCol] = useState('');
  const root = useRef<HTMLDivElement>(null);
  const [selected, setSelected] = useState<string | null>(null);
  // Rows selected beside the one (Ctrl or Shift and click), for the row actions that act on all of them (A-5460).
  const [also, setAlso] = useState<string[]>([]);
  const [status, setStatus] = useState<Map<string, StatusRow>>(new Map());
  const [statusError, setStatusError] = useState('');
  const [more, setMore] = useState<{ next: string; total?: number } | null>(null);
  const [hover, setHover] = useState(false);
  const [action, setAction] = useState<ActionMeta | null>(null);
  const [comment, setComment] = useState<string | null>(null);
  const isView = !!o.view;
  const paged = isView && !!o['view-key'];
  const fieldMeta = useMemo(() => new Map((o.fields ?? []).map((f) => [f.name, f])), [o]);

  // Columns: the user's choice for this path, from ui-state, or the defaults.
  const defs = useMemo(() => allColumns(o), [o]);
  const headers = useMemo(() => new Map([...headersOf(defs), ...Object.entries(extras.headers ?? {})]), [defs, extras.headers]);
  const known = useMemo(() => new Set(defs.map((d) => d.id)), [defs]);
  const savedCols = useMemo(() => {
    for (const e of colStore.entries) {
      const s = decodeColumns(e, o.path, known);
      if (s) return s;
    }
    return null;
  }, [colStore.entries, o.path, known]);
  const [colState, setColState] = useState<ColumnState>(() => savedCols ?? { cols: extras.columns?.filter((c) => known.has(c)) ?? defaultColumns(o), widths: {} });
  useEffect(() => {
    if (savedCols) setColState(savedCols);
  }, [savedCols]);
  const storeCols = (s: ColumnState) => {
    setColState(s);
    saveColumnsSoon(putColumns(colStore.entries, o.path, s));
  };
  const sortState: SortingState = colState.sort ? [{ id: colState.sort.id, desc: colState.sort.desc }] : [];
  // A view pages in the core, so the core sorts it, by the fields it can sort by; anything else sorts here.
  const serverSort = paged && !!colState.sort && (o.sort ?? []).includes(colState.sort.id.replace(/^status:/, ''));

  // The candidate is read when the load runs, not when it was made: an event may run an older load after a
  // discard, and a candidate that is gone (committed or discarded elsewhere) means the running rows only.
  const load = useCallback(
    async (after?: string) => {
      try {
        if (isView) {
          const q = new URLSearchParams();
          if (paged) {
            q.set('limit', String(PAGE));
            if (after) q.set('after', after);
            if (serverSort && colState.sort) q.set('sort', `${colState.sort.desc ? '-' : ''}${colState.sort.id.replace(/^status:/, '')}`);
          }
          const out = await get<{ rows: Row[]; more?: boolean; next?: string; total?: number }>(`/rest${o.path}${q.size ? `?${q}` : ''}`);
          const rows = (out.rows ?? []).map((r) => ({ row: { ...r, id: selectorOf(o, r) }, pending: '' as const }));
          setLines((ls) => (after ? [...ls, ...rows] : rows));
          setMore(out.more && out.next ? { next: out.next, total: out.total } : null);
          setError('');
          return;
        }
        const running = (await get<{ rows: Row[] }>(`/rest${o.path}`)).rows ?? [];
        const id = candidateStore.get().id;
        let candidate = running;
        if (id) {
          try {
            candidate = (await get<{ rows: Row[] }>(`/rest${o.path}`, { candidate: id })).rows ?? [];
          } catch (e) {
            if (!(e instanceof ApiError && e.status === 404)) throw e;
            if (candidateStore.get().id === id) candidateStore.set({ id: '', pending: 0 });
          }
        }
        const eff = (await get<{ rows: EffRow[] }>(`/rest${o.path}?view=effective`, { background: true }).catch(() => ({ rows: [] as EffRow[] }))).rows ?? [];
        setLines(withEffective(diffRows(candidate, running), eff));
        setError('');
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setLoading(false);
      }
      // cand.id is listed so a new or ended candidate reloads the rows.
    },
    [o, cand.id, isView, paged, serverSort, colState.sort],
  );

  useEffect(() => {
    void load();
    const off1 = onDataChanged((p) => p === o.path && void load());
    const off2 = events.on((m) => !isView && (m.type === 'candidate' || m.type === 'commit') && void load());
    return () => {
      off1();
      off2();
    };
  }, [load, o.path, isView]);

  // Status: only while this window is seen (mounted, not minimised, not covered, the page visible), once a
  // second, background, and only the columns shown (fields=).
  // What a column folded under another needs is read too (extras.statusWith).
  const shownStatus = [...colState.cols.filter((c) => c.startsWith('status:')).map((c) => c.slice(7)), ...(extras.statusWith ?? [])].filter((v, i, a) => a.indexOf(v) === i);
  // The R flag needs the status's running where the object has it, even with no status column shown.
  const hasRunning = (o.status ?? []).some((x) => x.name === 'running');
  // An object's own flags are read for the Flags column, which is theirs (A-4885).
  const hasOwnFlags = !isView && (o.status ?? []).some((x) => x.name === 'flags' || x.name === 'check-state');
  const wantStatus = !isView && (shownStatus.length > 0 || ((hasRunning || hasOwnFlags) && colState.flags !== false)) && seen;
  // A last hit is said with its companions: how near, since when watched, and hit before then (A-4722).
  const hitParts = (p: string) => (shownStatus.includes(`${p}last-hit`) ? [`${p}last-hit-within`, `${p}last-hit-since`, `${p}last-hit-before`] : []);
  const fieldsParam = [...shownStatus, ...(hasRunning ? ['running'] : []), ...((o.status ?? []).some((x) => x.name === 'flags') && !isView ? ['flags'] : []), ...(hasOwnFlags && (o.status ?? []).some((x) => x.name === 'check-state') ? ['check-state'] : []), ...(shownStatus.includes('rate-history') ? ['rx-rate', 'tx-rate'] : []), ...(shownStatus.includes('last-handshake') ? ['last-handshake-age'] : []), ...hitParts(''), ...hitParts('default-')].filter((v, i, a) => a.indexOf(v) === i).join(',');
  // Pushed over the event socket while it is open, polled while it is not (A-4737): the same read either way.
  const live = useLive<{ rows?: StatusRow[] }>(wantStatus ? `/rest${o.path}?view=status&fields=${encodeURIComponent(fieldsParam)}` : null, wantStatus, POLL_MS * cadence);
  useEffect(() => {
    if (live.v) setStatus(new Map((live.v.rows ?? []).map((r) => [r.id, r])));
    setStatusError(live.err);
  }, [live.v, live.err]);

  // The default columns leave out a field no row has a value in; the user's own choice is kept as it is (A-4503).
  const empty = useMemo(() => (savedCols || isView ? new Set<string>() : emptyColumns(o, colState.cols, lines.map((l) => l.row))), [savedCols, isView, o, colState.cols, lines]);
  const cols = useMemo(() => {
    const byId = new Map(defs.map((d) => [d.id, d]));
    const ids = extraCol && !colState.cols.includes(extraCol) && byId.has(extraCol) ? [...colState.cols, extraCol] : colState.cols;
    return ids.filter((id) => !empty.has(id) || id === extraCol).map((id) => byId.get(id)).filter((c): c is ColumnDef => !!c);
  }, [defs, colState.cols, extraCol, empty]);
  useEffect(() => {
    if (!focusField) return;
    const id = defs.some((d) => d.id === focusField) ? focusField : defs.some((d) => d.id === `status:${focusField}`) ? `status:${focusField}` : '';
    if (id) setExtraCol(id);
    // After the column is drawn: bring its header into view, and mark it.
    const tm = setTimeout(() => {
      if (root.current && id) showField(root.current, id);
      doneFocus();
    }, 60);
    return () => clearTimeout(tm);
  }, [focusField, defs]);
  const widthOf = (c: ColumnDef) => colState.widths[c.id] ?? extras.widths?.[c.id] ?? defaultWidth(c, prefs.density, o.key, headers.get(c.id) ?? c.name);

  const data = useMemo(() => lines.map((l) => ({ ...l, status: status.get(String(l.row.id))?.status })), [lines, status]);
  const textOf = (c: ColumnDef, l: Line): string => {
    const v = shownValue(o, c, l, fieldMeta.get(c.name));
    if (c.parts) return typeof v === 'string' ? v : '';
    if (refTargetOf(c.type)) return refText(c.type, v);
    const oref = splitObjectRef(v);
    if (oref) return `${oref.path} ${objectRefName(oref.path, oref.id) ?? ''}`.trim();
    if (secretInfo(v)) return secretInfo(v)!['is-set'] ? t('form.secret.set') : '';
    return formatStatus(c.type, v, true)?.text ?? '';
  };
  const shownLines = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const scoped = extras.rowFilter ? data.filter((l) => extras.rowFilter!(l.row)) : data;
    if (!q) return scoped;
    return scoped.filter((l) => cols.some((c) => textOf(c, l).toLowerCase().includes(q)) || JSON.stringify(l.row).toLowerCase().includes(q));
    // textOf reads the reference names, which useRefVersion re-renders for
  }, [data, filter, cols, extras.rowFilter]);
  useEffect(() => extras.onRows?.(lines.map((l) => l.row)), [lines]);

  const columns = useMemo(() => cols.map((c) => ({ id: c.id, header: headers.get(c.id) ?? c.name, accessorFn: (l: Line) => sortKey(shownValue(o, c, l, fieldMeta.get(c.name))), enableSorting: true })), [cols, o, fieldMeta, headers]);
  const table = useTable({
    features,
    columns,
    data: shownLines,
    getRowId: (l: Line) => String(l.row.id),
    state: { sorting: serverSort ? [] : sortState },
    onSortingChange: () => {},
  });
  const sortedRows = table.getRowModel().rows;

  // Rows hold still under the pointer and while one is selected (06-webui.md, Live tables).
  const frozen = hover || selected !== null;

  const prevOrder = useRef<string[]>([]);
  const lastLines = useRef(new Map<string, Line>());
  const goneLines = useRef(new Map<string, Line>());
  const byId = new Map(sortedRows.map((r) => [r.id, r.original]));
  const { order, gone } = stableOrder(prevOrder.current, sortedRows.map((r) => r.id), frozen);
  for (const id of gone) if (!goneLines.current.has(id)) goneLines.current.set(id, { ...(lastLines.current.get(id) ?? { row: { id }, pending: '' }), gone: true });
  if (!frozen) {
    goneLines.current.clear();
    lastLines.current.clear();
  }
  for (const r of sortedRows) lastLines.current.set(r.id, r.original);
  prevOrder.current = order;
  const drawn: Line[] = order.map((id) => byId.get(id) ?? goneLines.current.get(id)).filter((l): l is Line => !!l);
  const [scrollX, setScrollX] = useState(0);

  const scroller = useRef<HTMLDivElement>(null);
  const rowPx = ROW_PX[prefs.density] * (extras.tall ? 2 : 1);
  const virt = useVirtualizer({ count: drawn.length, getScrollElement: () => scroller.current, estimateSize: () => rowPx, overscan: 6 });
  useEffect(() => virt.measure(), [rowPx, virt]);
  // A view's next page is read as its end comes into sight.
  const items = virt.getVirtualItems();
  const lastIndex = items.length ? items[items.length - 1].index : 0;
  useEffect(() => {
    if (more && lastIndex >= drawn.length - 20) void load(more.next);
  }, [lastIndex, more, drawn.length, load]);

  const sel = lines.find((l) => String(l.row.id) === selected);
  const selName = sel ? selectorOf(o, sel.row) : '';
  const openRow = (l: Line) => !l.gone && l.pending !== 'removed' && openRowWindow(o.path, selectorOf(o, l.row), l.row);

  const act = async (fn: (cid: string) => Promise<unknown>) => {
    try {
      await fn(await ensureCandidate());
      dataChanged(o.path);
      void refreshPending();
    } catch (e) {
      message.error(e instanceof Error ? e.message : String(e));
    }
  };
  const canDisable = fieldMeta.has('disabled');
  const canComment = fieldMeta.has('comment');
  const ordered = o.kind === 'ordered';
  const editable = !isView && !sel?.owner && !sel?.gone;
  const move = (dir: -1 | 1) => {
    if (!sel) return;
    const i = drawn.findIndex((l) => l === sel || String(l.row.id) === selected);
    const other = drawn[i + dir];
    if (!other) return;
    void act((cid) => post(`${rowPath(o.path, String(sel.row.id))}/move`, dir < 0 ? { before: String(other.row.id) } : { after: String(other.row.id) }, { candidate: cid }));
  };
  const objActions = actionsFor(o, 'object');
  const rowActs = rowActionsFor(o, useSession().self?.access);
  const pickedRows = [...new Set([...(selected ? [selected] : []), ...also])].flatMap((p) => {
    const x = lines.find((l) => String(l.row.id) === p);
    return x && !x.gone ? [x.row] : [];
  });
  const perms = useSession().self?.permissions;

  // A view sorts in the core by the fields it declares (o.sort); any other column sorts the rows read so far.
  const toggleSort = (c: ColumnDef) => {
    const cur = colState.sort;
    const next = !cur || cur.id !== c.id ? { id: c.id, desc: false } : !cur.desc ? { id: c.id, desc: true } : undefined;
    storeCols({ ...colState, sort: next });
  };

  // Column resizing: drag a header's right edge. The width is the user's and is kept with the columns.
  const resizing = useRef<{ id: string; x: number; w: number } | null>(null);
  const [liveW, setLiveW] = useState<Record<string, number>>({});
  const startResize = (e: React.PointerEvent, c: ColumnDef) => {
    e.stopPropagation();
    e.preventDefault();
    resizing.current = { id: c.id, x: e.clientX, w: widthOf(c) };
    (e.target as HTMLElement).setPointerCapture(e.pointerId);
  };
  const onResize = (e: React.PointerEvent) => {
    const r = resizing.current;
    if (!r) return;
    setLiveW({ [r.id]: Math.max(MIN_COL, Math.round(r.w + e.clientX - r.x)) });
  };
  const endResize = () => {
    const r = resizing.current;
    resizing.current = null;
    if (r && liveW[r.id]) storeCols({ ...colState, widths: { ...colState.widths, [r.id]: liveW[r.id] } });
    setLiveW({});
  };
  const w = (c: ColumnDef) => liveW[c.id] ?? widthOf(c);

  // The flags column: the user's choice, or shown when some row has a flag (a column empty on every row is left
  // out, as the field columns are); a row's marks are letters, each with its word on hover.
  // A view's rows carry their status in the row; any other list's is read beside it.
  const flagStatus = (l: Line) => (o.view ? (l.row as Record<string, unknown>) : l.status);
  // A view whose booleans are the marks (the interfaces) has no words of its own to add.
  const ownFlags = o.path !== '/interface';
  const flagsOn = colState.flags ?? data.some((l) => { const x = flagsOf(l, flagStatus(l), ownFlags); return x.letters !== '' || x.own.length > 0; });
  const flagsLen = flagsOn ? Math.max(0, ...data.map((l) => { const x = flagsOf(l, flagStatus(l), ownFlags); return x.letters.length * 14 + (x.own.length ? x.own.reduce((a, wd) => a + wd.length * 7.5 + 16, 8) : 0); })) : 0;
  const flagsW = flagsOn ? Math.max(44, 12 + flagsLen) : 0;
  const toolbarH = 34;
  const headH = ROW_PX[prefs.density];
  const bodyH = Math.max(0, height - toolbarH - headH - (error || statusError ? 24 : 0));
  const totalW = flagsW + cols.reduce((a, c) => a + w(c), 0);

  const chooser = {
    items: [{ key: FLAGS_KEY, label: <span title={t('list.flags.header')}>{t('list.flags.show')}</span> }, ...defs.map((d) => ({ key: d.id, label: <span className={d.status ? 'fw-col-status' : d.parts ? 'fw-col-merged' : undefined} title={d.parts ? d.help : undefined}>{d.status ? `${d.name} (${t('list.status-word')})` : d.parts ? `${d.name} (${t('list.merged-word')})` : d.name}</span> }))],
    selectable: true,
    multiple: true,
    selectedKeys: [...(flagsOn ? [FLAGS_KEY] : []), ...colState.cols],
    // A column chosen goes at the end: the order shown so far, the schema's or the user's, is kept (A-4545).
    onSelect: ({ key }: { key: string }) => (key === FLAGS_KEY ? storeCols({ ...colState, flags: true }) : storeCols({ ...colState, cols: [...colState.cols.filter((c) => c !== key), key] })),
    onDeselect: ({ key }: { key: string }) => (key === FLAGS_KEY ? storeCols({ ...colState, flags: false }) : storeCols({ ...colState, cols: colState.cols.filter((c) => c !== key) })),
  };

  const renderCell = (c: ColumnDef, l: Line): ReactNode => {
    const own = extras.cell?.(c, l);
    if (own !== undefined) return own;
    const v = cellValue(o, c, l);
    if (c.status && c.name === 'rate-history') return <RowGraph k={`${o.path}:${String(l.row.id)}`} st={l.status as Record<string, unknown> | undefined} />;
    // A row's last hit says never or before, with since when, where it has no time (A-4722).
    if (c.status && (c.name === 'last-hit' || c.name === 'default-last-hit')) return <LastHit s={l.status as Record<string, unknown> | undefined} prefix={c.name === 'default-last-hit' ? 'default-' : ''} />;
    if (c.status && (o.view ? l.row[c.name] : l.status?.[c.name]) === undefined && v !== undefined)
      return (
        <span className="fw-derived" data-testid="derived" title={t('list.derived')}>
          <Text value={String(v)} />
        </span>
      );
    if (c.status) return <StatusValue type={c.type} value={v} cell name={c.name === 'owner' ? 'owner' : undefined} />;
    if (c.parts) {
      const ps = mergedParts(o, c.parts, l.row);
      return (
        <span className="fw-merged" title={typeof v === 'string' ? v : undefined} data-testid="merged-cell">
          {ps.map((p) => (
            <span key={p.field} className={`fw-mpart${p.name ? ' fw-mpart-name' : ''}`} data-field={p.field}>
              {p.label && <span className="fw-mpart-label">{p.label} </span>}
              <Text value={p.text} />
            </span>
          ))}
        </span>
      );
    }
    const f = fieldMeta.get(c.name);
    const shownV = shownValue(o, c, l, f);
    const old = l.pending === 'changed' && JSON.stringify(l.running?.[c.name]) !== JSON.stringify(l.row[c.name]) ? (l.running?.[c.name] ?? f?.default ?? null) : undefined;
    const text = textOf(c, l);
    const managed = l.managed?.includes(c.name);
    // A zone is its chip, its colour and its name, as every other window draws it; the colour column keeps the word.
    if (o.path === '/firewall/zone' && c.name === 'name' && typeof shownV === 'string' && shownV) {
      const own = l.row.color;
      return (
        <span className={`${old !== undefined ? 'fw-was' : ''}${managed ? ' fw-managed' : ''}`}>
          <ZoneChip name={shownV} color={typeof own === 'string' ? own : undefined} />
        </span>
      );
    }
    return (
      <span className={`${v === undefined ? 'fw-unset' : ''}${old !== undefined ? ' fw-was' : ''}${managed ? ' fw-managed' : ''}${c.type.kind === 'enum' ? semClass(shownV) : ''}`} title={old !== undefined ? t('list.was', { v: old === null ? t('form.unset') : refTargetOf(c.type) ? refText(c.type, old) : JSON.stringify(old) }) : isAddress(c.type) ? text : undefined}>
        {isRefLike(c.type) && shownV !== undefined && shownV !== null ? <RefCell type={c.type} value={shownV} /> : splitObjectRef(shownV) ? <ObjectRefCell value={String(shownV)} /> : secretInfo(shownV) ? <Text value={text} /> : <Text value={formatStatus(c.type, shownV, true)?.text ?? ''} untrusted={c.type.untrusted} />}
      </span>
    );
  };

  return (
    <div className="fw-list" ref={root} data-testid="list-window" data-path={o.path} data-seen={seen ? '1' : '0'}{...(extras.scope ? { 'data-scope': extras.scope } : {})}>
      <div className="fw-toolbar">
        <Space size={4}>
          {!isView && (
            <>
              <Tooltip title={t('list.add')}>
                <Button size="small" icon={<PlusOutlined />} aria-label={t('list.add')} onClick={() => wm.open({ kind: 'object', path: o.path, ...(extras.addFill ? { arg: JSON.stringify(extras.addFill) } : {}) })} data-testid="list-add" />
              </Tooltip>
              <Popconfirm title={t('list.remove.confirm', { row: typeof sel?.row.name === 'string' && sel.row.name ? sel.row.name : selName })} disabled={!sel || !editable} onConfirm={() => sel && act((cid) => del(rowPath(o.path, String(sel.row.id)), { candidate: cid }))}>
                <Button size="small" icon={<DeleteOutlined />} aria-label={t('list.remove')} disabled={!sel || sel.pending === 'removed' || !editable} data-testid="list-remove" />
              </Popconfirm>
            </>
          )}
          {canDisable && !isView && (
            <>
              <Tooltip title={t('list.enable')}>
                <Button size="small" icon={<CheckCircleOutlined />} aria-label={t('list.enable')} disabled={!sel || sel.row.disabled !== true || !editable} onClick={() => sel && act((cid) => patch(rowPath(o.path, String(sel.row.id)), { disabled: null }, { candidate: cid }))} data-testid="list-enable" />
              </Tooltip>
              <Tooltip title={t('list.disable')}>
                <Button size="small" icon={<StopOutlined />} aria-label={t('list.disable')} disabled={!sel || sel.row.disabled === true || !editable} onClick={() => sel && act((cid) => patch(rowPath(o.path, String(sel.row.id)), { disabled: true }, { candidate: cid }))} data-testid="list-disable" />
              </Tooltip>
            </>
          )}
          {canComment && !isView && (
            <Tooltip title={t('list.comment')}>
              <Button size="small" icon={<EditOutlined />} aria-label={t('list.comment')} disabled={!sel || !editable} onClick={() => setComment(typeof sel?.row.comment === 'string' ? sel.row.comment : '')} data-testid="list-comment" />
            </Tooltip>
          )}
          {ordered && !isView && (
            <>
              <Tooltip title={t('list.move.up')}>
                <Button size="small" icon={<ArrowUpOutlined />} aria-label={t('list.move.up')} disabled={!sel || !editable || frozenSortConflict(colState)} onClick={() => move(-1)} data-testid="list-move-up" />
              </Tooltip>
              <Tooltip title={t('list.move.down')}>
                <Button size="small" icon={<ArrowDownOutlined />} aria-label={t('list.move.down')} disabled={!sel || !editable || frozenSortConflict(colState)} onClick={() => move(1)} data-testid="list-move-down" />
              </Tooltip>
            </>
          )}
          {rowActs.map((a) => {
            const n = appliesTo(a, pickedRows).length;
            const text = n > 1 ? t(a.labelMany, { n }) : t(a.label);
            return (
              <Tooltip key={a.action} title={t(a.action === 'acknowledge' ? 'row.ack.help' : 'row.unack.help')}>
                <Button
                  size="small"
                  icon={a.action === 'acknowledge' ? <CheckOutlined /> : <RollbackOutlined />}
                  disabled={n === 0}
                  data-testid={a.testid}
                  onClick={() =>
                    void runRowAction(o.path, a, pickedRows).then((res) => res.failed.forEach((f) => void message.error(t('row.failed', { action: t(a.label), id: f.id, error: f.error }))))
                  }
                >
                  {text}
                </Button>
              </Tooltip>
            );
          })}
          <Tooltip title={t('list.reload')}>
            <Button size="small" icon={<ReloadOutlined />} aria-label={t('list.reload')} onClick={() => void load()} />
          </Tooltip>
          <Dropdown menu={chooser} trigger={['click']} overlayClassName="fw-chooser">
            <Button size="small" icon={<TableOutlined />} aria-label={t('list.columns')} title={t('list.columns')} data-testid="list-columns" />
          </Dropdown>
          {objActions.length > 0 && (
            <MenuButton
              label={t('list.actions')}
              ariaLabel={t('action.menu.aria')}
              icon={<MoreOutlined />}
              testid="list-actions"
              entries={menuEntries(orderedActions(objActions), perms, action?.name)}
              onPick={(k) => setAction(objActions.find((a) => a.name === k) ?? null)}
            />
          )}
        </Space>
        <Input size="small" allowClear placeholder={t('list.filter')} aria-label={t('list.filter')} value={filter} onChange={(e) => setFilter(e.target.value)} className="fw-filter" data-testid="list-filter" />
        <span className="fw-count" data-testid="list-count">
          {loading ? t('list.loading') : more ? t('list.count-more', { n: shownLines.length, total: more.total ?? lines.length }) : t('list.count', { n: shownLines.length, total: extras.scopedTotal && extras.rowFilter ? lines.filter((l) => extras.rowFilter!(l.row)).length : lines.length })}
        </span>
        {isView && !extras.hideReadonly && <span className="fw-note fw-readonly" data-testid="list-readonly" title={t('list.readonly.help')}>{t('list.readonly')}</span>}
        {frozen && <span className="fw-note fw-held" data-testid="list-held" title={t('list.held.help')}>{t('list.held')}</span>}
      </div>
      {action && (
        // The list's action runs in a panel under its toolbar, inside this window, never a dialog (A-4854).
        <div className="fw-list-action">
          <ActionPanel key={action.name} o={o} a={action} winId={`list-${o.path}`} onClose={() => setAction(null)} />
        </div>
      )}
      {error && (
        <div className="fw-list-error" role="alert">
          {error}
        </div>
      )}
      {statusError && !error && (
        <div className="fw-list-error" role="status">
          {t('list.status-failed', { error: statusError })}
        </div>
      )}
      <div className="fw-grid" role="grid" aria-rowcount={drawn.length} aria-label={o.title} onPointerMove={onResize} onPointerUp={endResize}>
        <div className="fw-grid-head" role="row">
          <div className="fw-grid-row-inner" style={{ width: Math.max(totalW, width), transform: `translateX(${-scrollX}px)` }}>
            {flagsOn && (
              <div role="columnheader" className="fw-grid-cell fw-grid-hcell" style={{ width: flagsW }} title={[t('list.flags.header'), t('list.flags.legend')].join(String.fromCharCode(10))} data-testid="flags-head">
                {t('list.flags')}
              </div>
            )}
            {cols.map((c) => {
              const dir = colState.sort?.id === c.id ? (colState.sort.desc ? 'desc' : 'asc') : undefined;
              return (
                <div
                  key={c.id}
                  role="columnheader"
                  className={`fw-grid-cell fw-grid-hcell fw-sortable${c.status ? ' fw-col-status' : ''}`}
                  style={{ width: w(c) }}
                  onClick={() => toggleSort(c)}
                  // A header cell (or its resize edge) taking focus is scrolled into the visible part of the
                  // table, as the head follows the body's scroll (WCAG 2.4.11).
                  onFocus={(e) => {
                    const head = e.currentTarget.closest('.fw-grid-head') as HTMLElement | null;
                    if (head) head.scrollLeft = 0;
                    const body = scroller.current;
                    const left = e.currentTarget.offsetLeft;
                    const right = left + e.currentTarget.offsetWidth;
                    if (body && (left < body.scrollLeft || right > body.scrollLeft + body.clientWidth)) body.scrollLeft = Math.max(0, right - body.clientWidth);
                  }}
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                      e.preventDefault();
                      toggleSort(c);
                    }
                  }}
                  aria-sort={dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : undefined}
                  title={[c.help, c.status ? t('list.status-col') : ''].filter(Boolean).join('\n')}
                  data-column={c.id}
                >
                  {headers.get(c.id) ?? c.name}
                  {dir === 'asc' ? ' ▴' : dir === 'desc' ? ' ▾' : ''}
                  <span
                    className="fw-col-resize"
                    role="separator"
                    aria-orientation="vertical"
                    aria-label={t('list.resize')}
                    aria-valuenow={w(c)}
                    aria-valuemin={MIN_COL}
                    tabIndex={0}
                    onPointerDown={(e) => startResize(e, c)}
                    onClick={(e) => e.stopPropagation()}
                    // A double-click puts the column back to its automatic width (A-5080).
                    onDoubleClick={(e) => {
                      e.stopPropagation();
                      const { [c.id]: _gone, ...rest } = colState.widths;
                      storeCols({ ...colState, widths: rest });
                    }}
                    // The keyboard's way to resize a column, for those who can't drag (A-4374); Shift for a larger step.
                    onKeyDown={(e) => {
                      if (e.key === 'Delete' || e.key === 'Backspace') {
                        e.preventDefault();
                        e.stopPropagation();
                        const { [c.id]: _gone, ...rest } = colState.widths;
                        storeCols({ ...colState, widths: rest });
                        return;
                      }
                      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
                      e.preventDefault();
                      e.stopPropagation();
                      storeCols({ ...colState, widths: { ...colState.widths, [c.id]: Math.max(MIN_COL, widthOf(c) + (e.key === 'ArrowRight' ? 1 : -1) * (e.shiftKey ? 64 : 16)) } });
                    }}
                    data-testid="col-resize"
                  />
                </div>
              );
            })}
          </div>
        </div>
        <div className="fw-grid-body" ref={scroller} style={{ height: bodyH, width }} onPointerEnter={() => setHover(true)} onPointerLeave={() => setHover(false)} onScroll={(e) => setScrollX(e.currentTarget.scrollLeft)} onClick={(e) => !(e.target as HTMLElement).closest('[role="row"]') && (setSelected(null), setAlso([]))}>
          {!loading && drawn.length === 0 && (
            // The empty state is a row of one cell spanning the columns, so the grid's body holds only what a grid may.
            <div className="fw-empty" role="row" data-testid="list-empty">
              <div role="gridcell" aria-colspan={Math.max(1, cols.length + (flagsOn ? 1 : 0))}>
                {lines.length ? (
                  t('list.no-match')
                ) : (
                  <span className="fw-empty-add" data-testid="list-empty-add">
                    {isView ? t('list.empty.view', { title: o.title }) : t('list.empty.yet', { title: o.title })}
                    {!isView && (
                      <Button size="small" type="primary" icon={<PlusOutlined />} onClick={() => wm.open({ kind: 'object', path: o.path, ...(extras.addFill ? { arg: JSON.stringify(extras.addFill) } : {}) })}>
                        {t('list.add')}
                      </Button>
                    )}
                  </span>
                )}
              </div>
            </div>
          )}
          <div style={{ height: virt.getTotalSize(), width: Math.max(totalW, width), position: 'relative' }}>
            {items.map((vi) => {
              const l = drawn[vi.index];
              const id = String(l.row.id);
              const fl = flagsOf(l, flagStatus(l), ownFlags);
              return (
                <div
                  key={id}
                  role="row"
                  aria-selected={selected === id || also.includes(id)}
                  data-testid="list-row"
                  data-row={selectorOf(o, l.row)}
                  className={`fw-grid-row${selected === id || also.includes(id) ? ' fw-selected' : ''}${l.pending ? ` fw-pending-${l.pending}` : ''}${l.row.disabled === true ? ' fw-disabled' : ''}${l.gone ? ' fw-gone' : ''}${l.owner ? ' fw-dynamic' : ''}${extras.tall ? ' fw-grid-tall' : ''}`}
                  style={{ transform: `translateY(${vi.start}px)`, height: rowPx, width: Math.max(totalW, width) }}
                  onClick={(e) => {
                    if (e.ctrlKey || e.metaKey) {
                      if (selected === id) {
                        setSelected(also[0] ?? null);
                        setAlso(also.slice(1));
                      } else if (also.includes(id)) setAlso(also.filter((x) => x !== id));
                      else {
                        if (selected !== null) setAlso([...also, selected]);
                        setSelected(id);
                      }
                    } else if (e.shiftKey && selected !== null) {
                      const a = drawn.findIndex((d) => String(d.row.id) === selected);
                      const b = drawn.findIndex((d) => String(d.row.id) === id);
                      if (a >= 0 && b >= 0) setAlso(drawn.slice(Math.min(a, b), Math.max(a, b) + 1).map((d) => String(d.row.id)).filter((x) => x !== id && !drawn.find((d) => String(d.row.id) === x)?.gone));
                      setSelected(id);
                    } else {
                      setSelected(id);
                      setAlso([]);
                    }
                  }}
                  onDoubleClick={() => openRow(l)}
                  onContextMenu={(e) => {
                    if (l.gone) return;
                    // A row outside the selection becomes the selection; one inside keeps it, so the menu acts on all of it.
                    const inSel = selected === id || also.includes(id);
                    if (!inSel) {
                      setSelected(id);
                      setAlso([]);
                    }
                    const cell = (e.target as HTMLElement).closest('[data-column]')?.getAttribute('data-column') ?? '';
                    const c = cols.find((x) => x.id === cell);
                    const sel = selectorOf(o, l.row);
                    const targets: CtxTarget[] = [];
                    // The cell first: each address it holds, by the schema's type or by what the value is.
                    // From the keyboard (the menu key on a row) there is no cell: every address column's.
                    for (const col of c ? [c] : cols.filter((x) => isAddress(x.type))) {
                      // A merged cell's addresses are its fields' own values.
                      const v = col.parts ? col.parts.map((p) => l.row[p.name]) : shownValue(o, col, l, fieldMeta.get(col.name));
                      for (const a of addressesIn(v)) if (isAddressText(a) && targets.length < 5) targets.push({ type: 'address', value: a });
                    }
                    targets.push(...rowTargets(o, l.row, sel));
                    const picked = inSel ? [...new Set([...(selected ? [selected] : []), ...also])] : [id];
                    const env: CtxEnv = {
                      winId,
                      selected: picked.flatMap((p) => {
                        const x = drawn.find((d) => String(d.row.id) === p);
                        return x && !x.gone ? [{ sel: selectorOf(o, x.row), row: x.row }] : [];
                      }),
                      notify: (ok, text) => void (ok ? message.success(text) : message.error(text)),
                      include: (x) => setFilter(x.value),
                      move: ordered && !isView && !frozenSortConflict(colState) ? (dir) => {
                        const i = drawn.findIndex((d) => String(d.row.id) === id);
                        const other = drawn[i + dir];
                        if (other) void moveRow(o.path, String(l.row.id), String(other.row.id), dir).catch((err) => message.error(err instanceof Error ? err.message : String(err)));
                      } : undefined,
                    };
                    openCtx(e, targets, env);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') openRow(l);
                    // Esc clears a selection first, and says it used the key, so the window stays (A-4481).
                    else if (e.key === 'Escape' && selected !== null) {
                      e.preventDefault();
                      setSelected(null);
                      setAlso([]);
                    }
                  }}
                  tabIndex={0}
                >
                  {flagsOn && (
                    <div role="gridcell" className="fw-grid-cell fw-flags" style={{ width: flagsW }} aria-label={[...fl.words, ...fl.own].join(', ')} data-testid="row-flags" data-flags={fl.letters}>
                      {[...fl.letters].map((ch, i) => (
                        <span key={ch} className={`fw-flagmark fw-flagmark-${ch}`} title={fl.words[i]} data-flag={ch}>
                          {ch}
                        </span>
                      ))}
                      {fl.own.length > 0 && (
                        <span className="fw-flagwords" data-testid="row-flag-words">
                          {fl.own.map((wd) => (
                            <span key={wd} className="fw-flagmark fw-flagword" title={t('list.flags.word', { word: wd })}>
                              {wd}
                            </span>
                          ))}
                        </span>
                      )}
                    </div>
                  )}
                  {cols.map((c) => (
                    <div key={c.id} role="gridcell" className={`fw-grid-cell${isMonoColumn(c.type) ? ' fw-addr' : ''}`} style={{ width: w(c) }} data-column={c.id}>
                      <span className="fw-cell-in">{renderCell(c, l)}</span>
                    </div>
                  ))}
                </div>
              );
            })}
          </div>
        </div>
      </div>
      {comment !== null && sel && (
        <Modal
          open
          title={t('list.comment.title', { row: selName })}
          onCancel={() => setComment(null)}
          onOk={() => {
            const text = comment;
            setComment(null);
            void act((cid) => patch(rowPath(o.path, String(sel.row.id)), { comment: text === '' ? null : text }, { candidate: cid }));
          }}
          okText={t('list.comment.save')}
          footer={(orig) => (
            <Space>
              <CopyCLI lines={() => [cliForComment(o, selName, comment)]} />
              {orig}
            </Space>
          )}
        >
          {/* One line, as the form's comment field: a comment is one line of text (A-4486). */}
          <Input value={comment} onChange={(e) => setComment(e.target.value)} data-testid="comment-text" autoFocus />

        </Modal>
      )}
    </div>
  );
}

/**
 * A value's colour by what it means, where the word says it plainly (A-4489): an action that lets through, one that
 * drops, one that refuses. The word is always written; the colour only adds speed.
 */
const SEM: Record<string, string> = { accept: 'ok', allow: 'ok', permit: 'ok', drop: 'bad', deny: 'bad', block: 'bad', reject: 'reject' };
export function semClass(v: unknown): string {
  return typeof v === 'string' && SEM[v] ? ` fw-sem fw-sem-${SEM[v]}` : '';
}

/** Moving a row by hand means the position order: under another sort, up and down are not the row's neighbours. */
function frozenSortConflict(s: ColumnState): boolean {
  return !!s.sort;
}

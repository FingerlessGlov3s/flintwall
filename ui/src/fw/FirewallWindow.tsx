import { useRuleNav } from './RuleNav';
import { fromInput, toInput } from '../tz/time';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Alert, App, AutoComplete, Button, Checkbox, Dropdown, Input, Modal, Select, Space, Switch, Tooltip } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { DownloadOutlined, PauseOutlined, CaretRightOutlined, SaveOutlined, ScissorOutlined, StarOutlined } from '@ant-design/icons';
import { ApiError, get, post } from '../api/client';
import { events as socket } from '../api/events';
import { useSchema } from '../api/stores';
import { t, type Key } from '../i18n';
import { Text } from '../text/Text';
import { wm } from '../wm/store';
import { columnWidths, rememberColumnWidths } from '../wm/viewopts';
import { useSeen, useCadence } from '../windows/live';
import { useLive } from '../api/useLive';
import { openAddress, openObject } from '../windows/open';
import { openRules } from '../special/open-a';
import { session } from '../api/session';
import { captureItems } from '../special/hooks';
import { openCtx, type CtxItem, type CtxTarget } from '../ctx/registry';
import { columnsFor, type Ctx, type FwCol } from './columns';
import { useFeed, rangeTimes, SPANS } from './data';
import { registerList } from './details';
import { EventTable, rowKey } from './EventTable';
import type { FwEvent, Source } from './model';
import { sumTallies, tallyOf, type KillOut, type KillTally } from './kill';
import { addTerm, complete, KINDS, killArgs, matches, parseQuery, problemsOf, pushdown, type Operator, type SearchContext } from './search';
import { buckets, collapseRepeats, GROUP_TERM, GROUPS, groupBy, toCSV, toJSON, zoomRange, type Shown } from './shape';
import { aliasRanges, loadAliasNames, putSavedSearch, useAliasVersion, useGeo, useSavedSearches, useZones, wantGeo } from './stores';

// The Firewall window: History (what the firewall allowed and denied over time: each new connection from its record,
// each denied attempt and each packet with no connection, merged in the core) and Connections (what it tracks now), as
// two tabs with one search (06-webui.md, Firewall window; A-4721). Double-click a row for its details, an address for
// its own; right-click any value to include or exclude it.

export interface FwState {
  tab: Source;
  query: string;
  range: string;
  group: string;
  repeats: boolean;
  nat: 'original' | 'translated' | 'both';
  live: boolean;
  widths: Record<string, number>;
  sort?: { id: string; desc: boolean };
}

const TABS: { id: Source; label: Key }[] = [
  { id: 'history', label: 'fw.tab.history' },
  { id: 'conn', label: 'fw.tab.conn' },
];

export function readState(arg: string | undefined): FwState {
  let a: Partial<FwState> & { tab?: string } = {};
  try {
    a = arg ? JSON.parse(arg) : {};
  } catch {
    /* a state of another version: the defaults */
  }
  // The Log tab is gone (A-4721): a window or a saved search that asked for it opens the History, which has its rows.
  const tab: Source = a.tab === 'conn' ? 'conn' : 'history';
  return {
    tab,
    query: typeof a.query === 'string' ? a.query : '',
    range: typeof a.range === 'string' ? a.range : 'last:1h',
    group: typeof a.group === 'string' ? a.group : '',
    repeats: a.repeats !== false,
    nat: a.nat === 'original' || a.nat === 'translated' ? a.nat : 'both',
    live: a.live !== false,
    widths: a.widths && typeof a.widths === 'object' ? a.widths : columnWidths('firewall'),
    sort: a.sort,
  };
}

/** The rule changes in the history, newest first: when each rule was last changed, by name and by id. */
function useRuleChanges() {
  const [changes, setChanges] = useState<Map<string, number>>(new Map());
  useEffect(() => {
    const load = () =>
      get<{ commits?: { time: string; status: string; diff?: { path: string; id: string; name?: string }[] }[] }>('/rest/history?limit=200', { background: true })
        .then((h) => {
          const m = new Map<string, number>();
          for (const c of h.commits ?? []) {
            if (c.status !== 'applied') continue;
            const at = Date.parse(c.time);
            for (const d of c.diff ?? []) {
              if (d.path !== '/firewall/rule') continue;
              for (const k of [d.name, d.id]) if (k && !(m.get(k)! >= at)) m.set(k, at);
            }
          }
          setChanges(m);
        })
        .catch(() => undefined);
    void load();
    return socket.on((m) => m.type === 'commit' && void load());
  }, []);
  return changes;
}

/** How often the suppressed count is read while the window is in front (A-4642). */
export const SUPPRESSED_MS = 15_000;

/** The firewall's rate limits' suppressed count: what the log lines left out, from the pairs' and rules' counters. */
function useSuppressed(on: boolean, cadence: number) {
  const { byPath } = useSchema();
  // A count of what the log left out, not a live table: every 15 s, and slower while another window is in front, as
  // every live read is (A-4642). Pushed over the event socket while it is open, polled while not (A-4737).
  type Out = { rows?: { status?: Record<string, unknown> }[] };
  const read = (p: string) => (on && byPath.has('/firewall/policy') && byPath.has(p) ? `/rest${p}?view=status&fields=log-suppressed` : null);
  const pol = useLive<Out>(read('/firewall/policy'), on, SUPPRESSED_MS * cadence);
  const rul = useLive<Out>(read('/firewall/rule'), on, SUPPRESSED_MS * cadence);
  return useMemo(() => {
    const err = pol.err || rul.err;
    if (err) return { err };
    if (!pol.v && !rul.v) return {};
    let sum = 0;
    for (const out of [pol.v, rul.v]) for (const r of out?.rows ?? []) sum += typeof r.status?.['log-suppressed'] === 'number' ? (r.status['log-suppressed'] as number) : 0;
    return { n: sum };
  }, [pol.v, rul.v, pol.err, rul.err]) as { n?: number; err?: string };
}

/** The connection table's health: used against the most, by protocol and state (summary). */
function useTableHealth(on: boolean) {
  const [h, setH] = useState<{ total?: number; maximum?: number; byProtocol?: Record<string, number>; byState?: Record<string, number>; byPair?: Record<string, number>; err?: string }>({});
  const { byPath } = useSchema();
  const has = !!byPath.get('/firewall/connection')?.actions?.some((a) => a.name === 'summary');
  useEffect(() => {
    if (!on || !has) return;
    let stop = false;
    const tick = async () => {
      try {
        const s = await post<Record<string, unknown>>('/rest/firewall/connection/action/summary', {}, { background: true });
        if (!stop) setH({ total: Number(s.total), maximum: Number(s.maximum) || undefined, byProtocol: s['by-protocol'] as Record<string, number>, byState: s['by-state'] as Record<string, number>, byPair: s['by-pair'] as Record<string, number> });
      } catch (e) {
        if (!stop) setH({ err: e instanceof Error ? e.message : String(e) });
      }
    };
    void tick();
    const id = setInterval(() => void tick(), 5000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [on, has]);
  return h;
}

/**
 * Why the History may lack allowed connections, said where it is empty (A-4721): connection records off for the box
 * (connection-log in /firewall/settings), a searched pair that is stateless, or a searched pair whose rules all have
 * Record connections off. Read once when the History is shown and the search names a pair, never polled.
 */
function useRecordNotes(on: boolean, terms: ReturnType<typeof parseQuery>) {
  const { byPath } = useSchema();
  const zones = useZones();
  const [notes, setNotes] = useState<{ off?: boolean; stateless?: boolean; pairOff?: string }>({});
  const zt = terms.find((x) => x.key === 'zone' && !x.neg && x.values.length === 1 && /^[^*>]+>[^*>]+$/.test(x.values[0]));
  const pair = zt?.values[0] ?? '';
  useEffect(() => {
    if (!on) return;
    let stop = false;
    void (async () => {
      const out: { off?: boolean; stateless?: boolean; pairOff?: string } = {};
      if (byPath.has('/firewall/settings')) {
        const s = await get<Record<string, unknown>>('/rest/firewall/settings', { background: true }).catch(() => null);
        const v = s && ('connection-log' in s ? s['connection-log'] : Array.isArray(s.rows) ? (s.rows as Record<string, unknown>[])[0]?.['connection-log'] : undefined);
        if (v === false || v === 'no') out.off = true;
      }
      if (pair) {
        const [f, to] = pair.split('>');
        const fid = zones.byName.get(f)?.id;
        const tid = zones.byName.get(to)?.id;
        const same = (r: Record<string, unknown>) => (r.from === f || r.from === fid) && (r.to === to || r.to === tid);
        if (byPath.has('/firewall/policy')) {
          const p = await get<{ rows?: Record<string, unknown>[] }>('/rest/firewall/policy', { background: true }).catch(() => null);
          if (p?.rows?.some((r) => same(r) && r.tracking === 'stateless')) out.stateless = true;
        }
        if (!out.stateless && byPath.has('/firewall/rule')) {
          const rr = await get<{ rows?: Record<string, unknown>[] }>('/rest/firewall/rule', { background: true }).catch(() => null);
          const accepts = (rr?.rows ?? []).filter((r) => same(r) && (r.action ?? 'accept') === 'accept' && r.disabled !== true);
          if (accepts.length && accepts.every((r) => r['record-connections'] === 'no')) out.pairOff = `${f}>${to}`;
        }
      }
      if (!stop) setNotes(out);
    })();
    return () => {
      stop = true;
    };
  }, [on, pair, byPath, zones]);
  return notes;
}

function download(name: string, type: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function FirewallWindow({ winId, arg, width, height }: { winId: number; arg?: string; width: number; height: number }) {
  const { message } = App.useApp();
  const { byPath } = useSchema();
  const zones = useZones();
  const geo = useGeo();
  const aliasV = useAliasVersion();
  const seen = useSeen(winId);
  const [st, setSt] = useState<FwState>(() => readState(arg));
  const put = (p: Partial<FwState>) => setSt((s) => ({ ...s, ...p }));
  useEffect(() => {
    const id = setTimeout(() => wm.setArg(winId, JSON.stringify(st)), 400);
    return () => clearTimeout(id);
  }, [st, winId]);
  const [draft, setDraft] = useState(st.query);
  useEffect(() => setDraft(st.query), [st.query]);
  const [atTop, setAtTop] = useState(true);
  const [pausedByHand, setPausedByHand] = useState(false);
  // Scrolling back pauses a tail; the connections are a table read again, which rows held still covers.
  const paused = pausedByHand || (!atTop && st.tab !== 'conn');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [kill, setKill] = useState<{ title: string; count: number; run: (reset: boolean) => Promise<KillTally> } | null>(null);
  const [killing, setKilling] = useState(false);
  // Reset TCP connections too (A-4423): off by default, as a plain kill only forgets the entries.
  const [resetToo, setResetToo] = useState(false);
  // Why a kill of what is listed was refused, said in the window under its buttons, not in a dialog (A-4854).
  const [killNote, setKillNote] = useState<string | null>(null);
  const [saving, setSaving] = useState<string | null>(null);
  const [aliases, setAliases] = useState<string[]>([]);
  const [rules, setRules] = useState<Map<string, string>>(new Map());
  const ruleNav = useRuleNav();
  const saved = useSavedSearches();
  const changes = useRuleChanges();

  useEffect(() => {
    void loadAliasNames().then(setAliases);
    if (byPath.has('/firewall/rule'))
      void get<{ rows: Record<string, unknown>[] }>('/rest/firewall/rule', { background: true })
        .then((o) => setRules(new Map((o.rows ?? []).filter((r) => r.name).map((r) => [String(r.name), String(r.id)]))))
        .catch(() => undefined);
  }, [byPath]);

  const has: Record<Source, boolean> = { log: false, conn: byPath.has('/firewall/connection'), history: byPath.has('/firewall/history') };
  const tab = has[st.tab] ? st.tab : (TABS.find((x) => has[x.id])?.id ?? 'history');
  const terms = useMemo(() => parseQuery(st.query), [st.query]);
  const names = useMemo(() => ({ zones: new Set(zones.byName.keys()), rules: new Set(rules.keys()) }), [zones, rules]);
  const connObj = byPath.get('/firewall/connection');
  const serverSort = tab === 'conn' && st.sort ? columnsFor('conn').find((c) => c.id === st.sort!.id)?.serverSort : undefined;
  const filters = useMemo(() => {
    const f = pushdown(terms, tab, names);
    // The connections are sorted in the core, by a field the view declares sortable (its schema's sort), so the
    // read's first page is the busiest and not the oldest.
    if (serverSort && (connObj?.sort ?? []).includes(serverSort)) f.sort = `${st.sort!.desc ? '-' : ''}${serverSort}`;
    return f;
  }, [terms, tab, names, serverSort, st.sort, connObj]);
  const cadence = useCadence(winId);
  const feed = useFeed(tab, filters, st.range, st.live, paused, seen && has[tab], cadence);
  const sctx: SearchContext = { alias: (n) => { const r = aliasRanges(n); return Array.isArray(r) ? r : null; } };
  const filtered = useMemo(() => feed.events.filter((e) => matches(terms, e, sctx)), [feed.events, terms, aliasV]);
  const cols = columnsFor(tab);
  // A column with nothing in it on any row shown is left out, so the room goes to the ones that say something (A-5006).
  const shownCols = useMemo(() => (filtered.length ? cols.filter((c) => !c.empty || !filtered.every(c.empty)) : cols), [cols, filtered]);
  const sorted = useMemo(() => {
    if (!st.sort || serverSort) return filtered;
    const c = cols.find((x) => x.id === st.sort!.id);
    if (!c?.sort) return filtered;
    const k = c.sort;
    const out = [...filtered].sort((a, b) => {
      const x = k(a);
      const y = k(b);
      if (x === y) return 0;
      if (x === undefined) return 1;
      if (y === undefined) return -1;
      return x < y ? -1 : 1;
    });
    return st.sort.desc ? out.reverse() : out;
  }, [filtered, st.sort, serverSort, tab]);
  const rows: Shown[] = useMemo(() => collapseRepeats(sorted, st.repeats && tab !== 'conn' && !st.sort), [sorted, st.repeats, tab, st.sort]);
  const listRef = useRef<FwEvent[]>([]);
  listRef.current = sorted;
  useEffect(() => registerList(winId, () => listRef.current), [winId]);

  // What the packet log's rate limits left out: the History's denied attempts and packets are from that log.
  const supp = useSuppressed(seen && tab === 'history', cadence);
  const health = useTableHealth(seen && tab === 'conn');
  const changed = (e: FwEvent) => {
    const at = changes.get(e.rule) ?? (e.raw['rule-id'] ? changes.get(String(e.raw['rule-id'])) : undefined);
    return at !== undefined && e.time !== undefined && at > e.time ? at : undefined;
  };
  const ctx: Ctx = { geo: geo.map, nat: st.nat, changed, now: Date.now(), nav: ruleNav };
  // The History's kinds, as chips: each toggles its value in one kind: term of the search (A-4721).
  const kindTerms = terms.filter((x) => x.key === 'kind' && !x.neg);
  const kinds = new Set(kindTerms.flatMap((x) => x.values.map((v) => v.toLowerCase())));
  const toggleKind = (k: string) => {
    const next = new Set(kinds);
    if (next.has(k)) next.delete(k);
    else next.add(k);
    let q = st.query;
    for (const x of [...kindTerms].reverse()) q = q.slice(0, x.start) + q.slice(x.end);
    q = q.replace(/\s+/g, ' ').trim();
    if (next.size) q = `${q ? `${q} ` : ''}kind:${KINDS.filter((x) => next.has(x)).join(',')}`;
    setQuery(q);
  };
  const recordNotes = useRecordNotes(seen && tab === 'history', terms);

  // Problems the query has, and alias terms still loading.
  const problems = problemsOf(terms, tab);
  const aliasNotes = terms
    .filter((x) => x.key === 'alias')
    .flatMap((x) => x.values)
    .map((n) => [n, aliasRanges(n)] as const)
    .filter(([, r]) => !Array.isArray(r));

  const setQuery = (q: string) => {
    put({ query: q });
    setSelected(new Set());
  };
  const vocab = useMemo(() => {
    const seenVals = (f: (e: FwEvent) => (string | undefined)[]) => [...new Set(feed.events.flatMap(f).filter((x): x is string => !!x))].sort();
    return {
      zone: [...zones.byName.keys()],
      rule: [...new Set([...rules.keys(), ...seenVals((e) => [e.rule])])],
      alias: aliases,
      service: seenVals((e) => [e.service]),
      interface: seenVals((e) => [e.inIf, e.outIf]),
      country: seenVals((e) => [e.srcCountry, e.dstCountry]),
      as: seenVals((e) => [e.srcAS, e.dstAS]),
    };
  }, [feed.events, zones, rules, aliases]);
  const [cursor, setCursor] = useState(0);
  const options = useMemo(() => {
    const c = complete(draft, cursor, vocab);
    return c.options.map((o) => ({ value: draft.slice(0, c.from) + o + draft.slice(c.to), label: o }));
  }, [draft, cursor, vocab]);

  // The time range, and the timeline over it.
  const r = rangeTimes(st.range);
  const times = filtered.map((e) => e.time).filter((x): x is number => x !== undefined);
  const tlFrom = r.from ?? (times.length ? Math.min(...times) : Date.now() - 3_600_000);
  const tlTo = r.to ?? Date.now();
  const bins = tab === 'conn' ? [] : buckets(filtered, tlFrom, tlTo, 60);
  const peak = Math.max(1, ...bins.map((b) => b.count));
  const chart = useRef<HTMLDivElement>(null);
  const [drag, setDrag] = useState<{ x0: number; x1: number } | null>(null);

  const openDetails = (s: Shown) => wm.open({ kind: 'event', path: '/firewall/event', arg: JSON.stringify({ source: s.e.source, raw: s.e.raw, list: winId, related: s.members?.length && s.members.length > 1 ? s.members.map((m) => m.key) : undefined }) });

  // A value's menu (06-webui.md, Firewall log: Click to filter): include or exclude it, here; then what the registry
  // offers for the address, the zones and the rule it names, in every window alike (A-4363). From the keyboard (the
  // menu key on a row), the row's source address stands for its values.
  const onContext = (ev: React.MouseEvent, s: Shown, col0: FwCol | null) => {
    const col = col0 ?? cols.find((c) => !!c.address?.(s.e)) ?? null;
    const items: CtxItem[] = [];
    for (const term of col?.terms?.(s.e) ?? []) {
      const text = `${term.key ? `${term.key}:` : ''}${term.value}`;
      items.push({ key: `in:${text}`, label: t('fw.ctx.include', { term: text }), onClick: () => setQuery(addTerm(st.query, term.key as Operator, term.value, false)) });
      items.push({ key: `out:${text}`, label: t('fw.ctx.exclude', { term: text }), onClick: () => setQuery(addTerm(st.query, term.key as Operator, term.value, true)) });
    }
    if (col?.id === 'zones' && s.e.from && s.e.to) items.push({ key: 'pair-rules', label: t('rules.ctx.pair', { pair: `${s.e.from} > ${s.e.to}` }), onClick: () => openRules(`${s.e.from}>${s.e.to}`) });
    // Show the rule in the rules, or edit it: from any row that names one, not only a click on the rule's own cell.
    items.push(...ruleNav.items(s.e.rule, s.e.from, s.e.to));
    items.push(...captureItems(session.get().self?.permissions, s.e));
    items.push({ key: 'details', label: t('fw.ctx.details'), onClick: () => openDetails(s) });
    const targets: CtxTarget[] = [];
    const a = col?.address?.(s.e);
    if (a) targets.push({ type: 'address', value: a });
    if (col?.id === 'zones') for (const z of [s.e.from, s.e.to]) if (z && zones.byName.has(z)) targets.push({ type: 'zone', name: z });
    openCtx(ev, targets, { winId }, items);
  };

  // Kill: one, a selection, or everything the search matches, with the count to confirm first.
  const killAction = connObj?.actions?.find((a) => a.name === 'kill');
  const tupleKill = async (e: FwEvent, reset: boolean) =>
    tallyOf(await post<KillOut>('/rest/firewall/connection/action/kill', { confirm: true, reset: reset || undefined, protocol: e.proto, 'src-address': e.src, 'src-port': e.sport, 'dst-address': e.dst, 'dst-port': e.dport }));
  // One by one with reset, as the core runs one reset at a time; at once without.
  const killEach = async (evs: FwEvent[], reset: boolean) => {
    if (!reset) return sumTallies(await Promise.all(evs.map((e) => tupleKill(e, false))));
    const out: KillTally[] = [];
    for (const e of evs) out.push(await tupleKill(e, true));
    return sumTallies(out);
  };
  const killSelected = () => {
    const evs = sorted.filter((e) => selected.has(`conn:${e.key}`));
    if (!evs.length) return;
    setResetToo(false);
    setKill({ title: t('fw.kill.selected', { n: evs.length }), count: evs.length, run: (reset) => killEach(evs, reset) });
  };
  const killMatching = async () => {
    setKillNote(null);
    const args = killArgs(terms);
    try {
      if (args) {
        const dry = await post<{ 'would-kill'?: number }>('/rest/firewall/connection/action/kill', args);
        const n = Number(dry['would-kill'] ?? 0);
        setResetToo(false);
        setKill({ title: t('fw.kill.matching', { n, query: st.query }), count: n, run: async (reset) => tallyOf(await post<KillOut>('/rest/firewall/connection/action/kill', { ...args, confirm: true, reset: reset || undefined })) });
        return;
      }
      // The search says what the core's kill can't: the rows listed are ended one by one, and only when every
      // matching connection is listed, so nothing beyond what was shown is ended (fail closed).
      if (feed.more || !terms.length) {
        setKillNote(t(terms.length ? 'fw.kill.refused.more' : 'fw.kill.refused.empty'));
        return;
      }
      setResetToo(false);
      setKill({ title: t('fw.kill.listed', { n: sorted.length, query: st.query }), count: sorted.length, run: (reset) => killEach(sorted, reset) });
    } catch (e) {
      message.error(e instanceof ApiError ? e.message : String(e));
    }
  };

  const exportAs = (kind: 'csv' | 'json') => {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    if (kind === 'csv') download(`firewall-${tab}-${stamp}.csv`, 'text/csv', toCSV(sorted));
    else download(`firewall-${tab}-${stamp}.json`, 'application/json', toJSON(sorted));
  };

  const mine = saved.list.filter((x) => x.window === 'firewall');
  const loadSaved = (name: string) => {
    const s = mine.find((x) => x.name === name);
    if (!s) return;
    try {
      const v = JSON.parse(s.query) as Partial<FwState>;
      put({ query: v.query ?? '', range: v.range ?? st.range, tab: v.tab === 'conn' ? 'conn' : 'history' });
    } catch {
      put({ query: s.query });
    }
  };

  const groups = st.group ? groupBy(filtered, st.group).slice(0, 50) : [];
  const toolbarH = 34 * 2 + (tab === 'conn' ? 0 : 40 + 30) + (problems.length || aliasNotes.length || feed.error || feed.gap || feed.trimmed ? 24 : 0);
  const groupH = st.group ? Math.min(160, 24 + groups.length * 22) : 0;
  // The country database's attribution, which its licence asks for wherever its data is shown: under the table
  // once a country has come from it (A-4296).
  const showAttribution = !!geo.attribution && [...geo.map.values()].some((g) => !!g?.country || !!g?.as);
  const tableH = Math.max(80, height - toolbarH - groupH - 8 - (showAttribution ? 18 : 0));
  const shownCount = rows.reduce((a, x) => a + x.repeats, 0);
  const rangeOptions = [
    ...Object.keys(SPANS).map((k) => ({ value: `last:${k}`, label: t('fw.range.last', { span: k }) })),
    { value: 'all', label: t('fw.range.all') },
    ...(st.range.startsWith('abs:') ? [{ value: st.range, label: t('fw.range.zoomed') }] : []),
    { value: 'custom', label: t('fw.range.custom') },
  ];
  const [custom, setCustom] = useState<{ from: string; to: string } | null>(null);
  const localInput = toInput;
  const notLive = tab === 'history' && r.live && st.live && !feed.pushed;
  const emptyNode =
    tab === 'history' && !feed.loading && !feed.error ? (
      <div className="fw-empty-notes" data-testid="fw-empty">
        <p>{t('fw.empty.history')}</p>
        {recordNotes.off && (
          <p data-testid="fw-empty-records-off">
            {t('fw.empty.records-off')}{' '}
            <Button size="small" onClick={() => { const o = byPath.get('/firewall/settings'); if (o) openObject(o); }} data-testid="fw-empty-open-settings">
              {t('fw.empty.records-off.open')}
            </Button>
          </p>
        )}
        {recordNotes.stateless && <p data-testid="fw-empty-stateless">{t('fw.empty.stateless')}</p>}
        {recordNotes.pairOff && (
          <p data-testid="fw-empty-pair-off">
            {t('fw.empty.pair-off')}{' '}
            <Button size="small" onClick={() => openRules(recordNotes.pairOff!)} data-testid="fw-empty-open-pair">
              {t('fw.empty.pair-off.open')}
            </Button>
          </p>
        )}
      </div>
    ) : undefined;

  return (
    <div className="fw-fwwin fw-logwin" data-testid="firewall-window" data-tab={tab} data-seen={seen ? '1' : '0'}>
      <div className="fw-toolbar fw-fw-tabs">
        {/* The tabs alone are the tablist: its other children (the live mark, the buttons) are not tabs. */}
        <div role="tablist" aria-label={t('menu.firewall')} className="fw-fw-tablist">
          {TABS.filter((x) => has[x.id]).map((x) => (
            <button key={x.id} type="button" role="tab" aria-selected={tab === x.id} className={`fw-tab${tab === x.id ? ' fw-tab-on' : ''}`} onClick={() => (put({ tab: x.id, sort: undefined }), setSelected(new Set()))} data-testid={`fw-tab-${x.id}`} title={t(`fw.tab.about.${x.id}` as Key)}>
              {t(x.label)}
            </button>
          ))}
        </div>
        <span className="fw-grow" />
        <span className={`fw-live${st.live && !paused && r.live && !notLive ? ' fw-live-on' : ''}`} data-testid="fw-live" data-state={!r.live ? 'fixed' : paused ? 'paused' : notLive ? 'not-live' : st.live ? 'live' : 'off'} title={notLive ? t('fw.not-live.help') : undefined}>
          <span className="fw-dot" />
          {!r.live ? t('fw.live.fixed') : paused ? t('fw.live.paused') : notLive ? t('fw.not-live') : st.live ? t('fw.live.on') : t('fw.live.off')}
        </span>
        {(notLive || !r.live) && tab === 'history' && (
          <Button size="small" icon={<ReloadOutlined />} onClick={() => feed.reload()} data-testid="fw-refresh" title={notLive ? t('fw.not-live.help') : undefined}>
            {t('fw.refresh')}
          </Button>
        )}
        {feed.arrived > 0 && (
          <span className="fw-chip fw-chip-warn" data-testid="fw-arrived">
            {t('fw.arrived', { n: feed.arrived })}
          </span>
        )}
        <Button size="small" icon={paused ? <CaretRightOutlined /> : <PauseOutlined />} onClick={() => (paused ? (setPausedByHand(false), setAtTop(true)) : setPausedByHand(true))} data-testid="fw-pause" disabled={!r.live}>
          {paused ? t('fw.resume') : t('fw.pause')}
        </Button>
        <Select
          size="small"
          value={st.range}
          onChange={(v) => {
            if (v !== 'custom') return put({ range: v });
            const cur = rangeTimes(st.range);
            setCustom({ from: localInput(cur.from ?? Date.now() - 24 * 3_600_000), to: localInput(cur.to ?? Date.now()) });
          }}
          options={rangeOptions}
          className="fw-range"
          aria-label={t('fw.range')}
          data-testid="fw-range"
          popupMatchSelectWidth={false}
        />
        <Dropdown
          trigger={['click']}
          menu={{
            items: mine.length ? mine.map((x) => ({ key: x.name, label: x.name })) : [{ key: '', label: t('fw.saved.none'), disabled: true }],
            onClick: ({ key }) => loadSaved(String(key)),
          }}
        >
          <Button size="small" icon={<StarOutlined />} data-testid="fw-saved">
            {t('fw.saved')}
          </Button>
        </Dropdown>
        <Button size="small" icon={<SaveOutlined />} onClick={() => setSaving('')} data-testid="fw-save-view">
          {t('fw.save-view')}
        </Button>
        <Dropdown trigger={['click']} menu={{ items: [{ key: 'csv', label: 'CSV' }, { key: 'json', label: 'JSON' }], onClick: ({ key }) => exportAs(key as 'csv' | 'json') }}>
          <Button size="small" icon={<DownloadOutlined />} data-testid="fw-export">
            {t('fw.export')}
          </Button>
        </Dropdown>
      </div>
      {/* What the tab shows, in one line: the log, the table now, and the connections that have ended (A-4669). */}
      <p className="fw-tab-about fw-fw-about" data-testid="fw-tab-about" data-tab={tab}>
        {t(`fw.tab.about.${tab}` as Key)}
      </p>
      <div className="fw-toolbar fw-fw-search">
        <AutoComplete
          className="fw-search"
          value={draft}
          options={options}
          onChange={(v) => setDraft(v)}
          onSelect={(v) => setDraft(String(v))}
          popupMatchSelectWidth={false}
        >
          <Input
            size="small"
            allowClear
            placeholder={t('fw.search.placeholder')}
            title={t('fw.search.syntax')}
            aria-label={t('fw.search')}
            data-testid="fw-search"
            onKeyUp={(e) => setCursor((e.target as HTMLInputElement).selectionStart ?? draft.length)}
            onClick={(e) => setCursor((e.target as HTMLInputElement).selectionStart ?? draft.length)}
            onPressEnter={() => setQuery(draft)}
            onBlur={() => draft !== st.query && setQuery(draft)}
          />
        </AutoComplete>
        <span className="fw-count" data-testid="fw-count" data-shown={shownCount} data-read={feed.events.length}>
          {feed.loading ? t('list.loading') : t('fw.count', { n: shownCount, read: feed.events.length })}
          {feed.more ? ` ${t(tab === 'conn' ? 'fw.more.conn' : 'fw.more', { total: feed.total ?? '' })}` : ''}
        </span>
        {tab === 'history' && (
          <span className="fw-count" data-testid="fw-suppressed" title={t('fw.suppressed.help')}>
            {supp.n !== undefined ? t('fw.suppressed', { n: supp.n }) : supp.err ? t('fw.suppressed.unknown') : ''}
          </span>
        )}
      </div>
      <div className="fw-toolbar fw-fw-options">
        <Select
          size="small"
          allowClear
          placeholder={t('fw.group')}
          value={st.group || undefined}
          onChange={(v) => put({ group: v ?? '' })}
          options={Object.keys(GROUPS).map((g) => ({ value: g, label: t('fw.group.by', { field: g }) }))}
          className="fw-group"
          aria-label={t('fw.group')} data-testid="fw-group"
          popupMatchSelectWidth={false}
        />
        {tab !== 'conn' && (
          <label className="fw-switch">
            <Switch size="small" checked={st.repeats} onChange={(v) => put({ repeats: v })} data-testid="fw-repeats" /> {t('fw.repeats')}
          </label>
        )}
        {/* NAT at a glance: the connections and the history's records carry what NAT did; a packet log line does not. */}
        {(

          <Select
            size="small"
            value={st.nat}
            onChange={(v) => put({ nat: v })}
            options={[
              { value: 'both', label: t('fw.nat.both') },
              { value: 'original', label: t('fw.nat.original') },
              { value: 'translated', label: t('fw.nat.translated') },
            ]}
            aria-label={t('fw.nat')} data-testid="fw-nat"
            popupMatchSelectWidth={false}
          />
        )}
        {tab === 'conn' && killAction && (
          <Space size={4}>
            <Tooltip title={killAction.help}>
              <Button size="small" danger icon={<ScissorOutlined />} disabled={!selected.size} onClick={killSelected} data-testid="fw-kill-selected">
                {t('fw.kill.selection', { n: selected.size })}
              </Button>
            </Tooltip>
            <Button size="small" danger disabled={!terms.length} onClick={() => void killMatching()} data-testid="fw-kill-matching">
              {t('fw.kill.all-matching')}
            </Button>
          </Space>
        )}
      </div>
      {tab === 'conn' && killNote && (
        <Alert className="fw-kill-bar" type="warning" showIcon closable onClose={() => setKillNote(null)} title={t('fw.kill.refused')} description={killNote} data-testid="fw-kill-refused" />
      )}
      {tab === 'conn' && kill && (
        // The kill's confirmation, inside this window under its buttons (A-4854): how many, whether to reset TCP too,
        // and Kill or Cancel.
        <div className="fw-confirm-bar fw-kill-bar" role="alert" data-testid="fw-kill-dialog" data-count={kill.count}>
          <strong>{kill.title}</strong>
          {killAction?.guard && <span className="fw-note">{t('form.guard.other', { guard: killAction.guard })}</span>}
          <span>{t('fw.kill.count', { n: kill.count })} {t('action.confirm.disrupts')}</span>
          <Checkbox checked={resetToo} onChange={(e) => setResetToo(e.target.checked)} data-testid="fw-kill-reset">
            {t('fw.kill.reset')}
          </Checkbox>
          <span className="fw-note" data-testid="fw-kill-reset-says">{t(resetToo ? 'fw.kill.reset.on' : 'fw.kill.reset.off')}</span>
          <Space wrap>
            <Button
              size="small"
              type="primary"
              danger
              disabled={kill.count === 0}
              loading={killing}
              data-testid="fw-kill-ok"
              onClick={async () => {
                setKilling(true);
                try {
                  const r = await kill.run(resetToo);
                  if (resetToo) message.success(t('fw.kill.done.reset', { n: r.killed, reset: r.reset, one: r.oneEnd, only: r.only }));
                  else message.success(t('fw.kill.done', { n: r.killed }));
                  feed.reload();
                  setSelected(new Set());
                } catch (e) {
                  message.error(e instanceof Error ? e.message : String(e));
                } finally {
                  setKilling(false);
                  setKill(null);
                }
              }}
            >
              {t('fw.kill.confirm', { n: kill.count })}
            </Button>
            <Button size="small" onClick={() => setKill(null)} data-testid="fw-kill-cancel">
              {t('common.cancel')}
            </Button>
          </Space>
        </div>
      )}
      {tab === 'conn' && (
        <div className="fw-health" data-testid="fw-health">
          {health.total !== undefined ? (
            <>
              <span className={health.maximum && health.total / health.maximum >= 0.9 ? 'fw-health-warn' : ''} data-testid="fw-health-used">
                {health.maximum ? t('fw.health', { used: health.total, max: health.maximum, pct: Math.round((health.total / health.maximum) * 100) }) : t('fw.health.nomax', { used: health.total })}
              </span>
              {health.maximum && health.total / health.maximum >= 0.9 && <span className="fw-chip fw-chip-warn">{t('fw.health.full')}</span>}
              <span className="fw-note">{Object.entries(health.byProtocol ?? {}).map(([k, v]) => `${k} ${v}`).join(', ')}</span>
              <span className="fw-note">{Object.entries(health.byState ?? {}).filter(([k]) => k).map(([k, v]) => `${k} ${v}`).join(', ')}</span>
              <span className="fw-note" data-testid="fw-health-pairs">
                {Object.entries(health.byPair ?? {})
                  .sort((x, y) => y[1] - x[1])
                  .slice(0, 4)
                  .map(([k, v]) => `${k} ${v}`)
                  .join(', ')}
              </span>
            </>
          ) : health.err ? (
            <span className="fw-note">{t('fw.health.unknown', { error: health.err })}</span>
          ) : null}
        </div>
      )}
      {tab === 'history' && (
        <div className="fw-kind-chips" role="group" aria-label={t('fw.kinds')} data-testid="fw-kinds">
          <span className="fw-note">{t('fw.kinds')}</span>
          {KINDS.map((k) => (
            <button key={k} type="button" className={`fw-kind-chip${kinds.has(k) ? ' fw-kind-chip-on' : ''}`} aria-pressed={kinds.has(k)} onClick={() => toggleKind(k)} title={t(`fw.kind.chip.${k}.help` as Key)} data-testid={`fw-kind-${k}`}>
              {t(`fw.kind.chip.${k}` as Key)}
            </button>
          ))}
          {!byPath.has('/log') && <span className="fw-note" data-testid="fw-no-log">{t('fw.history.no-log')}</span>}
          {!byPath.has('/firewall/connection-log') && <span className="fw-note" data-testid="fw-no-records">{t('fw.history.no-records')}</span>}
        </div>
      )}
      {(problems.length > 0 || aliasNotes.length > 0 || feed.error || feed.gap || feed.trimmed) && (
        <div className="fw-list-error" role="status" data-testid="fw-notes">
          {[
            feed.error ? t('fw.read-failed', { error: feed.error }) : '',
            feed.gap ? t('fw.gap') : '',
            feed.trimmed ? t('fw.trimmed', { n: 5000 }) : '',
            ...problems.map((p) => t(`fw.problem.${p.why}` as Key, { term: st.query.slice(p.term.start, p.term.end) })),
            ...aliasNotes.map(([n, s]) => t(`fw.alias.${s}` as Key, { alias: n })),
          ]
            .filter(Boolean)
            .join(' · ')}
        </div>
      )}
      {tab !== 'conn' && (
        <div
          className="fw-timeline"
          ref={chart}
          data-testid="fw-timeline"
          role="img"
          aria-label={t('fw.timeline', { n: times.length })}
          onPointerDown={(e) => {
            const box = chart.current!.getBoundingClientRect();
            (e.target as HTMLElement).setPointerCapture(e.pointerId);
            setDrag({ x0: e.clientX - box.left, x1: e.clientX - box.left });
          }}
          onPointerMove={(e) => drag && setDrag({ ...drag, x1: e.clientX - chart.current!.getBoundingClientRect().left })}
          onPointerUp={() => {
            if (!drag) return;
            const z = zoomRange(drag.x0, drag.x1, chart.current!.clientWidth, tlFrom, tlTo);
            setDrag(null);
            if (z) put({ range: `abs:${z.from}-${z.to}` });
          }}
        >
          {bins.map((b, i) => (
            <div key={i} className="fw-tl-bin" title={t('fw.timeline.bin', { n: b.count, drops: b.drops })} data-count={b.count}>
              <div className="fw-tl-bar" style={{ height: `${(b.count / peak) * 100}%` }}>
                <div className="fw-tl-drop" style={{ height: b.count ? `${(b.drops / b.count) * 100}%` : 0 }} />
              </div>
            </div>
          ))}
          {drag && <div className="fw-tl-sel" style={{ left: Math.min(drag.x0, drag.x1), width: Math.abs(drag.x1 - drag.x0) }} />}
        </div>
      )}
      {st.group && (
        <div className="fw-groups" style={{ height: groupH }} data-testid="fw-groups">
          <table>
            <thead>
              <tr>
                <th>{st.group}</th>
                <th>{t('fw.group.count')}</th>
                <th>{t('fw.group.bytes')}</th>
              </tr>
            </thead>
            <tbody>
              {groups.map((g) => (
                <tr
                  key={g.value}
                  className={g.value ? 'fw-group-row' : 'fw-group-none'}
                  onClick={() => g.value && GROUP_TERM[st.group] !== undefined && setQuery(addTerm(st.query, GROUP_TERM[st.group] as Operator, g.value, false))}
                  data-testid="fw-group-row"
                  data-value={g.value}
                  data-count={g.count}
                >
                  <td>
                    <Text value={g.value || t('fw.none')} mono />
                  </td>
                  <td className="fw-num">{g.count}</td>
                  <td className="fw-num">{g.bytes === undefined ? '' : g.bytes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <EventTable
        rows={rows}
        cols={shownCols}
        ctx={ctx}
        width={width}
        height={tableH}
        sort={st.sort}
        onSort={(id) => put({ sort: st.sort?.id !== id ? { id, desc: false } : !st.sort.desc ? { id, desc: true } : undefined })}
        widths={st.widths}
        onWidth={(id, w) => {
          const widths = { ...st.widths };
          if (w === undefined) delete widths[id];
          else widths[id] = w;
          rememberColumnWidths('firewall', widths);
          put({ widths });
        }}
        selected={selected}
        onSelect={(k, add) =>
          setSelected((s) => {
            if (!k) return new Set();
            const n = new Set(add ? s : []);
            if (add && s.has(k)) n.delete(k);
            else n.add(k);
            return n;
          })
        }
        onOpen={(s) => openDetails(s)}
        onOpenAddress={(a) => openAddress(a)}
        onContext={onContext}
        onAtTop={setAtTop}
        onVisible={(evs) => wantGeo(evs.flatMap((e) => [e.src, e.dst, e.xsrc ?? '', e.xdst ?? '']))}
        testid="fw-table"
        empty={emptyNode}
      />
      {showAttribution && (
        <div className="fw-attribution" data-testid="fw-attribution">
          <Text value={geo.attribution} />
        </div>
      )}
      {custom && (
        <Modal
          open
          title={t('fw.range.custom.title')}
          okButtonProps={{ disabled: !(fromInput(custom.from) < fromInput(custom.to)), ...({ 'data-testid': 'fw-custom-ok' } as object) }}
          onCancel={() => setCustom(null)}
          onOk={() => {
            put({ range: `abs:${fromInput(custom.from)}-${fromInput(custom.to)}` });
            setCustom(null);
          }}
        >
          <div className="fw-custom-range" data-testid="fw-custom">
            <label>
              {t('fw.range.from')} <Input type="datetime-local" value={custom.from} onChange={(e) => setCustom({ ...custom, from: e.target.value })} data-testid="fw-custom-from" />
            </label>
            <label>
              {t('fw.range.to')} <Input type="datetime-local" value={custom.to} onChange={(e) => setCustom({ ...custom, to: e.target.value })} data-testid="fw-custom-to" />
            </label>
            {!(fromInput(custom.from) < fromInput(custom.to)) && <Alert type="warning" showIcon title={t('fw.range.custom.bad')} />}
            <p className="fw-note">{t('fw.range.custom.kept')}</p>
          </div>
        </Modal>
      )}
      {saving !== null && (
        <Modal
          open
          title={t('fw.save-view')}
          okButtonProps={{ disabled: !saving.trim() }}
          onCancel={() => setSaving(null)}
          onOk={() => {
            void putSavedSearch({ window: 'firewall', name: saving.trim(), query: JSON.stringify({ query: st.query, range: st.range, tab }) });
            setSaving(null);
          }}
        >
          <Input value={saving} onChange={(e) => setSaving(e.target.value)} placeholder={t('fw.save-view.name')} data-testid="fw-save-name" />
          {saved.error && <Alert type="error" showIcon title={saved.error} />}
        </Modal>
      )}
    </div>
  );
}

export { rowKey };


import { useCallback, useEffect, useRef, useState } from 'react';
import { get } from '../api/client';
import { watchHistory, watchLog } from '../api/push';
import { usePushed } from '../api/useLive';
import { fromConn, fromHistory, fromLog, withService, type FwEvent, type ServiceIndex, type Source } from './model';
import { loadServices } from './stores';

// Reading the three sources, and following them live (06-webui.md, Firewall log; Live data). Every read is a page
// of the view, by its key, as the core serves it; a view is followed while its window is seen, at most once a
// second, marked background. What could not be read is said, never left out quietly: a cap reached, a gap in a
// live tail, a refusal.

/** The most events a tab holds. Past it the oldest go, and the window says so. */
export const KEEP = 5000;
/** The most a first read takes, in pages of PAGE. */
export const FIRST_READ = 2000;
export const PAGE = 500;

export interface Range {
  /** last:<span> follows live; abs:<from>-<to> is fixed; all is everything the source has. */
  spec: string;
}

export const SPANS: Record<string, number> = { '5m': 5 * 60_000, '15m': 15 * 60_000, '1h': 3_600_000, '6h': 6 * 3_600_000, '24h': 24 * 3_600_000, '7d': 7 * 24 * 3_600_000, '30d': 30 * 24 * 3_600_000 };

/** The range's times, in ms, and whether it follows live. */
export function rangeTimes(spec: string, now = Date.now()): { from?: number; to?: number; live: boolean } {
  const last = /^last:(\w+)$/.exec(spec);
  if (last && SPANS[last[1]]) return { from: now - SPANS[last[1]], live: true };
  const abs = /^abs:(\d+)-(\d+)$/.exec(spec);
  if (abs) return { from: Number(abs[1]), to: Number(abs[2]), live: false };
  return { live: true };
}

interface Page {
  rows?: Record<string, unknown>[];
  more?: boolean;
  next?: string;
  total?: number;
  withheld?: number;
}

const iso = (ms: number) => new Date(ms).toISOString();

/** A view's URL with its filters. */
export function viewURL(source: Source, filters: Record<string, string>, range: { from?: number; to?: number }, extra: Record<string, string> = {}): string {
  const q = new URLSearchParams();
  if (source === 'log') {
    // The Firewall window's log is the firewall topic; the Log window gives its own topics (empty is all).
    q.set('topic', 'firewall');
    if (range.from !== undefined) q.set('since', iso(range.from));
    if (range.to !== undefined) q.set('until', iso(range.to));
  }
  if (source === 'history') {
    // The History, merged in the core from the connection log and the packet log, newest first (A-4721).
    if (range.from !== undefined) q.set('from', iso(range.from));
    if (range.to !== undefined) q.set('until', iso(range.to));
  }
  for (const [k, v] of Object.entries({ ...filters, ...extra })) q.set(k, v);
  const path = source === 'log' ? '/rest/log' : source === 'conn' ? '/rest/firewall/connection' : '/rest/firewall/history';
  return `${path}?${q}`;
}

function convert(source: Source, rows: Record<string, unknown>[], idx: ServiceIndex, now: number): FwEvent[] {
  const f = source === 'log' ? fromLog : source === 'history' ? fromHistory : (r: Record<string, unknown>) => fromConn(r, now);
  return rows.map((r) => withService(f(r), idx));
}

/** Pages of a view, following next, up to max rows or until stop says the rest is too old. */
async function readPages(url: string, max: number, stop?: (rows: Record<string, unknown>[]) => boolean): Promise<{ rows: Record<string, unknown>[]; more: boolean; total?: number; withheld: number }> {
  const rows: Record<string, unknown>[] = [];
  let next = '';
  let total: number | undefined;
  let withheld = 0;
  for (;;) {
    const page = await get<Page>(`${url}&limit=${PAGE}${next ? `&after=${encodeURIComponent(next)}` : ''}`, { background: true });
    rows.push(...(page.rows ?? []));
    total = page.total ?? total;
    // Lines the user may not read are left out by the core, which says how many (a container's output).
    withheld += page.withheld ?? 0;
    if (!page.more || !page.next) return { rows, more: false, total, withheld };
    if (rows.length >= max || stop?.(page.rows ?? [])) return { rows, more: true, total, withheld };
    next = page.next;
  }
}

/** A key's order: log ids and sequences are whole numbers, compared as such. */
const keyNum = (k: string) => {
  try {
    return BigInt(k);
  } catch {
    return 0n;
  }
};

export interface Feed {
  events: FwEvent[];
  loading: boolean;
  error: string;
  /** The first read stopped at FIRST_READ, or the table has more than a read holds: there is more than is shown. */
  more: boolean;
  /** For the connections: how many match in the core, of which events holds the first. */
  total?: number;
  /** Live lines that arrived while paused, not yet shown. */
  arrived: number;
  /** A live read found more new lines than it reads at once: some were not read, and the list has a gap. */
  gap: boolean;
  /** The oldest went past KEEP. */
  trimmed: boolean;
  /** Lines the core left out as this user may not read them. */
  withheld: number;
  /** The History is followed live only on the event socket (it is never polled): false while it can't be, when the
   * window says so and offers to read it again. */
  pushed: boolean;
  reload: () => void;
}

/**
 * One source's events, newest first, for a search's core-side filters and a range: read once, then followed while
 * live and seen. Paused, what arrives is counted and held, and shown on resume.
 */
export function useFeed(source: Source, filters: Record<string, string>, rangeSpec: string, live: boolean, paused: boolean, seen: boolean, cadence = 1): Feed {
  const [events, setEvents] = useState<FwEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [more, setMore] = useState(false);
  const [total, setTotal] = useState<number | undefined>();
  const [gap, setGap] = useState(false);
  const [trimmed, setTrimmed] = useState(false);
  const [withheld, setWithheld] = useState(0);
  const [held, setHeld] = useState<FwEvent[]>([]);
  const [gen, setGen] = useState(0);
  const newest = useRef<{ key: string; time?: number } | null>(null);
  const filterKey = JSON.stringify(filters);
  const reload = useCallback(() => setGen((g) => g + 1), []);

  const keep = (list: FwEvent[]) => {
    if (list.length <= KEEP) return list;
    setTrimmed(true);
    return list.slice(0, KEEP);
  };

  // The first read: the range's newest events, up to FIRST_READ.
  useEffect(() => {
    let stop = false;
    setLoading(true);
    setGap(false);
    setTrimmed(false);
    setHeld([]);
    const range = rangeTimes(rangeSpec);
    (async () => {
      try {
        const idx = await loadServices();
        const url = viewURL(source, JSON.parse(filterKey), range);
        const out = await readPages(url, source === 'conn' ? PAGE : FIRST_READ);
        if (stop) return;
        const evs = convert(source, out.rows, idx, Date.now());
        setEvents(keep(evs));
        setMore(out.more);
        setTotal(out.total);
        setWithheld(out.withheld);
        newest.current = evs.length ? { key: evs[0].key, time: evs[0].time } : null;
        setError('');
      } catch (e) {
        if (!stop) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (!stop) setLoading(false);
      }
    })();
    return () => {
      stop = true;
    };
  }, [source, filterKey, rangeSpec, gen]);

  // Live: while the range follows, the window is seen and live is on.
  const follow = live && seen && rangeTimes(rangeSpec).live && !loading;
  // The log's tail is pushed over the event socket while it is open (A-4736): logd's follow, shared by every page
  // with the same filter, sends each new line as it is written, so nothing searches the log once a second. Polled
  // as before while the socket is down.
  const logPushed = usePushed(source === 'log' ? viewURL('log', JSON.parse(filterKey), {}) : null, 'log');
  // The History's tail is pushed (A-4805): the core follows the log and the connection log and sends each new row as it
  // merges it. It is never polled: while the socket is down the window says it is not live and offers a read again.
  const histURL = source === 'history' ? viewURL('history', JSON.parse(filterKey), {}) : null;
  const histPushed = usePushed(histURL, 'history');
  useEffect(() => {
    if (!follow || !histPushed || source !== 'history') return;
    let stop = false;
    const add = (fresh: FwEvent[]) => {
      if (!fresh.length) return;
      const top = fresh.reduce((a, e) => ((e.time ?? 0) > (a.time ?? 0) ? e : a), fresh[0]);
      if (!newest.current || (top.time ?? 0) > (newest.current.time ?? 0)) newest.current = { key: top.key, time: top.time };
      if (paused) setHeld((h) => mergeHistory(fresh, h).slice(0, KEEP));
      else setEvents((evs) => keep(mergeHistory(fresh, evs)));
      setError('');
    };
    // What came before the tail was live (or while it was down), read once from a little before the newest held.
    const fill = async () => {
      try {
        const idx = await loadServices();
        const last = newest.current;
        const range = last?.time !== undefined ? { from: last.time - 15_000 } : rangeTimes(rangeSpec);
        const out = await readPages(viewURL('history', JSON.parse(filterKey), range), PAGE * 4);
        if (stop) return;
        if (out.more) setGap(true);
        add(convert('history', out.rows, idx, Date.now()));
      } catch (e) {
        if (!stop) setError(e instanceof Error ? e.message : String(e));
      }
    };
    const off = watchHistory(histURL!.split('?')[1] ?? '', {
      live: () => void fill(),
      lines: (rows, skipped, held) => {
        if (skipped) setGap(true);
        if (held) setWithheld((w) => w + held);
        void loadServices().then((idx) => {
          if (!stop) add(convert('history', rows, idx, Date.now()));
        });
      },
      error: (msg) => !stop && setError(msg),
    });
    return () => {
      stop = true;
      off();
    };
  }, [follow, histPushed, source, filterKey, rangeSpec, paused]);
  useEffect(() => {
    if (!follow || !logPushed || source !== 'log') return;
    let stop = false;
    const lastN = () => (newest.current ? keyNum(newest.current.key) : -1n);
    const add = (fresh: FwEvent[]) => {
      if (!fresh.length) return;
      const top = fresh.reduce((a, e) => (keyNum(e.key) > keyNum(a.key) ? e : a), fresh[0]);
      if (!newest.current || keyNum(top.key) > lastN()) newest.current = { key: top.key, time: top.time };
      if (paused) setHeld((h) => mergeNewest(fresh, h).slice(0, KEEP));
      else setEvents((evs) => keep(mergeNewest(fresh, evs)));
      setError('');
    };
    // What came before the follow was live (or while it was down), read once as a poll reads it.
    const fill = async () => {
      try {
        const idx = await loadServices();
        const last = newest.current;
        const url = viewURL(source, JSON.parse(filterKey), last ? {} : rangeTimes(rangeSpec), last?.time !== undefined ? { since: iso(last.time) } : {});
        const n0 = last ? keyNum(last.key) : -1n;
        const out = await readPages(url, PAGE * 4, (rows) => rows.some((r) => keyNum(String(r.id)) <= n0));
        if (stop) return;
        if (out.more && !out.rows.some((r) => keyNum(String(r.id)) <= n0)) setGap(true);
        if (out.withheld) setWithheld((w) => w + out.withheld);
        add(convert(source, out.rows, idx, Date.now()).filter((e) => keyNum(e.key) > n0));
      } catch (e) {
        if (!stop) setError(e instanceof Error ? e.message : String(e));
      }
    };
    const off = watchLog(viewURL('log', JSON.parse(filterKey), {}).split('?')[1] ?? '', {
      live: () => void fill(),
      lines: (rows, skipped, held) => {
        // A burst past what one batch holds: the newest are shown, and the window says lines were left out.
        if (skipped) setGap(true);
        if (held) setWithheld((w) => w + held);
        void loadServices().then((idx) => {
          if (stop) return;
          const n0 = lastN();
          add(convert(source, [...rows].reverse(), idx, Date.now()).filter((e) => keyNum(e.key) > n0 || !newest.current));
        });
      },
      error: (msg) => !stop && setError(msg),
    });
    return () => {
      stop = true;
      off();
    };
  }, [follow, logPushed, source, filterKey, rangeSpec, paused]);
  useEffect(() => {
    // The History is not polled (A-4805): its tail is pushed, or not live.
    if (!follow || logPushed || source === 'history') return;
    let stop = false;
    let busy = false;
    let quiet = 0;
    let ticks = 0;
    const tick = async () => {
      if (busy) return;
      // A tail that found nothing new a few times running reads at a third of the rate until it finds something
      // (A-4643). The connection table is a snapshot of moving numbers and is read every time.
      if (source !== 'conn' && !tailDue(quiet, ticks++)) return;
      busy = true;
      try {
        const idx = await loadServices();
        if (source === 'conn') {
          // The live table is a snapshot: read again, the core's rates made between this read and the last.
          const out = await readPages(viewURL(source, JSON.parse(filterKey), {}), PAGE);
          if (stop) return;
          setEvents(convert(source, out.rows, idx, Date.now()));
          setMore(out.more);
          setTotal(out.total);
          setError('');
          return;
        }
        const last = newest.current;
        const extra: Record<string, string> = {};
        if (last?.time !== undefined) extra.since = iso(last.time);
        const url = viewURL(source, JSON.parse(filterKey), !last ? rangeTimes(rangeSpec) : {}, extra);
        const lastN = last ? keyNum(last.key) : -1n;
        const out = await readPages(url, PAGE * 4, (rows) => rows.some((r) => keyNum(String(r.id)) <= lastN));
        if (stop) return;
        const fresh = convert(source, out.rows, idx, Date.now()).filter((e) => keyNum(e.key) > lastN);
        const reachedLast = out.rows.some((r) => keyNum(String(r.id)) <= lastN);
        if (out.more && !reachedLast) setGap(true);
        if (out.withheld) setWithheld((w) => w + out.withheld);
        if (!fresh.length) {
          quiet++;
          return;
        }
        quiet = 0;
        ticks = 0;
        newest.current = { key: fresh[0].key, time: fresh[0].time };
        if (paused) setHeld((h) => [...fresh, ...h].slice(0, KEEP));
        else setEvents((evs) => keep([...fresh, ...evs]));
        setError('');
      } catch (e) {
        if (!stop) setError(e instanceof Error ? e.message : String(e));
      } finally {
        busy = false;
      }
    };
    const id = setInterval(() => void tick(), 1000 * cadence);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [follow, logPushed, source, filterKey, rangeSpec, paused, cadence]);

  // Resumed: what was held goes on top.
  useEffect(() => {
    if (paused || !held.length) return;
    // The History's held rows may be rows it has already (a row sent again keeps its id): merged by id, never two
    // rows of one id (found by the tour: a resumed tail drew rows twice and left them on screen).
    setEvents((evs) => keep(source === 'history' ? mergeHistory(held, evs) : [...held, ...evs]));
    setHeld([]);
  }, [paused, held, source]);

  return { events, loading, error, more, total, arrived: held.length, gap, trimmed, withheld, pushed: source !== 'history' || histPushed, reload };
}

/** The History's rows with new ones: a row that comes again (the same id) replaces the one held, an end record is
 * folded into the row of its start, and the rest go in by time, newest first (A-4805). */
export function mergeHistory(fresh: FwEvent[], have: FwEvent[]): FwEvent[] {
  const byKey = new Map(have.map((e) => [e.key, e]));
  for (const e of fresh) {
    if (e.kind === 'end') {
      const start = [...byKey.values()].find((x) => x.kind === 'connection' && x.connectionId && x.connectionId === e.connectionId && x.time === e.time);
      if (start) {
        const raw: Record<string, unknown> = { ...start.raw, ended: e.raw.ended, duration: e.raw.duration, 'orig-bytes': e.raw['orig-bytes'], 'orig-packets': e.raw['orig-packets'], 'reply-bytes': e.raw['reply-bytes'], 'reply-packets': e.raw['reply-packets'], state: 'ended' };
        delete raw.age;
        byKey.set(start.key, { ...fromHistory(raw), service: start.service });
      }
      continue;
    }
    byKey.set(e.key, e);
  }
  return [...byKey.values()].sort((a, b) => (b.time ?? 0) - (a.time ?? 0) || (a.key < b.key ? 1 : a.key > b.key ? -1 : 0));
}

/** Lines new to a list, newest first, each once: a pushed line and the same line from a read are one line. */
export function mergeNewest(fresh: FwEvent[], have: FwEvent[]): FwEvent[] {
  const seen = new Set<string>();
  const out: FwEvent[] = [];
  for (const e of [...fresh].sort((x, y) => (keyNum(y.key) > keyNum(x.key) ? 1 : keyNum(y.key) < keyNum(x.key) ? -1 : 0))) {
    if (!seen.has(e.key)) {
      seen.add(e.key);
      out.push(e);
    }
  }
  // The new lines go above what is held, except one older than the newest held (a read that came back after a
  // pushed line), which goes in its place.
  if (!have.length || !out.length || keyNum(out[out.length - 1].key) > keyNum(have[0].key)) return [...out, ...have.filter((e) => !seen.has(e.key))];
  return [...out, ...have.filter((e) => !seen.has(e.key))].sort((x, y) => (keyNum(y.key) > keyNum(x.key) ? 1 : keyNum(y.key) < keyNum(x.key) ? -1 : 0));
}

/** A tail reads at every tick while it finds lines; after QUIET_AFTER reads in a row found none, at one tick in
 * QUIET_SLOWER, so a new line on a quiet log shows within QUIET_SLOWER ticks (3 s in front) and at once after that. */
export const QUIET_AFTER = 3;
export const QUIET_SLOWER = 3;
export function tailDue(quiet: number, tick: number): boolean {
  return quiet < QUIET_AFTER || tick % QUIET_SLOWER === 0;
}

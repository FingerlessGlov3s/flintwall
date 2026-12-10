import { events, type EventMsg } from './events';

// The status push, the page's side (06-webui.md, Live data; A-4720, A-4737). A window that shows a live read asks
// here instead of polling it. While the event socket is open and its hello offers the push, each distinct read (path
// and query) is ONE subscription for the whole page, however many windows show it; the core computes it once a pass
// for every page and sends what changed, which is applied here to the last answer. While the socket is down, in a
// pop-out (which holds no socket), for a core that does not push, or for a read the core will not push, the window
// polls as before: canPush says which, and listeners are told when that changes, so a value never stops moving
// quietly. A gap in a subscription's numbers asks the core for the whole answer again; a socket that starts over
// subscribes everything again, and what was last shown stays until the new answer comes.

export type PushKind = 'status' | 'log' | 'history';

export interface StatusListener {
  /** A new answer: the read's whole document as the REST read gives it. */
  value(v: unknown, at: string): void;
  /** The read failed (the box busy, a daemon not answering): the window says so; the subscription stays. */
  error(msg: string): void;
  /** The most often, in seconds, this listener wants the read. */
  every: number;
}

export interface LogListener {
  /** New lines, oldest first; skipped is how many were not sent (a burst), withheld how many this user may not read. */
  lines(rows: Record<string, unknown>[], skipped: number, withheld: number): void;
  /** The follow is live (again): read what came before it, once, as a poll would. */
  live(): void;
  error(msg: string): void;
}

interface Sub {
  key: string;
  kind: PushKind;
  path: string;
  query: string;
  id: string;
  status: Set<StatusListener>;
  logs: Set<LogListener>;
  /** The interval last sent to the core. */
  sentEvery: number;
  n: number;
  value: unknown;
  have: boolean;
  at: string;
  /** Subscribed on the socket now open. */
  live: boolean;
}

const subs = new Map<string, Sub>();
const byId = new Map<string, Sub>();
/** Reads the core said it will not push (a cap, too large, a refusal): polled until the socket starts over. */
const noPush = new Set<string>();
let seq = 0;
let version = 0;
const ls = new Set<() => void>();
const bump = () => {
  version++;
  ls.forEach((l) => l());
};

/** Its listeners are told when what can be pushed changes: the socket opened or closed, or a read was refused. */
export const pushState = {
  get: () => version,
  subscribe(l: () => void) {
    ls.add(l);
    return () => void ls.delete(l);
  },
};

const keyOf = (kind: PushKind, path: string, query: string) => `${kind} ${path}?${query}`;

/** A /rest URL as the path after /rest and its query, the query's keys sorted so one read is one key. */
export function splitURL(url: string): { path: string; query: string } {
  const [p, q = ''] = url.split('?', 2);
  const path = p.startsWith('/rest/') ? p.slice(5) : p;
  const params = new URLSearchParams(q);
  params.sort();
  return { path, query: params.toString() };
}

// The tour's switch for the polling path (a page that polls as a core without the push would make it): set for the
// tab by the session's storage, so a reload keeps it. Nothing in the interface sets it.
let forcedOff = (() => {
  try {
    return typeof sessionStorage !== 'undefined' && sessionStorage.getItem('fw-push') === 'off';
  } catch {
    return false;
  }
})();

/** For the tour: poll everything (true), or push again (false). */
export function setPushOff(v: boolean): void {
  forcedOff = v;
  try {
    if (v) sessionStorage.setItem('fw-push', 'off');
    else sessionStorage.removeItem('fw-push');
  } catch {
    /* no storage: this page only */
  }
  bump();
}

/** Whether a read of this kind is pushed now (rather than polled). */
export function canPush(kind: PushKind, url?: string): boolean {
  if (forcedOff || !events.caps().includes(kind)) return false;
  if (url === undefined) return true;
  const { path, query } = splitURL(url);
  return !noPush.has(keyOf(kind, path, query));
}

let queued: Record<string, unknown>[] = [];
let flushing = false;
function queueSub(s: Sub) {
  s.sentEvery = minEvery(s);
  // A later ask for the same subscription in the same frame replaces the earlier.
  queued = queued.filter((q) => q.id !== s.id);
  queued.push({ id: s.id, kind: s.kind, path: s.path, query: s.query, every: s.sentEvery });
  if (flushing) return;
  flushing = true;
  // One frame for every subscription a render asked for.
  queueMicrotask(() => {
    flushing = false;
    const batch = queued;
    queued = [];
    if (batch.length && !events.send({ type: 'subscribe', subs: batch })) for (const b of batch) markDown(byId.get(String(b.id)));
  });
}

function markDown(s: Sub | undefined) {
  if (s) s.live = false;
}

function minEvery(s: Sub): number {
  let e = 60;
  for (const l of s.status) e = Math.min(e, Math.max(1, Math.round(l.every)));
  return s.kind !== 'status' ? 1 : e;
}

function subscribeOnSocket(s: Sub) {
  if (!canPush(s.kind) || noPush.has(s.key)) return;
  s.id = `p${++seq}`;
  byId.set(s.id, s);
  s.n = 0;
  s.live = true;
  queueSub(s);
}

/**
 * Watches a read: the listener is given each new answer. Returns the function that stops watching; the read's
 * subscription ends when its last listener goes. Call only while canPush(kind, url) is true.
 */
export function watchStatus(url: string, l: StatusListener): () => void {
  return watch('status', url, l);
}

/** A listener's interval changed (its window came to the front, or went behind): the core is told if that changes
 * the most often anyone on the page wants the read. */
export function retime(url: string): void {
  const { path, query } = splitURL(url);
  const s = subs.get(keyOf('status', path, query));
  if (s && s.live && minEvery(s) !== s.sentEvery) queueSub(s);
}

/** Follows the Firewall window's History for a filter (the query of /rest/firewall/history, its times and size left
 * out): new rows as the core merges them from the connection log's records and the packet log's lines (A-4805). A row
 * may come again under the same id (a denied attempt's count, a line folded into its connection's row), and a row of
 * kind end is a connection's end, for the row of its start. */
export function watchHistory(query: string, l: LogListener): () => void {
  return watch('history', `/rest/firewall/history?${query}`, l);
}

/** Follows the log for a filter (the query of /rest/log, its times and size left out). */
export function watchLog(query: string, l: LogListener): () => void {
  return watch('log', `/rest/log?${query}`, l);
}

function watch(kind: PushKind, url: string, l: StatusListener | LogListener): () => void {
  const { path, query } = splitURL(url);
  const key = keyOf(kind, path, query);
  let s = subs.get(key);
  if (!s) {
    s = { key, kind, path, query, id: '', status: new Set(), logs: new Set(), sentEvery: 0, n: 0, value: undefined, have: false, at: '', live: false };
    subs.set(key, s);
    if (kind === 'status') s.status.add(l as StatusListener);
    else s.logs.add(l as LogListener);
    subscribeOnSocket(s);
  } else {
    if (kind === 'status') s.status.add(l as StatusListener);
    else s.logs.add(l as LogListener);
    // Another window showing the same read is given what the page has at once.
    if (kind === 'status' && s.have) (l as StatusListener).value(s.value, s.at);
    if (kind !== 'status' && s.live) (l as LogListener).live();
    if (s.live && minEvery(s) !== s.sentEvery) queueSub(s);
  }
  const sub = s;
  return () => {
    if (kind === 'status') sub.status.delete(l as StatusListener);
    else sub.logs.delete(l as LogListener);
    if (sub.status.size + sub.logs.size > 0) {
      if (sub.live && minEvery(sub) !== sub.sentEvery) queueSub(sub);
      return;
    }
    subs.delete(sub.key);
    if (sub.id) byId.delete(sub.id);
    if (sub.live) events.send({ type: 'unsubscribe', ids: [sub.id] });
  };
}

/** A row's key in a patch: its id, or its name where a view's rows have no id (the core's rowKey). */
const rowKey = (r: Record<string, unknown>) => String(typeof r.id === 'string' ? r.id : r.name);

/** The answer a patch makes from the one before (internal/commit/pushdiff.go is the core's side). */
export function applyPatch(prev: unknown, patch: Record<string, unknown>): unknown {
  const out: Record<string, unknown> = { ...(prev && typeof prev === 'object' && !Array.isArray(prev) ? (prev as Record<string, unknown>) : {}) };
  const set = patch.set as Record<string, unknown> | undefined;
  if (set) for (const [k, v] of Object.entries(set)) out[k] = v;
  for (const k of (patch.del as string[] | undefined) ?? []) delete out[k];
  const rp = patch.rows as { put?: Record<string, unknown>[]; del?: string[]; order?: string[] } | undefined;
  if (!rp) return out;
  const rows = Array.isArray(out.rows) ? (out.rows as Record<string, unknown>[]) : [];
  const byKey = new Map(rows.map((r) => [rowKey(r), r]));
  const gone = new Set(rp.del ?? []);
  let order = rows.map((r) => rowKey(r)).filter((id) => !gone.has(id));
  for (const id of gone) byKey.delete(id);
  for (const r of rp.put ?? []) {
    const id = rowKey(r);
    if (!byKey.has(id)) order.push(id);
    byKey.set(id, r);
  }
  if (rp.order) order = rp.order;
  out.rows = order.map((id) => byKey.get(id));
  return out;
}

function errText(e: unknown): string {
  const o = (e ?? {}) as { message?: string; problem?: { problems?: { message?: string }[] }; status?: number };
  const ps = o.problem?.problems?.map((p) => p.message).filter(Boolean);
  if (ps && ps.length) return ps.join('; ');
  return o.message ?? `the box answered ${o.status ?? 'an error'}`;
}

function onStatus(m: EventMsg) {
  const s = byId.get(String(m.id));
  if (!s) return;
  const n = typeof m.n === 'number' ? m.n : 0;
  if (m.error) {
    s.n = n || s.n;
    const msg = errText(m.error);
    if (m.ended) {
      // The read is not pushed: the window polls it, as before, and is told why by its own read.
      noPush.add(s.key);
      s.live = false;
      byId.delete(s.id);
      bump();
    }
    s.status.forEach((l) => l.error(msg));
    return;
  }
  if ('full' in m) {
    s.value = m.full;
  } else if (m.patch && s.have && n === s.n + 1) {
    s.value = applyPatch(s.value, m.patch as Record<string, unknown>);
  } else {
    // A patch to an answer this page does not have (a number missed): ask for the whole answer.
    events.send({ type: 'resync', ids: [s.id] });
    return;
  }
  s.n = n;
  s.have = true;
  s.at = String(m.at ?? '');
  s.status.forEach((l) => l.value(s.value, s.at));
}

function onLog(m: EventMsg) {
  const s = byId.get(String(m.id));
  if (!s) return;
  if (m.live) s.logs.forEach((l) => l.live());
  if (m.error) {
    const msg = errText(m.error);
    if (m.ended) {
      noPush.add(s.key);
      s.live = false;
      byId.delete(s.id);
      bump();
    }
    s.logs.forEach((l) => l.error(msg));
  }
  if (Array.isArray(m.rows) || m.skipped || m.withheld) {
    const rows = (Array.isArray(m.rows) ? m.rows : []) as Record<string, unknown>[];
    s.logs.forEach((l) => l.lines(rows, Number(m.skipped ?? 0), Number(m.withheld ?? 0)));
  }
}

events.on((m) => {
  if (m.type === 'hello') {
    // A socket that started over: nothing subscribed survives it. Everything is asked again; what was refused is
    // tried again too (a restarted core may push it).
    noPush.clear();
    byId.clear();
    for (const s of subs.values()) {
      s.live = false;
      subscribeOnSocket(s);
    }
    bump();
  } else if (m.type === 'status') onStatus(m);
  else if (m.type === 'log' || m.type === 'history') onLog(m);
});

let wasOpen = events.get().state === 'open';
events.subscribe(() => {
  const open = events.get().state === 'open';
  if (wasOpen && !open) {
    // Down: every window polls until the socket is back and has subscribed again.
    for (const s of subs.values()) s.live = false;
    byId.clear();
    bump();
  }
  wasOpen = open;
});

/** For the tests: forget every subscription. */
export function resetPush(): void {
  subs.clear();
  byId.clear();
  noPush.clear();
  queued = [];
  bump();
}

/** For the tour: the subscriptions the page holds, by kind, path and query. */
export function pushSubs(): { key: string; live: boolean; listeners: number }[] {
  return [...subs.values()].map((s) => ({ key: s.key, live: s.live, listeners: s.status.size + s.logs.size }));
}

import { useEffect, useMemo, useRef, useState } from 'react';
import { useLive } from '../../api/useLive';
import { ApiError, get, post } from '../../api/client';
import { candidateStore, useCandidate, useSchema } from '../../api/stores';
import { events } from '../../api/events';
import { candidateGone } from '../commit/state';
import { useSeen } from '../../windows/live';
import type { ChainRow, PairInfo, RuleRow, RuleStatus } from './rules';

// What the matrix and the rules window read, and how often: the matrix (every pair, explicit or not) and the rule
// list from this session's candidate when it has one, so a pending move shows at once; the rules' counters from
// their status; a pair's compiled chain only while its section is open. All polled only while the window is seen,
// marked background (06-webui.md, Live data).

export interface Matrix {
  pairs: PairInfo[];
  'unzoned-interfaces'?: string[] | null;
  'lint-findings'?: string[] | null;
  notes?: string[] | null;
}

async function withCandidate<T>(f: (cid: string) => Promise<T>): Promise<T> {
  const cid = candidateStore.get().id;
  try {
    return await f(cid);
  } catch (e) {
    // A candidate committed or discarded meanwhile: what is running, then.
    if (cid && e instanceof ApiError && e.status === 404) {
      candidateGone(cid);
      return f('');
    }
    throw e;
  }
}

// One read shared by every window that asks for the same thing while it is under way or was answered within the
// last second: the rules window and the matrix both poll the matrix, and two windows open on one box read it once
// (A-4548). Keyed by the candidate, so a pending change is never answered from running's read.
const shared = new Map<string, { at: number; p: Promise<unknown> }>();
const SHARE_MS = 1000;

export function sharedRead<T>(key: string, read: () => Promise<T>): Promise<T> {
  const now = Date.now();
  const hit = shared.get(key);
  if (hit && (hit.at === 0 || now - hit.at < SHARE_MS)) return hit.p as Promise<T>;
  const entry = { at: 0, p: Promise.resolve() as Promise<unknown> };
  entry.p = read().then(
    (v) => {
      entry.at = Date.now();
      return v;
    },
    (e) => {
      shared.delete(key);
      throw e;
    },
  );
  shared.set(key, entry);
  return entry.p as Promise<T>;
}

/** Forget what was shared, after a change of the candidate or the running config. */
export function forgetShared(): void {
  shared.clear();
}

export function loadMatrix(): Promise<Matrix> {
  return withCandidate((cid) => sharedRead('matrix:' + cid, () => post<Matrix>('/rest/firewall/policy/action/matrix', cid ? { candidate: cid } : {}, { background: true })));
}

export function loadRules(): Promise<RuleRow[]> {
  return withCandidate((cid) => sharedRead('rules:' + cid, () => get<{ rows?: RuleRow[] }>('/rest/firewall/rule', { background: true, ...(cid ? { candidate: cid } : {}) }))).then((o) => o.rows ?? []);
}

/** The rules' counters, pushed over the event socket while it is open and polled every period while not, only while
 * the window is seen (A-4737). The same read as loadRuleStatus. */
export function useRuleStatus(winId: number, period: number, on: boolean): { v: Map<string, RuleStatus> | null; err: string } {
  const seen = useSeen(winId);
  const live = useLive<{ rows?: { id: string; status?: RuleStatus }[] }>(on ? RULE_STATUS_URL : null, on && seen, period);
  const v = useMemo(() => (live.v ? new Map((live.v.rows ?? []).map((r) => [r.id, r.status ?? {}])) : null), [live.v]);
  return { v, err: live.err };
}

const RULE_STATUS_URL = '/rest/firewall/rule?view=status&fields=packets,bytes,pairs,dynamic,owner,last-hit,last-hit-within,last-hit-since,last-hit-before';

export async function loadRuleStatus(): Promise<Map<string, RuleStatus>> {
  const out = await sharedRead('rulestatus', () => get<{ rows?: { id: string; status?: RuleStatus }[] }>('/rest/firewall/rule?view=status&fields=packets,bytes,pairs,dynamic,owner,last-hit,last-hit-within,last-hit-since,last-hit-before', { background: true }));
  return new Map((out.rows ?? []).map((r) => [r.id, r.status ?? {}]));
}

export interface Chain {
  rows: ChainRow[];
  countersUnreadable?: string;
}

export function loadChain(from: string, to: string): Promise<Chain> {
  return withCandidate((cid) => post<{ rows?: ChainRow[]; 'counters-unreadable'?: string }>('/rest/firewall/policy/action/compile', { from, to, ...(cid ? { candidate: cid } : {}) }, { background: true })).then((o) => ({
    rows: o.rows ?? [],
    countersUnreadable: o['counters-unreadable'],
  }));
}

/** A value read every period while the window is seen, again at once when the candidate or the running config
 * changes, and kept with its error. */
export function usePolled<T>(winId: number, period: number, read: (() => Promise<T>) | null, deps: unknown[] = []): { v: T | null; err: string; reload: () => void } {
  const seen = useSeen(winId);
  const c = useCandidate();
  const [v, setV] = useState<T | null>(null);
  const [err, setErr] = useState('');
  const [n, setN] = useState(0);
  const readRef = useRef(read);
  readRef.current = read;
  useEffect(
    () =>
      events.on((m) => {
        if (m.type === 'commit' || m.type === 'candidate') {
          forgetShared();
          setN((x) => x + 1);
        }
      }),
    [],
  );
  useEffect(() => {
    if (!seen || !readRef.current) return;
    let stop = false;
    let busy = false;
    const tick = async () => {
      // A read slower than the period is not asked again on top of itself (A-4548).
      if (busy) return;
      busy = true;
      try {
        const out = await readRef.current!();
        if (!stop) {
          setV(out);
          setErr('');
        }
      } catch (e) {
        if (!stop) setErr(e instanceof Error ? e.message : String(e));
      } finally {
        busy = false;
      }
    };
    void tick();
    const id = setInterval(() => void tick(), period);
    return () => {
      stop = true;
      clearInterval(id);
    };
    // deps name what the read depends on
  }, [seen, period, c.id, c.pending, n, !!read, ...deps]);
  return { v, err, reload: () => setN((x) => x + 1) };
}

/** Whether the schema has what a window reads, so a box without the firewall shows why, not an empty grid. */
export function useHas(path: string, action?: string): boolean {
  const { byPath } = useSchema();
  const o = byPath.get(path);
  return !!o && (!action || !!o.actions?.some((a) => a.name === action));
}

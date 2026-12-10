import { useSyncExternalStore } from 'react';
import { get } from '../api/client';
import type { EventMsg } from '../api/events';

// Alerts (06-webui.md, How it behaves): the top bar's count of alarms updates quietly, and a serious event also
// shows a brief toast that opens its cause. Serious is an alarm raised, or made worse, at error or critical (an
// alarm that does not say reads as its kind's declared severity, else warning, as /system/health reads it), and a safe-mode revert. The count is the
// alarms nobody has acknowledged, as /system/health counts them for the top bar (A-4371).

export interface HealthRow {
  id?: string;
  severity?: string;
  cause?: string;
  object?: string;
  link?: string;
  acknowledged?: boolean | string;
}

export const acked = (r: HealthRow) => r.acknowledged === true || r.acknowledged === 'yes';
export const sevOf = (s: unknown) => (typeof s === 'string' && s ? s : 'warning');
/** The severity a chip shows: one of the four as the core sent it (the core sends the one the alarm has), else warning. */
export const chipSeverity = (s: unknown): 'info' | 'warning' | 'error' | 'critical' =>
  s === 'info' || s === 'warning' || s === 'error' || s === 'critical' ? s : 'warning';
export const serious = (sev: unknown) => ['error', 'critical'].includes(sevOf(sev));

export interface Counts {
  total: number;
  worst: 'none' | 'info' | 'warning' | 'error' | 'critical';
}
const RANK = ['none', 'info', 'warning', 'error', 'critical'] as const;

export function countOf(rows: HealthRow[]): Counts {
  let worst = 0;
  let total = 0;
  for (const r of rows) {
    if (acked(r)) continue;
    total++;
    worst = Math.max(worst, RANK.indexOf(sevOf(r.severity) as (typeof RANK)[number]));
  }
  return { total, worst: RANK[Math.max(0, worst)] };
}

export interface Toast {
  id: number;
  kind: 'alarm' | 'revert';
  /** The alarm's kind, which /system/health lists as its id. */
  alarm?: string;
  severity?: string;
  text: string;
}

/** An alarm event's alarm: the core sends the alarm as it keeps it, under "alarm". */
export function alarmOf(m: EventMsg): { kind: string; detail: string; severity: string } | null {
  const a = (m.alarm ?? null) as { kind?: unknown; detail?: unknown; severity?: unknown } | null;
  if (!a || typeof a.kind !== 'string') return null;
  return { kind: a.kind, detail: typeof a.detail === 'string' ? a.detail : '', severity: typeof a.severity === 'string' ? a.severity : '' };
}

/**
 * The toast an event makes, or null: only a serious one, and never for an alarm clearing. An alarm's severity is
 * the one /system/health lists for it now (the registry's, where the raiser did not say), read after the event;
 * a change of severity toasts only when it became serious.
 */
export function toastFor(m: EventMsg, id: number, before: HealthRow[], after: HealthRow[]): Toast | null {
  if (m.type === 'alarm' && (m.op === 'raised' || m.op === 'changed')) {
    const a = alarmOf(m);
    if (!a) return null;
    const now = after.find((r) => r.id === a.kind);
    const was = before.find((r) => r.id === a.kind);
    const sev = now ? sevOf(now.severity) : sevOf(a.severity);
    if (!serious(sev) || (now && acked(now))) return null;
    if (m.op === 'changed' && was && serious(was.severity)) return null;
    // What is wrong, in the words of the part that raised it; the kind (an id) only when there are none (A-4379).
    return { id, kind: 'alarm', alarm: a.kind, severity: sev, text: a.detail || a.kind };
  }
  if (m.type === 'safe-mode' && m.op === 'revert') return { id, kind: 'revert', text: typeof m.holder === 'string' ? m.holder : '' };
  return null;
}

/** How long a toast stays: long enough to read, short enough never to cover controls for long. */
export const TOAST_MS = 7000;
/** At most this many at once; the oldest goes first. */
export const TOAST_MAX = 3;

interface AlertState {
  counts: Counts;
  rows: HealthRow[];
  /** Whether this user may read the alarms: one that may not sees no count at all. */
  readable: boolean;
  error: string;
  toasts: Toast[];
}
let st: AlertState = { counts: { total: 0, worst: 'none' }, rows: [], readable: true, error: '', toasts: [] };
const ls = new Set<() => void>();
function set(p: Partial<AlertState>) {
  st = { ...st, ...p };
  ls.forEach((l) => l());
}
export const alertStore = {
  get: () => st,
  subscribe(l: () => void) {
    ls.add(l);
    return () => void ls.delete(l);
  },
};
export const useAlerts = () => useSyncExternalStore(alertStore.subscribe, alertStore.get);

export async function loadAlarms() {
  try {
    const out = await get<{ rows?: HealthRow[] }>('/rest/system/health', { background: true });
    const rows = out.rows ?? [];
    set({ rows, counts: countOf(rows), readable: true, error: '' });
  } catch (e) {
    const status = (e as { status?: number }).status;
    if (status === 403 || status === 404) set({ readable: false, error: '' });
    else set({ error: e instanceof Error ? e.message : String(e) });
  }
}

let nextToast = 1;
const timers = new Map<number, ReturnType<typeof setTimeout>>();

export function dropToast(id: number) {
  clearTimeout(timers.get(id));
  timers.delete(id);
  set({ toasts: st.toasts.filter((x) => x.id !== id) });
}

/** Holds a toast while the pointer or focus is on it, and starts its time again after. */
export function holdToast(id: number, hold: boolean) {
  clearTimeout(timers.get(id));
  if (!hold) timers.set(id, setTimeout(() => dropToast(id), TOAST_MS));
}

export async function onEvent(m: EventMsg) {
  const before = st.rows;
  if (m.type === 'alarm' || m.type === 'hello' || m.type === 'gap') await loadAlarms();
  const tst = toastFor(m, nextToast, before, st.rows);
  if (!tst) return;
  nextToast++;
  const list = [...st.toasts, tst];
  while (list.length > TOAST_MAX) {
    const old = list.shift()!;
    clearTimeout(timers.get(old.id));
    timers.delete(old.id);
  }
  set({ toasts: list });
  timers.set(tst.id, setTimeout(() => dropToast(tst.id), TOAST_MS));
}

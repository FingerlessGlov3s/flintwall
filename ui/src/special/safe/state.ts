import { useSyncExternalStore } from 'react';
import { get, post } from '../../api/client';
import { events } from '../../api/events';
import { refresh, session } from '../../api/session';
import type { Report } from '../commit/flow';

// Safe mode as the top bar shows it (06-webui.md, Safe mode in the UI; 03-config-and-commit.md, Safe mode): who
// holds the box's one guard, since when, how many commits it covers, and the guard's grace or timer. The core holds
// it; the page reads it, and again on every safe-mode and commit message of the event socket. While this session
// holds it, the event socket's open connection is what keeps it alive (the core's attachment), so a page that loses
// its path loses the guard after the grace, and the page says so when it is back.

export interface SafeStatus {
  owner: string;
  session: string;
  via?: string;
  since: string;
  checkpoint: number;
  commits: number;
  grace: string;
  deadline?: string;
  'revert-failed'?: boolean;
}

export type Notice =
  | { kind: 'reverted'; at?: string; reason?: string; commits: number; rev?: number }
  | { kind: 'ended'; by?: string }
  | { kind: 'kept' }
  | { kind: 'discarded'; report: Report };

interface State {
  loaded: boolean;
  status: SafeStatus | null;
  busy: boolean;
  error: string;
  notice: Notice | null;
}

let st: State = { loaded: false, status: null, busy: false, error: '', notice: null };
const ls = new Set<() => void>();
function set(p: Partial<State>) {
  st = { ...st, ...p };
  ls.forEach((l) => l());
}
export const safeState = {
  get: () => st,
  subscribe(l: () => void) {
    ls.add(l);
    return () => void ls.delete(l);
  },
};
export const useSafe = () => useSyncExternalStore(safeState.subscribe, safeState.get);

/** Whether this session holds the guard: the guard's session is the one the core says this page is. */
export function isMine(s: SafeStatus | null, sessionId: string | undefined): boolean {
  return !!s && !!sessionId && s.session === sessionId;
}

/** What the top bar says of the guard: off, mine (with the count), or held by another user. */
export function describe(s: SafeStatus | null, sessionId: string | undefined): { state: 'off' | 'mine' | 'other' | 'failed'; holder?: string; commits: number } {
  if (!s) return { state: 'off', commits: 0 };
  if (s['revert-failed']) return { state: 'failed', holder: s.owner, commits: s.commits };
  return { state: isMine(s, sessionId) ? 'mine' : 'other', holder: s.owner, commits: s.commits };
}

export async function loadSafe(): Promise<SafeStatus | null> {
  try {
    const out = await get<{ 'safe-mode'?: SafeStatus | null }>('/rest/safe-mode', { background: true });
    set({ loaded: true, status: out['safe-mode'] ?? null, error: '' });
  } catch (e) {
    set({ loaded: true, error: e instanceof Error ? e.message : String(e) });
  }
  return st.status;
}

async function act(action: 'on' | 'off' | 'discard' | 'takeover'): Promise<Report | null> {
  set({ busy: true, error: '' });
  // Turning it off here is not losing it: the revert a discard makes is this page's own, and said as such.
  if (action === 'off' || action === 'discard') heldHere = null;
  try {
    const out = await post<Report & SafeStatus>('/rest/safe-mode', { action });
    // The session's own view of the guard, which the idle warning reads, is read again too.
    await refresh(true).catch(() => undefined);
    return action === 'discard' ? (out as Report) : null;
  } catch (e) {
    set({ error: e instanceof Error ? e.message : String(e) });
    return null;
  } finally {
    set({ busy: false });
    await loadSafe();
  }
}

export const turnOn = () => act('on');
export const takeOver = () => act('takeover');

/** Turning off: keep everything committed under it, or revert to the checkpoint now. */
export async function turnOff(keep: boolean) {
  const rep = await act(keep ? 'off' : 'discard');
  if (!st.error) set({ notice: keep ? { kind: 'kept' } : rep ? { kind: 'discarded', report: rep } : null });
}

export const dismissNotice = () => set({ notice: null });

// The page that held the guard and lost its socket: when the socket is back, the guard is read again, and if it is
// no longer this session's, the page says what happened to it: reverted (the history's newest safe-mode revert after
// the checkpoint), or ended some other way.

interface HistEntry {
  rev: number;
  time?: string;
  author?: string;
  source?: string;
  message?: string;
  status?: string;
  'revert-to'?: number;
}

/** From the newest commits: the safe-mode revert that undid a run from the checkpoint, and how many of the user's
 * own commits it took back. Null when there is none. */
export function findRevert(hist: HistEntry[], user: string, checkpoint?: number): Extract<Notice, { kind: 'reverted' }> | null {
  const sorted = [...hist].sort((a, b) => b.rev - a.rev);
  const rv = sorted.find((h) => h.source === 'safe-mode-revert' && (checkpoint === undefined || h['revert-to'] === checkpoint));
  if (!rv) return null;
  const from = rv['revert-to'] ?? 0;
  const mine = sorted.filter((h) => h.rev > from && h.rev < rv.rev && h.author === user && h.status === 'applied').length;
  if (checkpoint === undefined && mine === 0) return null;
  return { kind: 'reverted', at: rv.time, reason: rv.message, commits: mine, rev: rv.rev };
}

let heldHere: SafeStatus | null = null;
let wasOpen = false;
let lost = false;

async function afterReconnect() {
  const before = heldHere;
  const now = await loadSafe();
  if (!before) return;
  if (isMine(now, session.get().self?.id)) return;
  heldHere = null;
  const hist = await get<{ commits?: HistEntry[] }>('/rest/history?limit=20', { background: true }).catch(() => ({ commits: [] }));
  const rv = findRevert(hist.commits ?? [], session.get().self?.user ?? '', before.checkpoint);
  set({ notice: rv ?? { kind: 'ended', by: now?.owner } });
}

safeState.subscribe(() => {
  if (isMine(st.status, session.get().self?.id)) heldHere = st.status;
});

// Any loss of an open socket counts, whether it went down or was closed and opened again.
events.subscribe(() => {
  const e = events.get();
  if (e.state !== 'open' && wasOpen) lost = true;
  if (e.state === 'open') {
    wasOpen = true;
    if (lost) {
      lost = false;
      void afterReconnect();
    }
  }
});

events.on((m) => {
  if (m.type === 'safe-mode' || m.type === 'commit' || m.type === 'hello') void loadSafe();
  // A revert of this session's guard while the page is open, by its timer or its grace.
  if (m.type === 'safe-mode' && m.op === 'revert' && heldHere) {
    const cp = heldHere.checkpoint;
    heldHere = null;
    void get<{ commits?: HistEntry[] }>('/rest/history?limit=20', { background: true })
      .then((h) => set({ notice: findRevert(h.commits ?? [], session.get().self?.user ?? '', cp) ?? { kind: 'reverted', commits: 0 } }))
      .catch(() => set({ notice: { kind: 'reverted', commits: 0 } }));
  }
});

// After a new login: a safe-mode revert of this user's own commits since the last time this browser said so. The
// browser's storage only keeps which revert it has told of; the facts are the box's history.

const SEEN = 'fw-safe-revert-seen';

export async function checkAfterLogin(now = Date.now()) {
  const user = session.get().self?.user ?? '';
  const hist = await get<{ commits?: HistEntry[] }>('/rest/history?limit=20', { background: true }).catch(() => null);
  if (!hist) return;
  const rv = findRevert(hist.commits ?? [], user);
  if (!rv || !rv.rev) return;
  if (rv.at && now - Date.parse(rv.at) > 24 * 3600 * 1000) return;
  let seen = '';
  try {
    seen = localStorage.getItem(`${SEEN}:${user}`) ?? '';
  } catch {
    /* no storage: the notice shows each time, which is the safe side */
  }
  if (seen === String(rv.rev)) return;
  set({ notice: rv });
}

export function rememberSeen(rev: number | undefined) {
  if (!rev) return;
  try {
    localStorage.setItem(`${SEEN}:${session.get().self?.user ?? ''}`, String(rev));
  } catch {
    /* nothing kept; the notice may show again */
  }
}

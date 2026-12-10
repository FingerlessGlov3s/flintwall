import { useSyncExternalStore } from 'react';

// The one event socket a tab holds (/rest/events, A-3478): alarms, commits, candidate changes, safe mode, the
// session's own warnings, jobs and notices. It reconnects by itself and resumes where it left off; while it is
// down the bottom bar says so at once, never quietly.

export interface EventMsg {
  type: string;
  seq?: number;
  [k: string]: unknown;
}

export type SocketState = 'connecting' | 'open' | 'down';

interface State {
  state: SocketState;
  /** When it last went down, by this browser's clock, or 0. */
  downSince: number;
  /** The core's instance: a different one on reconnect means the core restarted. */
  instance: string;
  restarted: boolean;
  /** Messages missed that a resume could not replay, -1 for an unknown number. */
  gap: number | null;
  attempts: number;
}

let st: State = { state: 'connecting', downSince: 0, instance: '', restarted: false, gap: null, attempts: 0 };
const listeners = new Set<() => void>();
const handlers = new Set<(m: EventMsg) => void>();
function set(p: Partial<State>) {
  st = { ...st, ...p };
  listeners.forEach((l) => l());
}

let ws: WebSocket | null = null;
let lastSeq = 0;
let timer: ReturnType<typeof setTimeout> | undefined;
let stopped = true;
let clockCb: ((skewMs: number) => void) | null = null;
let caps: string[] = [];

/** The wait before the next attempt: 1, 2, 4, then 8 seconds at most. */
export function backoff(attempt: number): number {
  return Math.min(8000, 1000 * 2 ** Math.max(0, attempt));
}

/** The socket's address: the page's own host, so the policy's connect-src 'self' covers it. */
export function socketURL(loc: { protocol: string; host: string }): string {
  return `${loc.protocol === 'https:' ? 'wss:' : 'ws:'}//${loc.host}/rest/events`;
}

function connect() {
  if (stopped) return;
  set({ state: st.state === 'down' ? 'down' : 'connecting' });
  const sock = new WebSocket(socketURL(location));
  ws = sock;
  sock.onopen = () => {
    if (st.instance) sock.send(JSON.stringify({ type: 'resume', instance: st.instance, after: lastSeq }));
  };
  sock.onmessage = (ev) => {
    let m: EventMsg;
    try {
      m = JSON.parse(String(ev.data));
    } catch {
      return;
    }
    if (m.type === 'hello') {
      // What the core pushes on this socket (A-4733): none from an older core, which the page then polls.
      caps = Array.isArray(m.push) ? m.push.map(String) : [];
      const inst = String(m.instance ?? '');
      set({ state: 'open', downSince: 0, attempts: 0, restarted: !!st.instance && inst !== st.instance, instance: inst });
      if (typeof m.seq === 'number' && (!lastSeq || inst !== st.instance)) lastSeq = m.seq;
    } else if (m.type === 'ping') {
      sock.send(JSON.stringify({ type: 'pong', t: m.t }));
      if (typeof m.t === 'number') clockCb?.(m.t - Date.now());
    } else if (m.type === 'gap') {
      set({ gap: typeof m.missed === 'number' ? m.missed : -1 });
    }
    if (typeof m.seq === 'number' && m.type !== 'hello') lastSeq = Math.max(lastSeq, m.seq);
    handlers.forEach((h) => h(m));
  };
  sock.onclose = () => {
    if (ws !== sock) return;
    ws = null;
    caps = [];
    if (stopped) return;
    set({ state: 'down', downSince: st.downSince || Date.now(), attempts: st.attempts + 1 });
    timer = setTimeout(connect, backoff(st.attempts - 1));
  };
}

export const events = {
  start(onClock?: (skewMs: number) => void) {
    clockCb = onClock ?? null;
    if (!stopped) return;
    stopped = false;
    connect();
  },
  stop() {
    stopped = true;
    clearTimeout(timer);
    ws?.close();
    ws = null;
    set({ state: 'connecting', instance: '', restarted: false, gap: null, attempts: 0, downSince: 0 });
    lastSeq = 0;
  },
  /** What the core pushes on the open socket ("status", "log"), from its hello; none while it is down. */
  caps: (): readonly string[] => (ws && ws.readyState === 1 && st.state === 'open' ? caps : []),
  /** Sends a message on the open socket; false when there is none (down, or a pop-out, which has no socket). */
  send(m: object): boolean {
    if (!ws || ws.readyState !== 1) return false;
    ws.send(JSON.stringify(m));
    return true;
  },
  /** Drops the socket as a lost connection would, for the test tour: the UI must say so and reconnect. */
  drop() {
    ws?.close();
  },
  on(h: (m: EventMsg) => void) {
    handlers.add(h);
    return () => void handlers.delete(h);
  },
  get: () => st,
  subscribe(l: () => void) {
    listeners.add(l);
    return () => void listeners.delete(l);
  },
  clearNotes: () => set({ restarted: false, gap: null }),
  /**
   * In a pop-out, which holds no socket of its own: a message the main page's socket had, handed on (A-4362). It
   * goes to the same handlers as the socket's own.
   */
  inject(m: EventMsg) {
    handlers.forEach((h) => h(m));
  },
  /** In a pop-out: the main page's socket's state, or down when no main page is there. */
  setRemote(state: SocketState) {
    set({ state, downSince: state === 'down' ? st.downSince || Date.now() : 0 });
  },
};

export const useEvents = () => useSyncExternalStore(events.subscribe, events.get);

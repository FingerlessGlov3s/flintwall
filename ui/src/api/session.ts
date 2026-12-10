import { useSyncExternalStore } from 'react';
import { ApiError, CoreDownError, get, NoSessionError, onClient, post, setCSRF, skewFrom } from './client';
import { setBoxSkew } from '../tz/time';

// The session, as the core holds it (A-3467): the page asks GET /rest/session what it is and what it owes, and
// shows the step that comes next. Nothing about the session is kept in the browser but the cookie, which is
// HttpOnly, and the CSRF token in memory.

export interface SessionSelf {
  id?: string;
  user: string;
  group?: string;
  via?: string;
  source?: string;
  'login-source'?: string;
  'second-factor'?: string;
  'must-change'?: boolean;
  started?: string;
  expires?: string;
  'idle-limit'?: number;
  'idle-left'?: number;
  'idle-policy'?: string;
  'commit-mode'?: string;
  'safe-mode'?: { held: boolean; mine: boolean; holder?: string };
  permissions?: string[];
  access?: Record<string, string>;
  csrf?: string;
}

export interface LoginInfo {
  box: string;
  banner: string;
  core: 'up' | 'down';
  /** The box's clock, RFC 3339, for the clock check before login. */
  time: string;
}

export type Phase = 'loading' | 'core-down' | 'login' | 'second-factor' | 'enrol' | 'must-change' | 'ready';

export interface SessionState {
  phase: Phase;
  info: LoginInfo | null;
  self: SessionSelf | null;
  /** A message for the login page: why the user is there. Key into the catalogue. */
  note: 'ended' | 'logged-out' | 'idle' | null;
  /** The box's clock minus this browser's, in ms, from the last answer that said. */
  skewMs: number;
  /** When the user last did something that counts as activity, by this browser's clock. */
  activeAt: number;
  /** In core-down: the web process said the core is down, or nothing answered at all. */
  down?: 'core' | 'unreachable';
}

let st: SessionState = { phase: 'loading', info: null, self: null, note: null, skewMs: 0, activeAt: Date.now() };
const listeners = new Set<() => void>();
function set(p: Partial<SessionState>) {
  if (p.skewMs !== undefined) setBoxSkew(p.skewMs); // ages are read against the box's clock (A-5407)
  st = { ...st, ...p };
  listeners.forEach((l) => l());
}
export const session = {
  get: () => st,
  subscribe(l: () => void) {
    listeners.add(l);
    return () => void listeners.delete(l);
  },
};
export const useSession = () => useSyncExternalStore(session.subscribe, session.get);

onClient((e) => {
  if (e.kind === 'no-session' && st.phase !== 'login') set({ phase: 'login', self: null, note: st.phase === 'ready' ? 'ended' : st.note });
  // No answer at all is the path to the box, not the core: the page says which.
  if (e.kind === 'core-down') set({ phase: 'core-down', down: e.unreachable ? 'unreachable' : 'core' });
  if (e.kind === 'clock') set({ skewMs: e.skewMs });
  if (e.kind === 'activity') st.activeAt = Date.now();
});

/** The box's clock minus this browser's, from another source than an answer's Date header. */
export function noteSkew(ms: number) {
  set({ skewMs: ms });
}

/** Over this, the UI says the clocks differ (the audit's clock check: 30 seconds). */
export const SKEW_LIMIT_MS = 30_000;

export function phaseOf(s: SessionSelf): Phase {
  if (s['second-factor'] === 'wanted') return 'second-factor';
  if (s['second-factor'] === 'enrol') return 'enrol';
  if (s['must-change']) return 'must-change';
  return 'ready';
}

/** Reads the web process's login facts, then the session, and moves to the step that comes next. */
export async function boot(): Promise<void> {
  try {
    const sentAt = Date.now();
    const r = await fetch('/login-info', { headers: { Accept: 'application/json' }, cache: 'no-store', credentials: 'same-origin' });
    const skew = skewFrom(r.headers.get('Date'), sentAt, Date.now());
    const info = (await r.json()) as LoginInfo;
    set({ info, skewMs: skew ?? st.skewMs });
    if (info.core === 'down') return set({ phase: 'core-down', down: 'core' });
  } catch {
    return set({ phase: 'core-down', down: 'unreachable' });
  }
  await refresh();
}

/**
 * Asks the core what this session is now. In the background, the asking is not activity, so it can learn how
 * long the session has left without lengthening it; the core's idle-left then sets this tab's idea of when the
 * user was last active, which activity in another tab of the session moves too.
 */
export async function refresh(background = false): Promise<void> {
  try {
    const self = await get<SessionSelf>('/rest/session', { background });
    setCSRF(self.csrf ?? '');
    const limit = self['idle-limit'];
    const left = self['idle-left'];
    if (typeof limit === 'number' && typeof left === 'number') st.activeAt = Date.now() - (limit - left) * 1000;
    set({ self, phase: phaseOf(self) });
  } catch (e) {
    if (e instanceof NoSessionError) return set({ phase: 'login', self: null });
    if (e instanceof CoreDownError) return set({ phase: 'core-down' });
    throw e;
  }
}

export type LoginResult = 'ok' | 'failed' | 'rate' | 'busy' | 'full' | 'core-down';

/**
 * The login, through the web process's own /login, which asks the core (A-1560). Every refusal reads the same,
 * whatever the reason: a wrong name, password, address or a lockout.
 */
export async function login(name: string, password: string): Promise<LoginResult> {
  let r: Response;
  try {
    r = await fetch('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Flintwall-CSRF': 'login' },
      body: JSON.stringify({ name, password }),
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
    });
  } catch {
    return 'core-down';
  }
  switch (r.status) {
    case 200:
      set({ note: null });
      await refresh();
      return 'ok';
    case 429:
      return 'rate';
    case 409:
      // Only after the name and password were right: the session table is full (A-4353).
      return 'full';
    case 503: {
      const j = await r.json().catch(() => ({}));
      return j?.reason === 'busy' ? 'busy' : 'core-down';
    }
    default:
      return 'failed';
  }
}

/** The second factor's code, or a recovery code. */
export async function verifyCode(code: string): Promise<boolean> {
  try {
    await post('/rest/session/second-factor', { code });
  } catch (e) {
    if (e instanceof ApiError) return false;
    throw e;
  }
  await refresh();
  return true;
}

export async function enrolStart(currentPassword: string): Promise<{ secret: string; uri: string }> {
  return post(`/rest/system/user/${encodeURIComponent(st.self?.user ?? '')}/action/enrol-totp`, currentPassword ? { 'current-password': currentPassword } : {});
}

export async function enrolConfirm(code: string): Promise<string[]> {
  const out = await post<{ 'recovery-codes'?: string[] }>(`/rest/system/user/${encodeURIComponent(st.self?.user ?? '')}/action/confirm-totp`, { code });
  return out['recovery-codes'] ?? [];
}

export async function setPassword(current: string, next: string): Promise<void> {
  await post(`/rest/system/user/${encodeURIComponent(st.self?.user ?? '')}/action/set-password`, { password: next, 'current-password': current });
  await refresh();
}

/** Logout through the web process's /logout, which ends the session in the core and clears the cookie. */
export async function logout(note: SessionState['note'] = 'logged-out'): Promise<void> {
  const csrf = st.self?.csrf ?? '';
  try {
    await fetch('/logout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf }).toString(),
      credentials: 'same-origin',
      cache: 'no-store',
    });
  } catch {
    /* the cookie may still be set; the login page is shown either way */
  }
  setCSRF('');
  set({ phase: 'login', self: null, note });
}

/** Keeps the session: one request that counts as the user's activity. */
export async function stayActive(): Promise<void> {
  await refresh();
}

// Every request the UI makes, in one place. Same origin only (the policy allows nothing else). A request that
// changes anything carries the session's CSRF header, which the web process requires of every write; a poll
// is marked background, so it is not the user being active; and the Date header of each answer is the box's
// clock, which the clock check reads.

export const HEADER_CSRF = 'X-Flintwall-CSRF';
export const HEADER_BACKGROUND = 'X-Flintwall-Background';
export const HEADER_CANDIDATE = 'X-Flintwall-Candidate';

export interface Problem {
  severity?: string;
  code?: string;
  rule?: string;
  path?: string;
  field?: string;
  message?: string;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly problems: Problem[],
    message: string,
  ) {
    super(message);
  }
  code(): string {
    return this.problems[0]?.code ?? '';
  }
}

/** The core is not answering: the web process said so, or nothing answered at all. */
export class CoreDownError extends Error {}

/** The session is gone: the next screen is the login. */
export class NoSessionError extends Error {}

type Listener = (e: { kind: 'no-session' } | { kind: 'core-down'; unreachable?: boolean } | { kind: 'activity' } | { kind: 'clock'; skewMs: number }) => void;

const state = { csrf: '', listeners: new Set<Listener>() };

export function setCSRF(token: string) {
  state.csrf = token;
}
/** The session's CSRF token, for a request this module does not make itself (a streamed action's). */
export const csrfToken = () => state.csrf;
export function onClient(l: Listener) {
  state.listeners.add(l);
  return () => void state.listeners.delete(l);
}
function tell(e: Parameters<Listener>[0]) {
  state.listeners.forEach((l) => l(e));
}

/** The box's clock against this browser's, from an answer's Date header, taken half way through the request. */
export function skewFrom(dateHeader: string | null, sentAt: number, gotAt: number): number | null {
  if (!dateHeader) return null;
  const server = Date.parse(dateHeader);
  if (Number.isNaN(server)) return null;
  // Date has whole seconds: the box's clock is somewhere in [server, server + 1000).
  return server + 500 - (sentAt + gotAt) / 2;
}

export interface Options {
  body?: unknown;
  background?: boolean;
  candidate?: string;
  /** Answer statuses the caller handles itself, rather than an ApiError. */
  accept?: number[];
}

export interface Answer<T> {
  status: number;
  data: T;
}

async function problemsOf(r: Response): Promise<{ problems: Problem[]; text: string }> {
  const text = await r.text().catch(() => '');
  try {
    // The core's problem document has "problems"; the web process's own refusals have "errors" or "error".
    const j = JSON.parse(text);
    if (Array.isArray(j?.problems) && j.problems.length) return { problems: j.problems, text };
    if (Array.isArray(j?.errors)) return { problems: j.errors, text };
    if (typeof j?.error === 'string') return { problems: [{ message: j.error }], text };
    if (typeof j?.detail === 'string') return { problems: [{ message: j.detail, code: String(j.type ?? '').split(':').pop() }], text };
  } catch {
    /* not JSON: the web process's own plain answer */
  }
  return { problems: [], text };
}

export async function request<T = unknown>(method: string, path: string, o: Options = {}): Promise<Answer<T>> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET' && method !== 'HEAD') {
    headers['Content-Type'] = 'application/json';
    if (state.csrf) headers[HEADER_CSRF] = state.csrf;
  }
  if (o.background) headers[HEADER_BACKGROUND] = '1';
  if (o.candidate) headers[HEADER_CANDIDATE] = o.candidate;
  const sentAt = Date.now();
  let r: Response;
  try {
    r = await fetch(path, {
      method,
      headers,
      body: o.body === undefined ? undefined : JSON.stringify(o.body),
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
    });
  } catch {
    tell({ kind: 'core-down', unreachable: true });
    throw new CoreDownError('no answer');
  }
  const skew = skewFrom(r.headers.get('Date'), sentAt, Date.now());
  if (skew !== null) tell({ kind: 'clock', skewMs: skew });
  if (!o.background && path.startsWith('/rest/')) tell({ kind: 'activity' });
  if (o.accept?.includes(r.status)) {
    const text = await r.text();
    let data: unknown = text;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      /* keep the text */
    }
    return { status: r.status, data: data as T };
  }
  if (r.status === 401 && path.startsWith('/rest/')) {
    tell({ kind: 'no-session' });
    throw new NoSessionError('no session');
  }
  if (r.status === 503 && !(r.headers.get('Content-Type') ?? '').includes('json')) {
    // The web process's own answer when the core does not answer its socket.
    tell({ kind: 'core-down' });
    throw new CoreDownError('the core is not answering');
  }
  if (!r.ok) {
    const { problems, text } = await problemsOf(r);
    throw new ApiError(r.status, problems, problems.map((p) => p.message).filter(Boolean).join('; ') || text.slice(0, 200) || r.statusText);
  }
  const text = await r.text();
  return { status: r.status, data: (text ? JSON.parse(text) : null) as T };
}

export const get = <T>(path: string, o?: Options) => request<T>('GET', path, o).then((a) => a.data);
export const post = <T>(path: string, body: unknown = {}, o?: Options) => request<T>('POST', path, { ...o, body }).then((a) => a.data);
export const patch = <T>(path: string, body: unknown, o?: Options) => request<T>('PATCH', path, { ...o, body }).then((a) => a.data);
export const del = <T>(path: string, o?: Options) => request<T>('DELETE', path, o).then((a) => a.data);

/** A path for a row: the selector is one segment, escaped, as a route's key can hold "/" (2001:db8::/32). */
export function rowPath(path: string, selector: string): string {
  return `/rest${path}/${encodeURIComponent(selector)}`;
}

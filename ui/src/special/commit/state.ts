import { useSyncExternalStore } from 'react';
import { ApiError, get, patch, post, request } from '../../api/client';
import { candidateStore, refreshPending } from '../../api/stores';
import { events } from '../../api/events';
import { t } from '../../i18n';
import { session } from '../../api/session';
import { wm } from '../../wm/store';
import { autoMessage, changedSince, decide, expectOf, outcome, type Decision, type Expect, type Report } from './flow';

// The commit flow's state, shared by the bottom bar and the Diff and commit window (06-webui.md, Commit flow;
// 03-config-and-commit.md, Auto-commit and Timed confirm): what a commit is doing, how the last one ended, the
// session's commit mode, and a commit waiting for its confirm.

export type Phase = 'idle' | 'checking' | 'committing';

export interface Confirm {
  rev: number;
  previous: number;
  deadline: string;
  user: string;
  /** The core's whole seconds left when asked (A-4318). */
  left?: number;
  /** When this browser sent the question, by its own clock. */
  askedAt?: number;
}

interface State {
  phase: Phase;
  /** The last commit's report, and what it said, for the bar. */
  last: Report | null;
  /** auto or staged, as the core holds it on the session. */
  mode: string;
  /** In auto mode: why the staged changes did not commit yet, in one line. */
  waiting: string;
  /** A commit waiting for its confirm, from the core. */
  confirm: Confirm | null;
  error: string;
  /** This session's candidate went away under it (committed or discarded elsewhere): said once, in the bar. */
  gone: boolean;
}

let st: State = { phase: 'idle', last: null, mode: 'staged', waiting: '', confirm: null, error: '', gone: false };
const ls = new Set<() => void>();
function set(p: Partial<State>) {
  st = { ...st, ...p };
  ls.forEach((l) => l());
}
export const commitState = {
  get: () => st,
  subscribe(l: () => void) {
    ls.add(l);
    return () => void ls.delete(l);
  },
};
export const useCommitState = () => useSyncExternalStore(commitState.subscribe, commitState.get);

const accept = [200, 403, 404, 409, 422, 500];

/** Whether an answer says the candidate asked about is gone: the core's 404 for it. */
export function isGone(status: number, data: unknown): boolean {
  return status === 404 && JSON.stringify(data ?? '').includes('E-CANDIDATE');
}

/**
 * This session's candidate went away under it (committed or discarded in another tab or by another session): the
 * session has none from here on, and the bar says so once, rather than every window asking again about an id the
 * core no longer has.
 */
export function candidateGone(id: string) {
  if (!id || candidateStore.get().id !== id || id === ending) return;
  candidateStore.set({ id: '', pending: 0 });
  set({ gone: true });
}
export const dismissGone = () => set({ gone: false });

/** The candidate this page itself is committing or discarding: its end is not news. */
let ending = '';

/** How long Discard waits for a commit or dry run that holds the candidate: tries, and the pause between them. */
export const discardWait = { tries: 20, ms: 500 };

/**
 * Discard, as this page: the candidate's end is its own. A discard asked while the candidate is being committed or
 * dry-run (the review window's own check, right after Diff) is refused 409 by the core: it waits and asks again, the
 * bar saying so, and says plainly if the candidate is still busy at the end. It never throws: a refusal is the bar's
 * message, not an unhandled page error (M8 reconfirm, finding 2).
 */
export async function discardOwn(): Promise<boolean> {
  const id = candidateStore.get().id;
  if (!id) return true;
  ending = id;
  // As for a commit: no candidate is held while it goes, so nothing asks about it after.
  candidateStore.set({ id: '' });
  let done = false;
  try {
    for (let n = 0; ; n++) {
      try {
        await request('POST', '/rest/discard', { body: {}, candidate: id });
        done = true;
        break;
      } catch (e) {
        const busy = e instanceof ApiError && e.status === 409 && e.code() === 'E-CANDIDATE';
        if (!busy) {
          set({ error: t('bar.discard.failed', { why: e instanceof Error ? e.message : String(e) }) });
          return false;
        }
        if (n + 1 >= discardWait.tries) {
          set({ error: t('bar.discard.busy') });
          return false;
        }
        set({ error: t('bar.discard.waiting') });
        await new Promise((r) => setTimeout(r, discardWait.ms));
      }
    }
    candidateStore.set({ pending: 0, last: null });
    set({ error: '' });
    return true;
  } finally {
    if (!done && !candidateStore.get().id) candidateStore.set({ id });
    ending = '';
  }
}

/** A dry run of this session's candidate: the report a commit would give, applying nothing. */
export async function dryRun(acknowledge: string[] = []): Promise<Report | null> {
  const id = candidateStore.get().id;
  if (!id) return null;
  const body: Record<string, unknown> = { 'dry-run': true };
  if (acknowledge.length) body.acknowledge = acknowledge;
  const a = await request<Report>('POST', '/rest/commit', { body, candidate: id, accept });
  if (isGone(a.status, a.data)) {
    candidateGone(id);
    return null;
  }
  return a.data;
}

export interface CommitArgs {
  message?: string;
  acknowledge?: string[];
  confirm?: string;
  password?: string;
  /** Holds the plan to this impact class in the core, which refuses a commit above it (E-COMMIT-1). */
  maxImpact?: string;
  /** The digest and running revision the dry run being acted on was made from: a change since refuses the commit, applying nothing. */
  expect?: Expect;
}

/** The commit itself. A report comes back whatever it says; the candidate is gone once one applied. */
export async function commitNow(o: CommitArgs = {}): Promise<Report> {
  const id = candidateStore.get().id;
  set({ phase: 'committing', error: '' });
  ending = id;
  // While the commit runs the page holds no candidate, so nothing the commit's own events start (a window's reload,
  // the pending count) asks about an id that is about to go; it is put back if the commit did not take it.
  let keep = true;
  candidateStore.set({ id: '' });
  try {
    const body: Record<string, unknown> = { message: o.message ?? '' };
    if (o.acknowledge?.length) body.acknowledge = o.acknowledge;
    if (o.confirm) body.confirm = o.confirm;
    if (o.maxImpact) body['max-impact'] = o.maxImpact;
    if (o.expect?.digest) body['expect-digest'] = o.expect.digest;
    if (o.expect?.revision !== undefined) body['expect-revision'] = o.expect.revision;
    if (o.password) body['current-password'] = o.password;
    const a = await request<Report>('POST', '/rest/commit', { body, candidate: id, accept });
    if (isGone(a.status, a.data)) {
      keep = false;
      candidateStore.set({ pending: 0 });
      const rep: Report = { status: 'gone' };
      set({ last: rep, gone: true });
      return rep;
    }
    const rep = a.data ?? { status: 'failed' };
    set({ last: rep, waiting: '' });
    if (a.status === 200) {
      keep = false;
      candidateStore.set({ pending: 0 });
    }
    if (o.confirm) void loadConfirm();
    return rep;
  } finally {
    // Not taken (refused, needs-ack, a request that failed): the candidate is still this session's.
    if (keep && !candidateStore.get().id) candidateStore.set({ id });
    set({ phase: 'idle' });
    ending = '';
    void refreshPending();
  }
}

/** The window that opens for review. One a session: opening it again brings it forward. */
export function openReview(why: string[] = []) {
  return wm.open({ kind: 'commit', path: '/diff', arg: JSON.stringify({ why }) });
}

/**
 * The bar's Commit: a dry run first, then straight through when nothing disturbs and nothing warns; otherwise the
 * review window, saying why. A commit that could not be checked is never made blind.
 */
export async function startCommit(): Promise<Decision | { kind: 'failed'; error: string }> {
  set({ phase: 'checking', error: '' });
  let dry: Report | null;
  try {
    dry = await dryRun();
  } catch (e) {
    set({ phase: 'idle', error: e instanceof Error ? e.message : String(e) });
    return { kind: 'failed', error: st.error };
  }
  set({ phase: 'idle' });
  if (!dry) return { kind: 'nothing' };
  const d = decide(dry);
  if (d.kind === 'review') openReview(d.why);
  if (d.kind === 'direct') {
    // Held to live in the core: another session's commit landing since the dry run could make the merged plan
    // disturb something the dry run did not show, and the core refuses that before applying anything (A-4420).
    const rep = await commitNow({ maxImpact: 'live', expect: expectOf(dry) });
    // What changed between the dry run and the commit, a warning the commit now raises, goes to review as well.
    const again = decide(rep);
    // Changed under the check (the candidate or the running configuration): nothing applied, so the review window
    // opens, which checks again and shows what is there now.
    if (changedSince(rep)) {
      set({ last: null });
      openReview(['changed']);
    } else if (!outcome(rep).ok && ['needs-ack', 'rejected', 'refused'].includes(rep.status) && again.kind === 'review') openReview(again.why);
  }
  return d;
}

// Auto-commit: per session, held by the core on the session, starting from the commit-mode preference (D-05). The
// bar's toggle sets it with PATCH /rest/session. While on, each change that alters the candidate (its digest) is
// committed at once through the same pipeline; one that does not validate yet stays staged with why; a confirm or a
// warning opens the review window, and the change stays staged.

export function loadMode() {
  set({ mode: session.get().self?.['commit-mode'] === 'auto' ? 'auto' : 'staged' });
}

export async function setMode(mode: 'auto' | 'staged') {
  const before = st.mode;
  set({ mode, error: '' });
  try {
    const out = await patch<{ 'commit-mode'?: string }>('/rest/session', { 'commit-mode': mode });
    set({ mode: out?.['commit-mode'] === 'auto' ? 'auto' : out?.['commit-mode'] === 'staged' ? 'staged' : mode });
  } catch (e) {
    set({ mode: before, error: e instanceof Error ? e.message : String(e) });
  }
}

let lastDigest = '';
let autoBusy = false;
let autoAgain = false;

/** One auto pass: if the candidate's digest moved, commit everything staged, or say why it waits. */
export async function autoPass(): Promise<void> {
  if (st.mode !== 'auto') return;
  if (autoBusy) {
    autoAgain = true;
    return;
  }
  const id = candidateStore.get().id;
  if (!id) return;
  autoBusy = true;
  try {
    const c = await get<{ pending?: number; digest?: string }>(`/rest/candidate/${encodeURIComponent(id)}`, { background: true }).catch((e) => {
      if (e instanceof ApiError && e.status === 404) candidateGone(id);
      return null;
    });
    if (!c || !c.pending || c.digest === lastDigest) return;
    lastDigest = c.digest ?? '';
    const dry = await dryRun();
    if (!dry) return;
    const d = decide(dry);
    if (d.kind === 'nothing') return;
    // A confirm, a warning or the password: the review window, as /commit would ask. Disturbing changes go straight
    // through in auto mode, as the CLI's do: the mode is the user's choice to apply as they go.
    const asks = d.kind === 'review' ? d.why.filter((w) => w !== 'disruptive') : [];
    if (asks.includes('confirm') || asks.includes('warnings') || asks.includes('password') || asks.includes('conflicts')) {
      set({ waiting: '' });
      openReview(asks);
      return;
    }
    if (asks.includes('errors') || asks.includes('refused')) {
      const why = (dry.problems ?? []).map((p) => p.message ?? p.code).filter(Boolean)[0] ?? dry.status;
      set({ waiting: String(why) });
      return;
    }
    const rep = await commitNow({ message: autoMessage(dry.rows ?? []), expect: expectOf(dry) });
    // Something changed between the check and the commit: nothing applied, so check again from the start.
    if (changedSince(rep)) {
      set({ last: null });
      lastDigest = '';
      autoAgain = true;
    }
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 404)) set({ error: e instanceof Error ? e.message : String(e) });
  } finally {
    autoBusy = false;
    if (autoAgain) {
      autoAgain = false;
      void autoPass();
    }
  }
}

// A commit made with a confirm time: the core holds it, and every session of the user can confirm it.

export async function loadConfirm() {
  try {
    // The time the question left, not when the answer came: what the core says is left is then never stretched by
    // the answer's travel (A-4318).
    const askedAt = Date.now();
    const s = await get<{ confirm?: Confirm | null }>('/rest/safe-mode', { background: true });
    set({ confirm: s.confirm ? { ...s.confirm, askedAt } : null });
  } catch {
    /* the bar keeps what it had; the next event reads again */
  }
}

export async function confirmNow() {
  try {
    await post('/rest/commit/confirm', {});
    set({ confirm: null, error: '' });
  } catch (e) {
    set({ error: e instanceof Error ? e.message : String(e) });
  }
  void loadConfirm();
}

events.on((m) => {
  if (m.type === 'candidate' && m.id === candidateStore.get().id) void autoPass();
  if (m.type === 'commit') void loadConfirm();
});

/** For tests: forget what auto mode has seen. */
export function resetAuto() {
  lastDigest = '';
  autoBusy = false;
  autoAgain = false;
}

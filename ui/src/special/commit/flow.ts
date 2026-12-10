// The commit flow's decisions, apart from the windows that show them (06-webui.md, Commit flow): whether a commit
// can go straight through or needs the review window first, what the review window lists, and what a failure
// says. Pure, so the vitest suite holds each rule to an example and its control.

export interface Problem {
  severity?: string;
  code?: string;
  rule?: string;
  path?: string;
  id?: string;
  field?: string;
  message?: string;
  /** A warning the running configuration already has, acknowledged by the commit that brought it in (A-5439). */
  standing?: boolean;
}

export interface FieldDiff {
  name: string;
  old?: unknown;
  new?: unknown;
  impact?: string;
}

export interface RowDiff {
  path: string;
  id: string;
  name?: string;
  op: string;
  moved?: boolean;
  fields?: FieldDiff[];
  impact?: string;
  withheld?: boolean;
}

export interface Op {
  subsystem: string;
  kind: string;
  object: string;
  detail?: string;
  impact?: string;
  remove?: boolean;
  because?: string;
  destroys?: { subsystem?: string; object?: string; kind?: string }[] | null;
}

export interface Conflict {
  path: string;
  id: string;
  field?: string;
  base?: unknown;
  yours?: unknown;
  theirs?: unknown;
  reason?: string;
}

export interface Report {
  status: string;
  'dry-run'?: boolean;
  /** The running revision the report was made on. */
  latest?: number;
  /** The candidate's digest the report was made from (a rollback has none). */
  digest?: string;
  rows?: RowDiff[] | null;
  withheld?: number;
  conflicts?: Conflict[] | null;
  problems?: Problem[] | null;
  plan?: Op[] | null;
  impact?: { max?: string; count?: Record<string, number> };
  failed?: { step: string; subsystem?: string; error: string };
  rev?: number;
  drift?: unknown[] | null;
  'rolled-back'?: number[] | null;
  auto?: boolean;
}

/** The impact classes in increasing order of disturbance (03-config-and-commit.md, Impact classes). */
export const IMPACTS = ['live', 'peer', 'flap', 'restart', 'recreate'] as const;

/** An unknown class counts as the worst, so a class added later is never taken as harmless. */
export function impactRank(i: string | undefined): number {
  if (!i) return 0;
  const n = (IMPACTS as readonly string[]).indexOf(i);
  return n < 0 ? IMPACTS.length : n;
}

/** The warnings this change brings: a standing one, which the running configuration already has, is not asked about again. */
export const warnings = (r: Report) => (r.problems ?? []).filter((p) => p.severity === 'warning' && !p.standing);
/** The warnings the running configuration already has, acknowledged by an earlier commit (A-5439). */
export const standingWarnings = (r: Report) => (r.problems ?? []).filter((p) => p.severity === 'warning' && !!p.standing);
/** Problems that stop a commit: every severity but a warning, a notice or information, so one not known stops it. */
export const errors = (r: Report) => (r.problems ?? []).filter((p) => p.severity !== 'warning' && p.severity !== 'info' && p.severity !== 'notice');
/** The core asks for acknowledgements only of warnings the running config does not already have: it says so with
 * needs-ack, and stops before compiling, so the plan comes from a dry run that acknowledges them. */
export const needsAck = (r: Report) => r.status === 'needs-ack';

/** Whether the commit disturbs anything: an impact above live anywhere in the plan, or an op that destroys. */
export function disruptive(r: Report): boolean {
  if (impactRank(r.impact?.max) > 0) return true;
  for (const op of r.plan ?? []) if (impactRank(op.impact) > 0 || (op.destroys?.length ?? 0) > 0) return true;
  for (const row of r.rows ?? []) if (impactRank(row.impact) > 0) return true;
  return false;
}

/** What the core asks of the commit that the window has to collect: a confirm time, the current password. */
export const needsConfirm = (r: Report) => (r.problems ?? []).some((p) => p.code === 'E-CONFIRM-1');
export const needsPassword = (r: Report) => (r.problems ?? []).some((p) => p.rule === 'current-password');

/** The core held the commit to an impact class and its plan went above it (E-COMMIT-1): nothing was applied. */
export const overtaken = (r: Report) => (r.problems ?? []).some((p) => p.code === 'E-COMMIT-1');

/** What a window looked at, sent back with the commit so a change since is refused and nothing applies (A-5720). */
export interface Expect {
  digest?: string;
  revision?: number;
}

/** The digest and revision a report was made from, to send as expect-digest and expect-revision. A rollback's report has no digest. */
export function expectOf(r: Report | null | undefined): Expect | undefined {
  if (!r) return undefined;
  const e: Expect = {};
  if (r.digest) e.digest = r.digest;
  if (typeof r.latest === 'number') e.revision = r.latest;
  return e.digest || e.revision !== undefined ? e : undefined;
}

/** The commit was refused because what the window looked at changed: the candidate (E-COMMIT-2) or the running configuration (E-COMMIT-3). Nothing was applied. */
export function changedSince(r: Report | null | undefined): 'candidate' | 'running' | null {
  const ps = r?.problems ?? [];
  if (ps.some((p) => p.code === 'E-COMMIT-2')) return 'candidate';
  if (ps.some((p) => p.code === 'E-COMMIT-3')) return 'running';
  return null;
}

export type Why = 'overtaken' | 'warnings' | 'disruptive' | 'errors' | 'confirm' | 'password' | 'conflicts' | 'refused' | 'changed';
export type Decision = { kind: 'nothing' } | { kind: 'direct' } | { kind: 'review'; why: Why[] };

/**
 * From a dry run's report: commit straight away only when it applies cleanly, changes something, disturbs nothing
 * and warns of nothing. Anything else opens the review window, saying why. A status this does not know is a review,
 * never a commit.
 */
export function decide(dry: Report): Decision {
  if (dry.status === 'no-change') return { kind: 'nothing' };
  const why: Why[] = [];
  if (needsPassword(dry)) why.push('password');
  if (needsConfirm(dry)) why.push('confirm');
  if ((dry.conflicts ?? []).length) why.push('conflicts');
  if (overtaken(dry)) why.push('overtaken');
  if (dry.status === 'refused') why.push('refused');
  const errs = errors(dry).filter((p) => p.code !== 'E-CONFIRM-1' && p.code !== 'E-COMMIT-1' && p.rule !== 'current-password');
  // A rejection whose only problems are the confirm or the password is those, not errors to fix.
  if (errs.length || (dry.status === 'rejected' && !why.includes('password') && !why.includes('confirm'))) why.push('errors');
  if (needsAck(dry)) why.push('warnings');
  if (disruptive(dry)) why.push('disruptive');
  if (!why.length && dry.status !== 'ok') why.push('errors');
  return why.length ? { kind: 'review', why: [...new Set(why)] } : { kind: 'direct' };
}

/** The codes to acknowledge, once each, in order: the warnings of a report that needs them, and none otherwise. */
export function ackCodes(r: Report): string[] {
  if (!needsAck(r)) return [];
  return [...new Set(warnings(r).map((p) => p.code ?? '').filter(Boolean))];
}

/** Whether every code asked for has been acknowledged. */
export const allAcked = (codes: string[], acked: Set<string>) => codes.every((c) => acked.has(c));

/** Pending changes by object path, the paths in order, each object's rows as the core listed them. */
export function byObject(rows: RowDiff[]): [string, RowDiff[]][] {
  const m = new Map<string, RowDiff[]>();
  for (const r of rows) {
    const l = m.get(r.path) ?? [];
    l.push(r);
    m.set(r.path, l);
  }
  return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]));
}

/** The plan by subsystem, in apply order: what the preview shows, each subsystem with its ops and its worst impact. */
export function bySubsystem(plan: Op[]): { subsystem: string; ops: Op[]; max: string }[] {
  const out: { subsystem: string; ops: Op[]; max: string }[] = [];
  for (const op of plan) {
    let g = out.find((x) => x.subsystem === op.subsystem);
    if (!g) out.push((g = { subsystem: op.subsystem, ops: [], max: 'live' }));
    g.ops.push(op);
    if (impactRank(op.impact) > impactRank(g.max)) g.max = op.impact ?? g.max;
  }
  return out;
}

/** Lines that say what each disturbing op does, for the impact summary: "flap: ether3 (link)". */
export function impactLines(plan: Op[]): string[] {
  const out: string[] = [];
  for (const op of plan) {
    if (impactRank(op.impact) > 0) out.push(`${op.impact}: ${op.object}${op.detail ? ` (${op.detail})` : ''}`);
    for (const d of op.destroys ?? []) out.push(`destroys: ${d.object ?? ''}${d.subsystem ? ` (${d.subsystem})` : ''}`);
  }
  return out;
}

export type Outcome = { ok: true; rev?: number; status: string } | { ok: false; status: string; reverted: boolean; failsafe: boolean; step?: string; subsystem?: string; error: string; problems: Problem[] };

/** A commit's result as the bar and the window say it: what failed, and whether the previous revision came back. */
export function outcome(r: Report): Outcome {
  if (r.status === 'applied' || r.status === 'ok' || r.status === 'no-change') return { ok: true, rev: r.rev, status: r.status };
  return {
    ok: false,
    status: r.status,
    reverted: r.status === 'reverted',
    failsafe: r.status === 'revert-failed',
    step: r.failed?.step,
    subsystem: r.failed?.subsystem,
    error: r.failed?.error ?? (r.problems ?? []).map((p) => p.message ?? p.code ?? '').filter(Boolean).join('; '),
    problems: r.problems ?? [],
  };
}

/** An auto commit's message: what was staged, in the order the core listed it, as the CLI uses the command. */
export function autoMessage(rows: RowDiff[], max = 400): string {
  const parts = rows.map((r) => `${r.op} ${r.path}${r.name || r.id ? ` ${r.name || r.id}` : ''}${r.fields?.length ? ` ${r.fields.map((f) => f.name).join(',')}` : ''}`);
  let s = parts.join('; ');
  if (s.length > max) s = `${s.slice(0, max - 1)}…`;
  return s;
}

/** A value as the diff shows it: text as it is, a list joined, nothing as a dash. */
export function shown(v: unknown): string {
  if (v === undefined || v === null || v === '') return '—';
  if (Array.isArray(v)) return v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ');
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

/**
 * The warnings to offer for acknowledging after a commit: those asked already, and those a needs-ack answer named
 * that weren't. A commit that needs the current password is refused for it in a dry run made without one, before
 * the warnings are weighed, so the commit's own answer is where they are first seen. The same list when nothing is
 * new.
 */
export function askedAfter(asked: Problem[], rep: Report | null): Problem[] {
  if (!rep || !needsAck(rep)) return asked;
  const have = new Set(asked.map((p) => p.code));
  const more = warnings(rep).filter((p) => p.code && !have.has(p.code));
  return more.length ? [...asked, ...more] : asked;
}

/** The codes to tick: with a confirm time the core takes the lockout warning as answered (A-180), as the CLI does. */
export function askable(asked: Problem[], confirming: boolean): string[] {
  return [...new Set(asked.map((p) => p.code ?? ''))].filter((x) => x && !(x === 'W-FW-38' && confirming));
}

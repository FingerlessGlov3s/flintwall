// The History window's pure parts: what two picked revisions compare as, and the runs of auto commits that
// /history groups under one line (03-config-and-commit.md, History and rollback; A-376).

export interface Commit {
  rev: number;
  parent?: number;
  time?: string;
  author?: string;
  session?: string;
  auto?: boolean;
  via?: string;
  source?: string;
  message?: string;
  'revert-to'?: number;
  status?: string;
  reason?: string;
}

/** Two picked revisions as a diff's from and to: the older first, whatever order they were picked in. A single
 * pick compares a commit with its parent. */
export function comparePair(picked: number[], byRev: Map<number, Commit>): { from: number; to: number } | null {
  const ps = [...new Set(picked)].filter((n) => Number.isInteger(n) && n >= 0);
  if (ps.length === 1) {
    const c = byRev.get(ps[0]);
    if (!c) return null;
    return { from: c.parent ?? ps[0] - 1, to: ps[0] };
  }
  if (ps.length !== 2) return null;
  const [a, b] = ps.sort((x, y) => x - y);
  return { from: a, to: b };
}

export type Line = { kind: 'commit'; c: Commit; inRun: boolean } | { kind: 'run'; session: string; author: string; count: number; first: number; last: number };

/** The list as drawn, newest first: a run of two or more consecutive auto commits of one session gets a line above it
 * naming the session, how many, and the way to undo them. */
export function withRuns(commits: Commit[]): Line[] {
  const sorted = [...commits].sort((a, b) => b.rev - a.rev);
  const out: Line[] = [];
  let i = 0;
  while (i < sorted.length) {
    const c = sorted[i];
    if (c.auto && c.session) {
      let j = i;
      while (j + 1 < sorted.length && sorted[j + 1].auto && sorted[j + 1].session === c.session) j++;
      const n = j - i + 1;
      if (n >= 2) {
        out.push({ kind: 'run', session: c.session, author: c.author ?? '', count: n, first: sorted[j].rev, last: c.rev });
        for (let k = i; k <= j; k++) out.push({ kind: 'commit', c: sorted[k], inRun: true });
        i = j + 1;
        continue;
      }
    }
    out.push({ kind: 'commit', c, inRun: false });
    i++;
  }
  return out;
}

/** The sources the catalogue has a word for; any other is shown as the core gives it. */
export const SOURCES = ['api', 'cli', 'web', 'rollback', 'safe-mode-revert', 'confirm-revert', 'migration', 'first-config'] as const;

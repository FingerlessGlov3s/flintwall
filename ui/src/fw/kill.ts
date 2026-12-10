// What a kill did, as the core says it (A-4423): entries removed and, with reset, connections reset at both
// ends (or the box's own socket closed), at one end only, and removed without a reset.
export type KillOut = { killed?: number; reset?: number; 'reset-one-end'?: number; 'removed-only'?: number };
export type KillTally = { killed: number; reset: number; oneEnd: number; only: number };
export const tallyOf = (o: KillOut): KillTally => ({ killed: Number(o.killed ?? 0), reset: Number(o.reset ?? 0), oneEnd: Number(o['reset-one-end'] ?? 0), only: Number(o['removed-only'] ?? 0) });
export const sumTallies = (ts: KillTally[]): KillTally =>
  ts.reduce((a, b) => ({ killed: a.killed + b.killed, reset: a.reset + b.reset, oneEnd: a.oneEnd + b.oneEnd, only: a.only + b.only }), { killed: 0, reset: 0, oneEnd: 0, only: 0 });

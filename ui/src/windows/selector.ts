// Whether a window can read a row's status, log and open conditions at its path (A-5192, A-5260): a row of a collection by
// its selector, and a singleton at its own path, which has no selector at all. The guard that left every singleton's
// status unread asked for a selector alone.
export const hasSelector = (o: { kind?: string }, sel: string): boolean => o.kind === 'singleton' || !!sel;

import { get } from './client';
import { events } from './events';

// One page, one read (A-4641). Two parts of a page that show the same live read (the top bar's WANs and the
// dashboard's, both from the interface view; the bar's load and memory and the dashboard's System widget, both the
// resource status) ask through here, and a reader that is happy with a reading of a given age takes the last one
// that answered within it, or joins one under way, rather than asking the box again. Each reader says the age it
// accepts, so none is shown anything older than its own timer already allowed. A commit, and the event socket
// starting over, forget every reading: nothing read before a change is handed out after it.

interface Entry {
  /** When the reading answered (0 while it is under way). */
  at: number;
  p: Promise<unknown>;
}

const recent = new Map<string, Entry>();

events.on((m) => {
  if (m.type === 'commit' || m.type === 'hello' || m.type === 'gap') recent.clear();
});

/**
 * A background GET of path, or the last reading of it that answered at most maxAgeMs ago, or the one under way.
 * maxAgeMs 0 always reads (joining one under way) and leaves the answer for the others. A failed read is not kept.
 */
export function readRecent<T>(path: string, maxAgeMs: number, now: () => number = Date.now): Promise<T> {
  const e = recent.get(path);
  if (e && (e.at === 0 || (maxAgeMs > 0 && now() - e.at <= maxAgeMs))) return e.p as Promise<T>;
  const entry: Entry = { at: 0, p: Promise.resolve() };
  entry.p = get<T>(path, { background: true }).then(
    (v) => {
      if (recent.get(path) === entry) entry.at = now();
      return v;
    },
    (err: unknown) => {
      if (recent.get(path) === entry) recent.delete(path);
      throw err;
    },
  );
  recent.set(path, entry);
  return entry.p as Promise<T>;
}

/** For the tests, and a session's end: forget every reading. */
export function forgetRecent(): void {
  recent.clear();
}

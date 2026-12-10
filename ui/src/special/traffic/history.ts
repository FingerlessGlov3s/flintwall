import { get } from '../../api/client';

// The traffic graph's data (06-webui.md, Live throughput and the Traffic tab): 5 minutes from the interface's own
// rate-history (one sample a second, in memory, already there when the window opens), and 1 hour to 30 days from
// the on-box history (/rest/metrics/traffic: 1 minute for 48 hours, 5 minutes for 30 days, A-4320). A gap is a gap
// (null), never a zero. Pure parts unit-tested.

export const RANGES = ['5m', '1h', '24h', '7d', '30d'] as const;
export type RangeName = (typeof RANGES)[number];

export interface Cols {
  /** Seconds since the epoch, oldest first. */
  time: number[];
  rx: (number | null)[];
  tx: (number | null)[];
  rxMax?: (number | null)[];
  txMax?: (number | null)[];
  /** Seconds between points. */
  resolution: number;
  /** Where the history is kept ("disk", "memory") and what is wrong with keeping it, said under the graph. */
  kept?: string;
  note?: string;
}

/** rate-history as the status gives it: the last 5 minutes, oldest first, one a second, ending now. */
export function liveCols(hist: unknown, nowMs: number): Cols {
  const h = Array.isArray(hist) ? (hist as { rx?: unknown; tx?: unknown }[]) : [];
  const end = Math.floor(nowMs / 1000);
  const n = h.length;
  return {
    time: h.map((_, i) => end - (n - 1 - i)),
    rx: h.map((p) => (typeof p?.rx === 'number' ? p.rx : null)),
    tx: h.map((p) => (typeof p?.tx === 'number' ? p.tx : null)),
    resolution: 1,
  };
}

/** The kernel name of an interface row: an Ethernet row with no name is its default name, as its status reads it. */
export function linkName(path: string, row: Record<string, unknown>, sel: string): string {
  const name = typeof row.name === 'string' && row.name ? row.name : '';
  if (name) return name;
  if (path === '/interface/ethernet' && typeof row['default-name'] === 'string') return row['default-name'];
  return sel;
}

/**
 * The path a history is asked for by: /interface, every interface's view, when the user may read it (any link,
 * a PPP session's or a container's too), else the row's own type, which must have the row.
 */
export function historyPath(path: string, access?: Record<string, string>): string {
  if (access && access['/interface'] && access['/interface'] !== 'none') return '/interface';
  return path;
}

interface Answer {
  columns: { resolution: number; time: number[]; rx: (number | null)[]; tx: (number | null)[]; 'rx-max': (number | null)[]; 'tx-max': (number | null)[] };
  kept?: string;
  note?: string;
}

export async function fetchHistory(path: string, name: string, range: Exclude<RangeName, '5m'>): Promise<Cols> {
  const q = new URLSearchParams({ path, name, range });
  const a = await get<Answer>(`/rest/metrics/traffic?${q.toString()}`, { background: true });
  const c = a.columns;
  return { time: c.time, rx: c.rx, tx: c.tx, rxMax: c['rx-max'], txMax: c['tx-max'], resolution: c.resolution, kept: a.kept, note: a.note };
}

/** The highest and the average of what is known in a column, for the line under the graph. */
export function summary(col: (number | null)[]): { peak: number; avg: number; known: number } {
  let peak = 0;
  let sum = 0;
  let known = 0;
  for (const v of col) {
    if (v === null || !Number.isFinite(v)) continue;
    peak = Math.max(peak, v);
    sum += v;
    known++;
  }
  return { peak, avg: known ? sum / known : 0, known };
}

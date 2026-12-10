// What an interface's Status tab reads out of the box's fields, as plain data (A-5200): the link's one-line summary,
// the speeds as words, which one is in use, the driver's per-queue counters as rows, the offload search, the ring and
// channel sizes. The values come as the box words them (a speed as "1000Mb/s", a mode as "1G-baseT-full", a queue
// counter as "rx_queue_0_packets=815865"); parsing them here is for now, until the core gives them typed (parked).

/** A speed as the box words it, "1000Mb/s" or "1Gbps", in megabits a second; undefined for "unknown" or nothing. */
export function mbpsOf(rate: unknown): number | undefined {
  if (typeof rate !== 'string') return undefined;
  const m = /^\s*(\d+(?:\.\d+)?)\s*([kKmMgGtT]?)b(?:ps|\/s)?\s*$/.exec(rate);
  if (!m) return undefined;
  const n = Number(m[1]);
  const mul: Record<string, number> = { '': 1e-6, k: 1e-3, m: 1, g: 1e3, t: 1e6 };
  const v = n * mul[m[2].toLowerCase()];
  return v > 0 ? v : undefined;
}

/** A speed in words: 10 Mb/s, 100 Mb/s, 1 Gb/s, 2.5 Gb/s, 10 Gb/s. */
export function speedWords(mbps: number): string {
  if (mbps >= 1e6) return `${trim(mbps / 1e6)} Tb/s`;
  if (mbps >= 1000) return `${trim(mbps / 1000)} Gb/s`;
  return `${trim(mbps)} Mb/s`;
}
const trim = (n: number) => String(Math.round(n * 100) / 100);

export interface Mode {
  raw: string;
  mbps?: number;
  medium: string;
  duplex: string;
  /** In words: "1 Gb/s full", "10 Gb/s full KR". */
  text: string;
}

/** A link mode as the box names it, "100M-baseT-half" or "10G-KR-full", in words. A name it cannot read stays as it is. */
export function modeOf(raw: string): Mode {
  const m = /^(\d+(?:\.\d+)?)([MGT])-(.+?)(?:-(full|half))?$/i.exec(raw.trim());
  if (!m) return { raw, medium: '', duplex: '', text: raw };
  const mbps = Number(m[1]) * ({ M: 1, G: 1e3, T: 1e6 } as Record<string, number>)[m[2].toUpperCase()];
  const medium = /^base-?t$/i.test(m[3]) ? '' : m[3];
  const duplex = (m[4] ?? '').toLowerCase();
  return { raw, mbps, medium: m[3], duplex, text: [speedWords(mbps), duplex, medium].filter(Boolean).join(' ') };
}

/** The strings of a list field, as they come. */
export const listOf = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim() !== '') : []);

/**
 * Which mode the link is using now: the one that carries the negotiated speed and duplex, looked for among what both
 * ends advertise, else what this end advertises, else what the port supports. -1 for none (no speed, no match).
 */
export function inUse(modes: string[], mbps: number | undefined, full: boolean | undefined): number {
  if (mbps === undefined) return -1;
  const want = full === false ? 'half' : 'full';
  return modes.findIndex((raw) => {
    const m = modeOf(raw);
    return m.mbps === mbps && (m.duplex === '' || m.duplex === want);
  });
}

/** The words for a link's state, and the tone its chip has. */
export function linkState(status: unknown, running: unknown): { word: string; tone: 'ok' | 'warning' | 'error' | 'unknown' } {
  const up = status === 'link-ok' || (status === undefined && (running === 'yes' || running === true));
  if (up) return { word: 'Up', tone: 'ok' };
  if (status === 'no-link' || running === 'no' || running === false) return { word: 'No link', tone: 'error' };
  return { word: 'Unknown', tone: 'unknown' };
}

/** A firmware or version string with the stray spaces taken out: "0. 6-1" is "0.6-1". */
export function cleanVersion(s: unknown): string {
  if (typeof s !== 'string') return '';
  return s.replace(/(\d)\.\s+(\d)/g, '$1.$2').replace(/\s+/g, ' ').trim();
}

/** "rx 256, tx 256" as numbers; undefined where it is not that. */
export function pairOfSizes(s: unknown): { rx: number; tx: number } | undefined {
  if (typeof s !== 'string') return undefined;
  const m = /rx\s+(\d+)\D+tx\s+(\d+)/i.exec(s);
  return m ? { rx: Number(m[1]), tx: Number(m[2]) } : undefined;
}

export interface QueueRow {
  queue: number;
  packets?: number;
  bytes?: number;
  drops?: number;
  /** Every other counter of the queue (checksum errors, failed allocations, restarts), by the driver's name. */
  other: Record<string, number>;
  /** The sum of the other counters, or nothing when the driver gave none. */
  errors?: number;
}

/** The driver's counters of one direction, "rx_queue_0_packets=815865", as a row for each queue; lines that are not a queue counter are left over. */
export function queueRows(lines: unknown): { rows: QueueRow[]; rest: string[] } {
  const by = new Map<number, QueueRow>();
  const rest: string[] = [];
  for (const l of listOf(lines)) {
    const m = /^(?:rx|tx)[-_ ]?queue[-_ ]?(\d+)[-_.](.+?)=(\d+)$/i.exec(l.trim());
    if (!m) {
      rest.push(l);
      continue;
    }
    const q = Number(m[1]);
    const r = by.get(q) ?? { queue: q, other: {} };
    by.set(q, r);
    const k = m[2].toLowerCase();
    const v = Number(m[3]);
    if (k === 'packets') r.packets = v;
    else if (k === 'bytes') r.bytes = v;
    else if (k === 'drops' || k === 'dropped') r.drops = v;
    else {
      r.other[m[2]] = v;
      r.errors = (r.errors ?? 0) + v;
    }
  }
  return { rows: [...by.values()].sort((a, b) => a.queue - b.queue), rest };
}

/** The sum of a column over the queues, undefined when no queue has it. */
export function sumOf(rows: QueueRow[], k: 'packets' | 'bytes' | 'drops' | 'errors'): number | undefined {
  const have = rows.filter((r) => r[k] !== undefined);
  return have.length ? have.reduce((a, r) => a + (r[k] as number), 0) : undefined;
}

/** A driver's private flag, "disable-fw-lldp=on", as a name and a state. */
export function flagOf(s: string): { name: string; on: boolean | undefined } {
  const m = /^(.+?)=(on|off)$/i.exec(s.trim());
  return m ? { name: m[1], on: m[2].toLowerCase() === 'on' } : { name: s.trim(), on: undefined };
}

/** The offloads that match a search, case ignored, any part of the name; all of them for an empty search. */
export function matching(names: string[], q: string): string[] {
  const s = q.trim().toLowerCase();
  return s ? names.filter((n) => n.toLowerCase().includes(s)) : names;
}

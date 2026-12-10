// What the top bar shows of the box, as pure functions of what the core answers (06-webui.md, Top bar; A-4570 to
// A-4579). Every value is read from a status field the schema names: /system/resource's version, uptime, cpu-load,
// cpu-count, memory-total and memory-free; /system/health/sensor-reading's temperature rows with their limits; and
// /interface's running, rx-rate and tx-rate for the interfaces of the zones whose role is wan. A value the box did
// not give is left out, never drawn as zero.

export type Level = 'ok' | 'warning' | 'error' | 'none';

const num = (v: unknown): number | undefined => {
  const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN;
  return Number.isFinite(n) ? n : undefined;
};

/** A view row's own values: at the top, or under status (as the interface view and ?view=status give them). */
export function rowValues(row: Record<string, unknown>): Record<string, unknown> {
  return row.status && typeof row.status === 'object' && !Array.isArray(row.status) ? { ...row, ...(row.status as Record<string, unknown>) } : row;
}

export interface Resource {
  version?: string;
  /** Seconds since the box booted. */
  uptime?: number;
  /**
   * The CPU meter: the share of time the processors were busy when the box gives it (source usage, with each
   * processor's own share in cores), else the 1 minute load average over the processors (source load), which an
   * older box gives alone. The load averages are kept beside usage, as their own figure.
   */
  cpu?: { pct: number; source: 'usage' | 'load'; loads?: [number, number, number]; count: number; cores?: number[] };
  mem?: { pct: number; used: number; total: number };
}

/** The 1, 5 and 15 minute load averages from cpu-load's text ("0.42 0.38 0.30"), or undefined when it is not three numbers. */
export function parseLoads(s: unknown): [number, number, number] | undefined {
  if (typeof s !== 'string') return undefined;
  const f = s.trim().split(/\s+/).map(Number);
  if (f.length < 3 || !f.slice(0, 3).every((n) => Number.isFinite(n) && n >= 0)) return undefined;
  return [f[0], f[1], f[2]];
}

/** What /system/resource's status gives, each part only when the box gave it. */
export function resourceOf(st: Record<string, unknown>): Resource {
  const out: Resource = {};
  if (typeof st.version === 'string' && st.version) out.version = st.version;
  const up = num(st.uptime);
  if (up !== undefined && up >= 0) out.uptime = up;
  const loads = parseLoads(st['cpu-load']);
  const count = num(st['cpu-count']);
  const usage = num(st['cpu-usage']);
  const cores = Array.isArray(st['cpu-core-usage']) ? st['cpu-core-usage'].map(num) : [];
  const coreList = cores.length > 0 && cores.every((c) => c !== undefined && c >= 0 && c <= 100) ? (cores as number[]) : undefined;
  if (usage !== undefined && usage >= 0 && usage <= 100) {
    out.cpu = { pct: usage, source: 'usage', loads, count: count !== undefined && count >= 1 ? count : coreList?.length ?? 1, cores: coreList };
  } else if (loads && count !== undefined && count >= 1) out.cpu = { pct: (loads[0] / count) * 100, source: 'load', loads, count };
  const total = num(st['memory-total']);
  const free = num(st['memory-free']);
  if (total !== undefined && total > 0 && free !== undefined && free >= 0 && free <= total) out.mem = { pct: ((total - free) / total) * 100, used: total - free, total };
  return out;
}

/** The level a meter's percentage is drawn at. A meter at its limit is said in words too, never by colour alone. */
export function pctLevel(pct: number): Level {
  return pct >= 95 ? 'error' : pct >= 80 ? 'warning' : 'ok';
}

/** Uptime as the two largest units: 4d 2h, 3h 12m, 5m, 40s. */
export function formatUptime(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m`;
  return `${s}s`;
}

/** A percentage the bar writes: whole numbers, and below 1 % a "<1". */
export function formatPct(p: number): string {
  if (p < 0.5) return p > 0 ? '<1' : '0';
  return String(Math.round(p));
}

export interface Temp {
  /** The sensor shown: the worst by level, then the hottest. */
  sensor: string;
  value: number;
  level: Level;
  warn?: number;
  crit?: number;
  /** Every usable temperature, hottest first, for the tooltip. */
  all: { sensor: string; value: number; level: Level }[];
}

// A reading below -40 or above 150 degrees is a socket with no probe on it (a chip that reads -70 for nothing
// wired), not a temperature a firewall can have. It is left out here, as the sensors window still lists it.
export const TEMP_MIN = -40;
export const TEMP_MAX = 150;

/** A limit as the sensor view writes it, "85 (driver)", or "none". */
export function parseLimit(s: unknown): number | undefined {
  if (typeof s !== 'string') return undefined;
  const m = /^\s*(-?\d+(?:\.\d+)?)/.exec(s);
  return m ? Number(m[1]) : undefined;
}

function levelOf(value: number, warn: number | undefined, crit: number | undefined, alarm: boolean, judged: boolean): Level {
  if (crit !== undefined && value >= crit) return 'error';
  if (warn !== undefined && value >= warn) return 'warning';
  if (alarm) return 'warning';
  return judged || warn !== undefined || crit !== undefined ? 'ok' : 'none';
}

const RANK: Record<Level, number> = { none: 0, ok: 1, warning: 2, error: 3 };

/** Every usable temperature of /system/health/sensor-reading's rows, in the order given, each with its level and limits. */
export function tempRows(rows: Record<string, unknown>[]): (Temp['all'][number] & { warn?: number; crit?: number })[] {
  const all: (Temp['all'][number] & { warn?: number; crit?: number })[] = [];
  for (const r of rows) {
    const v = rowValues(r);
    if ((v.type !== 'temp' && v.type !== 'thermal-zone') || v.unit !== 'C') continue;
    const value = num(v.value);
    if (value === undefined || value < TEMP_MIN || value > TEMP_MAX) continue;
    const warn = parseLimit(v.warn);
    const crit = parseLimit(v.crit);
    const name = typeof v.label === 'string' && v.label ? v.label : typeof v.sensor === 'string' ? v.sensor : '';
    all.push({ sensor: name, value, level: levelOf(value, warn, crit, v.alarm === true, v.judged !== false), warn, crit });
  }
  return all;
}

/** The temperature shown from /system/health/sensor-reading's rows, or undefined when no sensor reads one. */
export function tempOf(rows: Record<string, unknown>[]): Temp | undefined {
  const all = tempRows(rows);
  if (all.length === 0) return undefined;
  all.sort((a, b) => RANK[b.level] - RANK[a.level] || b.value - a.value);
  const top = all[0];
  const hottest = [...all].sort((a, b) => b.value - a.value);
  return { sensor: top.sensor, value: top.value, level: top.level, warn: top.warn, crit: top.crit, all: hottest.map(({ sensor, value, level }) => ({ sensor, value, level })) };
}

export type WanState = 'up' | 'down' | 'unknown';

export interface Wan {
  name: string;
  state: WanState;
  /** The interface's type and owner, to open its window. */
  type?: string;
  owner?: string;
  /** Bits per second, undefined while the box has no reading for the interface. */
  rx?: number;
  tx?: number;
}

export interface ZoneRow {
  role?: string;
  interfaces: string[];
}

/**
 * The WANs: every interface of a zone whose role is wan, once, by name. An interface no row of the kernel's view
 * names is unknown, not down: the box did not say. A disabled one is down. Rates come only from a running one.
 */
export function wansOf(zones: ZoneRow[], ifaceRows: Record<string, unknown>[]): Wan[] {
  const byName = new Map<string, Record<string, unknown>>();
  for (const r of ifaceRows) {
    const v = rowValues(r);
    const n = typeof v.name === 'string' && v.name ? v.name : typeof r.name === 'string' ? r.name : '';
    if (n) byName.set(n, v);
  }
  const names = [...new Set(zones.filter((z) => z.role === 'wan').flatMap((z) => z.interfaces))].sort((a, b) => a.localeCompare(b));
  return names.map((name) => {
    const v = byName.get(name);
    if (!v) return { name, state: 'unknown' as const };
    const yes = (x: unknown) => x === true || x === 'yes';
    const up = yes(v.running) && !yes(v.disabled);
    const str = (x: unknown) => (typeof x === 'string' && x ? x : undefined);
    return { name, state: up ? ('up' as const) : ('down' as const), type: str(v.type), owner: str(v.owner), rx: up ? num(v['rx-rate']) : undefined, tx: up ? num(v['tx-rate']) : undefined };
  });
}

// What fits. The bar's free room is measured, and each part has a width it needs; parts are kept in this order of
// importance until the room is spent, and what does not fit goes to the overflow popover (which holds every part).
export interface Part {
  id: string;
  /** Pixels it needs, with its gap. */
  w: number;
}

/** The room of the overflow button, with its gap. */
export const MORE_W = 36;

/** The ids that fit in `room` pixels, taking parts in the order given (most important first); `overflow` when any is left out. */
export function fitParts(room: number, parts: Part[]): { shown: Set<string>; overflow: boolean } {
  const shown = new Set<string>();
  let left = room;
  let overflow = false;
  for (const p of parts) {
    // Once one part is left out, a smaller one after it does not jump the queue: the order is the priority.
    if (!overflow && p.w <= left) {
      shown.add(p.id);
      left -= p.w;
    } else overflow = true;
  }
  if (overflow) {
    // The button takes its room from the least important part shown.
    const order = parts.map((p) => p.id).filter((i) => shown.has(i));
    let need = MORE_W - left;
    while (need > 0 && order.length) {
      const id = order.pop()!;
      shown.delete(id);
      need -= parts.find((p) => p.id === id)!.w;
    }
  }
  return { shown, overflow };
}

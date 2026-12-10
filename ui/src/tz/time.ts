// The one place a time is turned into words (A-5300). Every time the interface shows goes through here, in the zone the
// user chose: the box's own (the default), this browser's, or any zone in the IANA database. The API's timestamps stay
// as they are; only what is drawn changes. A repo test (time.test.ts) fails on a view that formats a time on its own.

export const BOX = 'box';
export const BROWSER = 'browser';

interface ZoneState {
  /** What the user chose: 'box', 'browser' or an IANA zone name. */
  pref: string;
  /** The box's own zone (/system/clock time-zone-name), '' until it has been read. */
  box: string;
  /** Counts each change, so a view that draws times can start afresh. */
  rev: number;
}

let state: ZoneState = { pref: BOX, box: '', rev: 0 };
const listeners = new Set<() => void>();

export const zoneSubscribe = (fn: () => void) => {
  listeners.add(fn);
  return () => void listeners.delete(fn);
};
export const zoneState = (): ZoneState => state;

export function setZoneState(p: Partial<Pick<ZoneState, 'pref' | 'box'>>) {
  const next = { ...state, ...p };
  if (next.pref === state.pref && next.box === state.box) return;
  const before = effectiveZone();
  state = { ...next, rev: state.rev };
  if (effectiveZone() !== before) state = { ...state, rev: state.rev + 1 };
  else state = { ...state };
  listeners.forEach((f) => f());
}

const formats = new Map<string, Intl.DateTimeFormat>();

/** A date formatter, kept by its zone, locale and options. null for a zone name the browser does not know. */
export function dtf(zone: string, locale: string, opts: Intl.DateTimeFormatOptions): Intl.DateTimeFormat | null {
  const k = `${zone}|${locale}|${JSON.stringify(opts)}`;
  let f = formats.get(k);
  if (!f) {
    try {
      f = new Intl.DateTimeFormat(locale, { ...opts, timeZone: zone });
    } catch {
      return null;
    }
    formats.set(k, f);
  }
  return f;
}

/** True for a name the browser knows as a time zone. */
export const isZoneName = (zone: string): boolean => valid(zone);

const valid = (zone: string) => zone !== '' && dtf(zone, 'en-GB', {}) !== null;

/** This browser's own zone. */
export const browserZone = (): string => {
  try {
    return new Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
};

/** The zone times are shown in now. A choice the browser cannot use falls back to the box's zone, then the browser's. */
export function effectiveZone(s: ZoneState = state): string {
  if (s.pref === BROWSER) return browserZone();
  if (s.pref !== BOX && valid(s.pref)) return s.pref;
  return valid(s.box) ? s.box : browserZone();
}

/** True when times are shown in the box's own zone, the zone the CLI and the logs use. */
export const isBoxZone = (): boolean => effectiveZone() === (valid(state.box) ? state.box : browserZone());

export interface Wall {
  y: number;
  mo: number;
  d: number;
  h: number;
  mi: number;
  s: number;
  ms: number;
}

const WALL: Intl.DateTimeFormatOptions = { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' };

/** The wall clock in a zone at an instant (milliseconds since 1970). */
export function wallIn(ms: number, zone: string = effectiveZone()): Wall | null {
  const f = dtf(zone, 'en-GB', WALL);
  if (!f || Number.isNaN(ms)) return null;
  const n: Record<string, number> = {};
  for (const p of f.formatToParts(new Date(ms))) if (p.type !== 'literal') n[p.type] = Number(p.value);
  return { y: n.year, mo: n.month, d: n.day, h: n.hour % 24, mi: n.minute, s: n.second, ms: ((ms % 1000) + 1000) % 1000 };
}

const p2 = (n: number) => String(n).padStart(2, '0');

const msOf = (v: string | number | Date): number => (typeof v === 'string' ? Date.parse(v) : typeof v === 'number' ? v : v.getTime());

/** An instant as the date and time of day in the chosen zone, to the second, or the millisecond where the field is declared so. */
export function localTime(iso: string, ms = false): string {
  const w = wallIn(Date.parse(iso));
  if (!w) return iso;
  const s = `${w.y}-${p2(w.mo)}-${p2(w.d)} ${p2(w.h)}:${p2(w.mi)}:${p2(w.s)}`;
  return ms ? `${s}.${String(w.ms).padStart(3, '0')}` : s;
}

/** An instant given as a number or a date, in the same words. */
export const timeOf = (v: string | number | Date, ms = false): string => localTime(new Date(msOf(v)).toISOString(), ms);

/** The time of day alone, in the chosen zone: 14:05:09. */
export function clockOf(v: string | number | Date): string {
  const w = wallIn(msOf(v));
  return w ? `${p2(w.h)}:${p2(w.mi)}:${p2(w.s)}` : '';
}

/** The clock in any zone as 14:05 on Tue 1 Dec, or '' for a name the browser does not know (the zone picker's preview). */
export function clockIn(zone: string, at: Date = new Date()): string {
  return dtf(zone, 'en-GB', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false })?.format(at) ?? '';
}

/** The offset of a zone from UTC at an instant, in minutes. */
export function offsetMin(ms: number, zone: string = effectiveZone()): number {
  const w = wallIn(Math.floor(ms / 1000) * 1000, zone);
  if (!w) return 0;
  return Math.round((Date.UTC(w.y, w.mo - 1, w.d, w.h, w.mi, w.s) - Math.floor(ms / 1000) * 1000) / 60000);
}

/** The value of a date-and-time input ("2026-12-06T14:05") showing an instant in the chosen zone. */
export function toInput(ms: number): string {
  const w = wallIn(ms);
  return w ? `${w.y}-${p2(w.mo)}-${p2(w.d)}T${p2(w.h)}:${p2(w.mi)}` : '';
}

/** The instant a date-and-time input's value means in the chosen zone; NaN for text that is not one. A time the clock
 * skips (the hour a clock goes forward) is read as just after the jump; one it repeats, as the first time round. */
export function fromInput(text: string): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(text);
  if (!m) return NaN;
  const zone = effectiveZone();
  const asUtc = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] ?? 0));
  // The offsets a day before and a day after bracket any change of clock, so both readings of a repeated hour are tried.
  const cands = [asUtc - offsetMin(asUtc - 86400000, zone) * 60000, asUtc - offsetMin(asUtc + 86400000, zone) * 60000];
  const ok = cands.filter((x) => toInputAt(x, zone) === text.slice(0, 16));
  return ok.length ? Math.min(...ok) : Math.max(...cands);
}

function toInputAt(ms: number, zone: string): string {
  const w = wallIn(ms, zone);
  return w ? `${w.y}-${p2(w.mo)}-${p2(w.d)}T${p2(w.h)}:${p2(w.mi)}` : '';
}

/** The zone's short name and offset at an instant for a chip: "GMT+1", with the abbreviation when there is one ("BST"). */
export function zoneTag(zone: string = effectiveZone(), at: Date = new Date()): { offset: string; abbr: string } {
  const part = (loc: string, style: 'shortOffset' | 'short') => dtf(zone, loc, { timeZoneName: style })?.formatToParts(at).find((x) => x.type === 'timeZoneName')?.value ?? '';
  let offset = part('en-US', 'shortOffset') || 'GMT';
  if (offset === 'GMT') offset = 'GMT+0';
  const abbr = part('en-GB', 'short');
  return { offset, abbr: /^[A-Z]{2,6}$/.test(abbr) && abbr !== 'GMT' ? abbr : '' };
}

// The box's clock as this page knows it (A-5407), kept here beside the zone so it rides in the base bundle. The box stamps every instant it shows (a check's last change, an
// alarm's start), so how long ago one was is read against the box's own clock, as the CLI on the box reads it, not
// against this browser's: a browser whose clock is off would otherwise show an age that is off by as much. The offset
// is the box's clock minus this browser's, from the Date of each answer (the same figure the clock warning shows).

let skewMs = 0;

/** Takes the box's clock minus this browser's, in milliseconds. */
export function setBoxSkew(ms: number): void {
  skewMs = Number.isFinite(ms) ? ms : 0;
}

/** The time now on the box's clock, in milliseconds since the epoch. */
export const boxNow = (): number => Date.now() + skewMs;

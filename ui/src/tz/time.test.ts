// T-UI-41 (unit part): the display time zone's helper, and the check that no view formats a time on its own (A-5300).
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { age, formatStatus } from '../schema/status';
import { BOX, BROWSER, clockOf, effectiveZone, fromInput, isBoxZone, localTime, setZoneState, toInput, zoneTag } from './time';

afterEach(() => setZoneState({ pref: BOX, box: '' }));

// Expected values below are written out by hand from the zone rules, not produced by the helper: the United Kingdom
// puts its clocks forward at 01:00 UTC on the last Sunday of March (2027-03-28) and back at 01:00 UTC on the last
// Sunday of October (2027-10-31); the United States on the second Sunday of March (2027-03-14) at 07:00 UTC for New York.
const CASES: [string, string, string][] = [
  ['Europe/London', '2027-03-28T00:59:59Z', '2027-03-28 00:59:59'],
  ['Europe/London', '2027-03-28T01:00:00Z', '2027-03-28 02:00:00'],
  ['Europe/London', '2027-10-31T00:59:59Z', '2027-10-31 01:59:59'],
  ['Europe/London', '2027-10-31T01:00:00Z', '2027-10-31 01:00:00'],
  ['America/New_York', '2027-03-14T06:59:59Z', '2027-03-14 01:59:59'],
  ['America/New_York', '2027-03-14T07:00:00Z', '2027-03-14 03:00:00'],
  ['Asia/Tokyo', '2026-12-06T15:30:00Z', '2026-12-07 00:30:00'],
  ['UTC', '2026-12-06T15:30:00Z', '2026-12-06 15:30:00'],
];

describe('the display zone', () => {
  it.each(CASES)('%s: %s reads %s', (zone, iso, want) => {
    setZoneState({ pref: zone });
    expect(localTime(iso)).toBe(want);
  });

  it('the box zone is the default, and a choice follows it until made', () => {
    setZoneState({ box: 'Asia/Tokyo' });
    expect(effectiveZone()).toBe('Asia/Tokyo');
    expect(localTime('2026-12-06T15:30:00Z')).toBe('2026-12-07 00:30:00');
    expect(isBoxZone()).toBe(true);
    setZoneState({ pref: 'America/New_York' });
    expect(localTime('2026-12-06T15:30:00Z')).toBe('2026-12-06 10:30:00');
    expect(isBoxZone()).toBe(false);
    setZoneState({ pref: BOX });
    expect(isBoxZone()).toBe(true);
  });

  it('the browser choice follows the browser, and a name nobody knows falls back to the box', () => {
    setZoneState({ pref: BROWSER, box: 'Asia/Tokyo' });
    expect(effectiveZone()).toBe(new Intl.DateTimeFormat().resolvedOptions().timeZone);
    setZoneState({ pref: 'Mars/Olympus', box: 'Asia/Tokyo' });
    expect(effectiveZone()).toBe('Asia/Tokyo');
  });

  it('milliseconds, the time of day, and a value that is not a time', () => {
    setZoneState({ pref: 'Asia/Tokyo' });
    expect(localTime('2026-12-06T15:30:00.042Z', true)).toBe('2026-12-07 00:30:00.042');
    expect(clockOf('2026-12-06T15:30:07Z')).toBe('00:30:07');
    expect(localTime('not a time')).toBe('not a time');
  });

  it('a status time and a cell age use the zone: a day-old time is the date in the zone', () => {
    setZoneState({ pref: 'Asia/Tokyo' });
    const iso = '2026-12-01T20:00:00Z';
    expect(formatStatus({ kind: 'time', precision: 's' }, iso)?.text).toBe('2026-12-02 05:00:00');
    expect(age(iso, Date.parse('2026-12-06T00:00:00Z'))).toBe('2026-12-02');
    setZoneState({ pref: 'UTC' });
    expect(age(iso, Date.parse('2026-12-06T00:00:00Z'))).toBe('2026-12-01');
  });

  it('a date-and-time input reads and writes the chosen zone, either side of a change of clock', () => {
    setZoneState({ pref: 'Europe/London' });
    expect(toInput(Date.parse('2027-03-28T01:00:00Z'))).toBe('2027-03-28T02:00');
    expect(fromInput('2027-03-28T02:00')).toBe(Date.parse('2027-03-28T01:00:00Z'));
    expect(fromInput('2027-03-28T00:30')).toBe(Date.parse('2027-03-28T00:30:00Z'));
    // 01:30 does not exist that day: read as just after the jump. 01:30 on the day of the fall back happens twice: the first.
    expect(fromInput('2027-03-28T01:30')).toBe(Date.parse('2027-03-28T01:30:00Z'));
    expect(fromInput('2027-10-31T01:30')).toBe(Date.parse('2027-10-31T00:30:00Z'));
    setZoneState({ pref: 'Asia/Tokyo' });
    expect(fromInput('2026-12-07T00:30')).toBe(Date.parse('2026-12-06T15:30:00Z'));
    expect(Number.isNaN(fromInput('soon'))).toBe(true);
  });

  it('the chip text: the offset and the abbreviation where there is one', () => {
    expect(zoneTag('Asia/Tokyo', new Date('2026-12-06T00:00:00Z')).offset).toBe('GMT+9');
    expect(zoneTag('Europe/London', new Date('2027-07-01T00:00:00Z'))).toEqual({ offset: 'GMT+1', abbr: 'BST' });
  });
});

// ---- the architecture check: a time is formatted in the helper and nowhere else

const FORBIDDEN: [RegExp, string][] = [
  [/Intl\s*\.\s*DateTimeFormat\s*\(/, 'Intl.DateTimeFormat'],
  [/\.toLocale(Time|Date)String\s*\(/, 'toLocaleTimeString/toLocaleDateString'],
  [/Date\([^()]*\)\s*\.toLocaleString\s*\(/, 'a Date formatted with toLocaleString'],
  [/\.(getHours|getMinutes|getSeconds|getFullYear|getMonth|getDate|getDay|getTimezoneOffset)\s*\(/, 'a local-time getter on a Date'],
];

/** The lines of source that format a time without the helper. */
export function ownFormatting(name: string, text: string): string[] {
  const out: string[] = [];
  text.split('\n').forEach((line, i) => {
    if (/^\s*(\/\/|\*|\/\*)/.test(line)) return;
    for (const [re, what] of FORBIDDEN) if (re.test(line)) out.push(`${name}:${i + 1}: ${what}`);
  });
  return out;
}

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? sources(join(dir, e.name)) : /\.(ts|tsx)$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [join(dir, e.name)] : []));
}

describe('no view formats a time on its own', () => {
  const root = join(__dirname, '..');
  const files = sources(root).map((f) => relative(root, f).replace(/\\/g, '/'));
  it('reads the whole source tree', () => expect(files.length).toBeGreaterThan(200));
  it('finds every kind of own formatting in a planted view (the check can fail)', () => {
    const planted = [
      'const a = new Intl.DateTimeFormat("en-GB").format(d);',
      'const b = new Date(x).toLocaleTimeString();',
      'const c = d.toLocaleDateString();',
      'const e = new Date(x).toLocaleString();',
      'const f = d.getHours();',
      '// new Date(x).toLocaleString() in a comment is not code',
      'const n = (5).toLocaleString("en");',
    ].join('\n');
    const found = ownFormatting('planted.tsx', planted);
    expect(found.map((x) => x.split(': ')[0])).toEqual(['planted.tsx:1', 'planted.tsx:2', 'planted.tsx:3', 'planted.tsx:4', 'planted.tsx:5']);
  });
  it('finds none in the source, outside the helper', () => {
    const bad = files.filter((f) => f !== 'tz/time.ts').flatMap((f) => ownFormatting(f, readFileSync(join(root, f), 'utf8')));
    expect(bad).toEqual([]);
  });
});

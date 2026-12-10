// Time zone names for people (A-4680): each zone the box accepts, with the city and country it is for, its offset and
// abbreviation now, and what a search matches. The names come from the browser (country names, offsets, the
// abbreviations) and the zone database (which country a zone belongs to). The stored value is always the zone's name.

import { dtf } from './time';

export interface Zone {
  id: string;
  /** The region part of the name, such as Europe, and the city part as people say it, such as New York. */
  region: string;
  city: string;
  cc: string;
  country: string;
}

export interface ZoneNow extends Zone {
  /** GMT+1, GMT-5:30; GMT+0 for none. */
  offset: string;
  /** BST, CET, EST: letters only, empty where the zone has none. */
  abbr: string;
  /** Every abbreviation the zone uses in the year, for a search. */
  abbrs: string[];
  /** British Summer Time. */
  long: string;
  /** City, Country (GMT+1 BST, Europe/London). */
  label: string;
}

const prettify = (s: string) => s.replace(/_/g, ' ');

// The zone data is a chunk of its own (11 KB), loaded when the first picker is drawn.
let data: string | null = null;
export const zonesLoaded = () => data !== null;
export async function loadZones(): Promise<void> {
  if (data === null) data = (await import('./zones.gen')).ZONE_DATA;
}

let zones: Zone[] | null = null;
let regionNames: Intl.DisplayNames | null = null;

function countryOf(cc: string): string {
  if (cc === '-') return '';
  try {
    regionNames ??= new Intl.DisplayNames(['en'], { type: 'region' });
    return regionNames.of(cc) ?? cc;
  } catch {
    return cc;
  }
}

/** Every zone the box accepts. */
export function allZones(): Zone[] {
  if (data === null) return [];
  if (!zones) {
    zones = data.split('\n').map((line) => {
      const [id, cc] = line.split(' ');
      const parts = id.split('/');
      return { id, region: parts.length > 1 ? parts[0] : '', city: prettify(parts[parts.length - 1]), cc, country: countryOf(cc) };
    });
  }
  return zones;
}

function fmt(zone: string, locale: string, style: 'shortOffset' | 'short' | 'long'): Intl.DateTimeFormat | null {
  return dtf(zone, locale, { timeZoneName: style });
}

function partOf(f: Intl.DateTimeFormat | null, at: Date): string {
  return f?.formatToParts(at).find((p) => p.type === 'timeZoneName')?.value ?? '';
}

/** The zone as it is at one moment. */
export function zoneNow(z: Zone, at: Date = new Date()): ZoneNow {
  let offset = partOf(fmt(z.id, 'en-US', 'shortOffset'), at) || 'GMT';
  if (offset === 'GMT') offset = 'GMT+0';
  const letters = (s: string) => (/^[A-Z]{2,6}$/.test(s) ? s : '');
  // en-GB names BST and CET where en-US says GMT+1; en-US names EST and PST. Either is a name people search for.
  let abbr = letters(partOf(fmt(z.id, 'en-GB', 'short'), at)) || letters(partOf(fmt(z.id, 'en-US', 'short'), at));
  if (abbr === 'GMT' && offset === 'GMT+0') abbr = '';
  const abbrs = new Set<string>(abbr ? [abbr] : []);
  // The zone's other season's abbreviation is found by a search too: BST in winter, GMT in summer.
  const y = at.getUTCFullYear();
  for (const d of [new Date(Date.UTC(y, 0, 15)), new Date(Date.UTC(y, 6, 15))]) {
    for (const loc of ['en-GB', 'en-US']) {
      const a = letters(partOf(fmt(z.id, loc, 'short'), d));
      if (a && a !== 'GMT' && a !== 'UTC') abbrs.add(a);
    }
  }
  const long = partOf(fmt(z.id, 'en-US', 'long'), at);
  const place = z.country ? `${z.city}, ${z.country}` : z.city;
  return { ...z, offset, abbr, abbrs: [...abbrs], long, label: `${place} (${offset}${abbr ? ' ' + abbr : ''}, ${z.id})` };
}

/** The zone's name when the zone database has it, or null for a name it does not. */
export function findZone(id: string): Zone | null {
  return allZones().find((z) => z.id === id) ?? null;
}

const norm = (s: string) => s.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '');

/**
 * The zones a search matches, best first. Every word of the query must be found: in the city, the country, the
 * region, the abbreviation, the long name, the offset (+1, gmt+1) or the zone's name. An exact abbreviation or
 * city comes first, then a city that starts with it, then the rest in the zone database's order.
 */
export function searchZones(query: string, at: Date = new Date(), limit = 60): ZoneNow[] {
  const words = norm(query.trim()).split(/\s+/).filter(Boolean);
  const out: { z: ZoneNow; rank: number; i: number }[] = [];
  allZones().forEach((base, i) => {
    const z = zoneNow(base, at);
    const hay = norm(`${z.city} ${z.country} ${z.region} ${z.abbrs.join(' ')} ${z.long} ${z.offset} ${z.id} ${z.id.replace(/_/g, ' ')}`);
    const hits = words.every((w) => (w.startsWith('+') || w.startsWith('-') ? hay.includes(`gmt${w}`) && offsetWord(z.offset, w) : hay.includes(w)));
    if (!hits) return;
    let rank = 3;
    if (!words.length) rank = 3;
    else {
      const city = norm(z.city);
      const q = words.join(' ');
      if (z.abbrs.some((a) => norm(a) === q) || city === q || norm(z.id) === q) rank = 0;
      else if (city.startsWith(q) || norm(z.country) === q) rank = 1;
      else if (words.every((w) => city.includes(w) || norm(z.country).includes(w))) rank = 2;
    }
    out.push({ z, rank, i });
  });
  out.sort((a, b) => a.rank - b.rank || a.i - b.i);
  return out.slice(0, limit).map((x) => x.z);
}

/** +1 matches GMT+1 and not GMT+10. */
function offsetWord(offset: string, w: string): boolean {
  const o = offset.slice(3);
  return o === w || o.startsWith(`${w}:`);
}

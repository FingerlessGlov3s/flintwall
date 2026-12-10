import { beforeAll, describe, expect, it } from 'vitest';
import { allZones, findZone, loadZones, searchZones, zoneNow } from './zones';

beforeAll(loadZones);

const at = new Date('2026-07-01T12:00:00Z');
const winter = new Date('2026-01-15T12:00:00Z');

describe('time zone names for people', () => {
  it('gives every zone the box accepts a city, an offset and a label that holds its name', () => {
    const all = allZones();
    expect(all.length).toBeGreaterThan(550);
    for (const z of all) {
      const n = zoneNow(z, at);
      expect(n.city, z.id).not.toBe('');
      expect(n.offset, z.id).toMatch(/^GMT[+-]\d{1,2}(:\d\d)?$/);
      expect(n.label, z.id).toContain(z.id);
      // A zone the zone database gives a country shows it; the browser knows the country's name.
      if (z.cc !== '-') expect(n.country, z.id).not.toBe(z.cc);
    }
  });

  it('writes London as the owner asked', () => {
    expect(zoneNow(findZone('Europe/London')!, winter).label).toBe('London, United Kingdom (GMT+0, Europe/London)');
    expect(zoneNow(findZone('Europe/London')!, at).label).toBe('London, United Kingdom (GMT+1 BST, Europe/London)');
  });

  it('finds a zone by city, country, region, abbreviation and name', () => {
    const ids = (q: string, d = at) => searchZones(q, d).map((z) => z.id);
    expect(ids('london')[0]).toBe('Europe/London');
    expect(ids('united kingdom')).toContain('Europe/London');
    expect(ids('bst')).toContain('Europe/London');
    // BST is found in winter too, when London reads GMT+0.
    expect(ids('bst', winter)).toContain('Europe/London');
    expect(ids('cest', winter)).toContain('Europe/Paris');
    expect(ids('cest', at)).toContain('Europe/Paris');
    expect(ids('est', winter)).toContain('America/New_York');
    expect(ids('europe/lon')[0]).toBe('Europe/London');
    expect(ids('new york')[0]).toBe('America/New_York');
    expect(ids('sao paulo')).toContain('America/Sao_Paulo');
  });

  it('has a control: a name that is not found finds nothing, and an empty search lists zones', () => {
    expect(searchZones('qqqzzz', at)).toEqual([]);
    expect(searchZones('', at).length).toBeGreaterThan(10);
  });

  it('matches an offset exactly: +1 is not +10', () => {
    const r = searchZones('+1', at, 1000);
    expect(r.length).toBeGreaterThan(5);
    expect(r.every((z) => z.offset === 'GMT+1' || z.offset.startsWith('GMT+1:'))).toBe(true);
  });
});

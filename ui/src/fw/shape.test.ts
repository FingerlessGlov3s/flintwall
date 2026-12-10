import { describe, expect, it } from 'vitest';
import { fixture } from './fixture';
import { fromLog } from './model';
import { buckets, collapseRepeats, csvCell, groupBy, toCSV, toJSON, zoomRange } from './shape';

const ev = fixture();
const all = Object.values(ev);

describe('group by', () => {
  it('counts each value and adds up to the whole, with "(none)" for no value', () => {
    // By zone pair over the ten events, worked out by hand: TRUST>INTERNET is L1 C1 C3 H1, DMZ>INTERNET L2 H3,
    // INTERNET>DMZ L3 C2, IOT>LAN L4, INTERNET>self H2.
    const g = groupBy(all, 'zone');
    const counts = Object.fromEntries(g.map((x) => [x.value, x.count]));
    expect(counts).toEqual({ 'TRUST>INTERNET': 4, 'DMZ>INTERNET': 2, 'INTERNET>DMZ': 2, 'IOT>LAN': 1, 'INTERNET>self': 3 });
    // H2 is one record of a denied attempt that sent three packets: it counts as three
    expect(g.reduce((a, x) => a + x.count, 0)).toBe(12);
  });

  it('sorts by bytes where there are bytes', () => {
    const conns = [ev.C1, ev.C2, ev.C3];
    expect(groupBy(conns, 'src').map((x) => [x.value, x.bytes])).toEqual([
      ['2001:db8:5::7', 1200000000],
      ['192.0.2.10', 12001000],
      ['2001:db8:1::10', undefined],
    ]);
  });

  it('puts events with no value in a group of their own', () => {
    expect(groupBy([ev.L1, ev.C1], 'country').map((x) => [x.value, x.count])).toEqual([
      ['GB', 1],
      ['', 1],
    ]);
  });
});

describe('repeats', () => {
  const line = (id: string, spt: string, src = '192.0.2.10') =>
    fromLog({ id, time: `2026-11-29T11:00:0${id.slice(-1)}Z`, fields: `action=drop rule=default-drop zone-pair=A->B proto=tcp src=${src} spt=${spt} dst=198.51.100.20 dpt=443` });
  it('collapses identical events next to each other, and only those', () => {
    const rows = collapseRepeats([line('1', '1000'), line('2', '1001'), line('3', '1002', '2001:db8::5'), line('4', '1003')], true);
    expect(rows.map((r) => r.repeats)).toEqual([2, 1, 1]);
    expect(rows[0].members?.map((m) => m.key)).toEqual(['1', '2']);
    // the control: off, every event is its own row
    expect(collapseRepeats([line('1', '1000'), line('2', '1001')], false).map((r) => r.repeats)).toEqual([1, 1]);
  });
});

describe('the timeline', () => {
  it('counts events and drops in equal spans', () => {
    const from = Date.parse('2026-11-29T11:58:00Z');
    const to = Date.parse('2026-11-29T12:00:00Z');
    // Four spans of 30 s: 11:58:00 H1 | 11:58:30 H2 | 11:59:01-04 L1-L4 | 11:59:30 H3. Connections with an age:
    // C1 started at 11:59:46, C2 at 11:51:00 (out of range), C3 has no age.
    const b = buckets(all, from, to, 4);
    expect(b.map((x) => x.count)).toEqual([1, 1, 4, 2]);
    expect(b.map((x) => x.drops)).toEqual([0, 1, 3, 0]);
    // The range's last instant is in its last span, not left out
    expect(buckets([{ ...ev.H3, time: to }], from, to, 4).map((x) => x.count)).toEqual([0, 0, 0, 1]);
  });

  it('zooms to the dragged span, either way, and not on a click', () => {
    expect(zoomRange(100, 300, 400, 0, 4000)).toEqual({ from: 1000, to: 3000 });
    expect(zoomRange(300, 100, 400, 0, 4000)).toEqual({ from: 1000, to: 3000 });
    expect(zoomRange(-50, 900, 400, 0, 4000)).toEqual({ from: 0, to: 4000 });
    expect(zoomRange(100, 101, 400, 0, 4000)).toBeNull();
  });
});

describe('export', () => {
  it('never starts a CSV cell with what a spreadsheet runs', () => {
    expect(csvCell('=HYPERLINK("x")')).toBe(`"'=HYPERLINK(""x"")"`);
    expect(csvCell('+1')).toBe("'+1");
    expect(csvCell('-2')).toBe("'-2");
    expect(csvCell('@SUM(A1)')).toBe("'@SUM(A1)");
    expect(csvCell('\tx')).toBe("'\tx");
    expect(csvCell('\rx')).toBe(`"'\rx"`);
    // the controls: ordinary text, a dash inside, an IPv6 endpoint
    expect(csvCell('web-out')).toBe('web-out');
    expect(csvCell('[2001:db8::1]:443')).toBe('[2001:db8::1]:443');
    expect(csvCell('a,b')).toBe('"a,b"');
  });

  it('writes the filter as CSV with full IPv6 endpoints, and as JSON of the rows as sent', () => {
    const csv = toCSV([ev.L3, ev.H1]).split('\r\n');
    expect(csv[0].split(',').slice(0, 11)).toEqual(['time', 'source', 'action', 'from-zone', 'to-zone', 'rule', 'in-interface', 'out-interface', 'protocol', 'src', 'dst']);
    expect(csv[1]).toContain('[2001:db8:5::7]:61000,[2001:db8:100::80]:22');
    expect(csv[2]).toContain('[2001:db8:1::10]:41000,[2001:db8:ffff::20]:443,[2001:db8:ffff::1]:41000');
    const j = JSON.parse(toJSON([ev.H2]));
    expect(j[0]).toMatchObject({ source: 'history', sequence: 9002, src: '203.0.113.50:6000', count: 3 });
  });

  it('writes a hostile rule name as text', () => {
    const e = fromLog({ id: '9', time: '2026-11-29T11:00:00Z', fields: 'action=drop rule="=cmd|x" zone-pair=A->B proto=tcp src=192.0.2.1 dst=192.0.2.2' });
    expect(toCSV([e]).split('\r\n')[1].split(',')[5]).toBe("'=cmd|x");
  });
});

describe('the country database', () => {
  it('reads its attribution with its answers, and none when it sends none', async () => {
    const { readInfo } = await import('./stores');
    const line = 'This product includes data from an example database.';
    const r = readInfo({ addresses: [{ address: '2001:db8::1', country: 'GB', 'as-number': 64500 }, { address: '192.0.2.1' }], attribution: line });
    expect(r.attribution).toBe(line);
    expect(r.found.get('2001:db8::1')).toMatchObject({ country: 'GB', as: 64500 });
    expect(r.found.get('192.0.2.1')).toEqual({ country: undefined, countryName: undefined, as: undefined, org: undefined, network: undefined });
    // the control: an answer with no attribution gives none, not a stale or made-up line
    expect(readInfo({ addresses: [] }).attribution).toBe('');
  });
});

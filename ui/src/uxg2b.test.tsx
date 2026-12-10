import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { TrafficResult } from './windows/TrafficResult';
import { flowKey, kbit, nextSort, orderFlows, readTable, type Flow, type TrafficTable } from './windows/trafficrows';
import lab from './fixtures/traffic-table-lab.json';
import { enUxG2b } from './strings/en-ux-g2b';
import { TOOL_SIZE, TRAFFIC_SIZE, WindowManager } from './wm/store';

// The live traffic table (documentation-range addresses, IPv4 and IPv6) and its row order. Each check
// has its control.

const f = (src: string, dst: string, sp: number, dp: number, tx: number, rx: number, proto = 'tcp'): Flow => ({
  family: src.includes(':') ? 'ipv6' : 'ipv4',
  'src-address': src,
  'dst-address': dst,
  'src-port': sp,
  'dst-port': dp,
  'ip-protocol': proto,
  tx,
  rx,
  'tx-packets': 10,
  'rx-packets': 20,
});

const A = f('192.0.2.10', '198.51.100.7', 40000, 443, 5000, 100);
const B = f('2001:db8::10', '2001:db8::7', 40001, 443, 9000, 900);
const C = f('192.0.2.11', '203.0.113.5', 40002, 53, 100, 100, 'udp');
const table = (flows: Flow[]): TrafficTable => ({ time: '2030-01-01T00:00:00Z', seconds: 1, flows, total: { tx: 14100, rx: 1100, 'tx-packets': 30, 'rx-packets': 60 }, 'flows-held': flows.length, 'dropped-by-kernel': 0, malformed: 0 });

const draw = (t: TrafficTable | null, running = true) => renderToStaticMarkup(<TrafficResult table={t} out={null} running={running} />);
const rowsOf = (h: string) => [...h.matchAll(/data-testid="traffic-row"/g)].length;

describe('the live traffic table', () => {
  it('is a table with one row a flow, on both families, with units in the headers', () => {
    const h = draw(table([A, B, C]));
    expect(h).toContain('<table');
    expect(rowsOf(h)).toBe(3);
    expect(h).toContain('192.0.2.10');
    expect(h).toContain('2001:db8::10');
    expect(h).toContain('TX (kbit/s)');
    expect(h).toContain('RX (packet/s)');
    expect(h).toContain('data-family="ipv6"');
    // Control: nothing arrived yet, so there is no table, only the wait.
    const none = draw(null);
    expect(none).not.toContain('<table');
    expect(none).toContain(enUxG2b['tr.waiting']);
  });
  it('shows running while the run goes and stopped after it', () => {
    expect(draw(table([A])).match(/data-testid="tr-state" data-state="(\w+)"/)![1]).toBe('running');
    const end = draw(table([A]), false);
    expect(end.match(/data-testid="tr-state" data-state="(\w+)"/)![1]).toBe('stopped');
    expect(end).not.toContain('tr-pause');
  });
  it('holds no scroll area of its own', () => {
    expect(draw(table([A]))).not.toMatch(/overflow|max-height|fw-tool-table-wrap/);
  });
  it('draws no more than the row cap and says so', () => {
    const many = Array.from({ length: 600 }, (_, i) => f('192.0.2.1', '198.51.100.1', 1000 + i, 80, i, i));
    const h = draw(table(many));
    expect(rowsOf(h)).toBe(500);
    expect(h).toContain('tr-cut');
    expect(rowsOf(draw(table(many.slice(0, 5))))).toBe(5);
  });
});

describe('the rows keep their place', () => {
  it('a flow keeps its position while a faster one appears below, and a gone flow leaves', () => {
    const seen = new Map<string, number>();
    expect(orderFlows([A, B], seen, null).map(flowKey)).toEqual([A, B].map(flowKey));
    // Next table: the order the core sent changed (B first, C new); the shown order does not.
    const next = orderFlows([{ ...B, tx: 99999 }, C, { ...A, tx: 1 }], seen, null);
    expect(next.map((x) => x['src-address'])).toEqual(['192.0.2.10', '2001:db8::10', '192.0.2.11']);
    // A went: forgotten, the rest stay.
    expect(orderFlows([C, B], seen, null).map((x) => x['src-address'])).toEqual(['2001:db8::10', '192.0.2.11']);
    // Control: a sort does reorder, on request.
    const sorted = orderFlows([A, B, C], new Map(), { key: 'tx', dir: 'desc' });
    expect(sorted.map((x) => x.tx)).toEqual([9000, 5000, 100]);
    expect(orderFlows([A, B, C], new Map(), { key: 'tx', dir: 'asc' }).map((x) => x.tx)).toEqual([100, 5000, 9000]);
  });
  it('sort presses go descending, ascending, none, and a new column starts descending', () => {
    const s1 = nextSort(null, 'rx');
    expect(s1).toEqual({ key: 'rx', dir: 'desc' });
    const s2 = nextSort(s1, 'rx');
    expect(s2).toEqual({ key: 'rx', dir: 'asc' });
    expect(nextSort(s2, 'rx')).toBeNull();
    expect(nextSort(s2, 'tx')).toEqual({ key: 'tx', dir: 'desc' });
  });
  it('reads a streamed table and refuses what is not one', () => {
    expect(readTable(table([A]))?.flows.length).toBe(1);
    expect(readTable({ flows: 'x' })).toBeNull();
    expect(readTable(null)).toBeNull();
  });
  it('writes rates in kbit/s', () => {
    expect(kbit(5000)).toBe('5');
    expect(kbit(1_500_000_000)).toBe('1,500,000');
    expect(kbit(400)).toBe('0.4');
  });
});

describe('the traffic window opens wider than the other tools', () => {
  it('has its own size, and ping keeps the tools size', () => {
    const wm = new WindowManager();
    expect(wm.baseSizeFor({ kind: 'object', path: '/tool/traffic', row: '' })).toEqual(TRAFFIC_SIZE);
    expect(wm.baseSizeFor({ kind: 'object', path: '/tool/ping', row: '' })).toEqual(TOOL_SIZE);
    expect(TRAFFIC_SIZE[0]).toBeGreaterThan(TOOL_SIZE[0]);
  });
});

// The tables the real helper made in the lab (an 8 Mbit/s TCP stream of each family across a forwarding box, read on
// the way in, test/net TestToolTrafficTableForTheWindow on a net VM): the window reads what the producer wrote.
describe('the window reads the real helper tables', () => {
  for (const [fam, src, dst] of [['ipv4', '192.0.2.9', '198.51.100.9'], ['ipv6', '2001:db8:50::9', '2001:db8:51::9']] as const) {
    it(`${fam}: one row a direction, the stream's rate in kbit/s`, () => {
      const tb = readTable((lab as Record<string, unknown>)[fam]);
      expect(tb).not.toBeNull();
      const h = draw(tb);
      expect(rowsOf(h)).toBe(tb!.flows.length);
      expect(h).toContain(src);
      expect(h).toContain(dst);
      const big = Math.max(...tb!.flows.map((x) => Math.max(x.tx, x.rx)));
      expect(big).toBeGreaterThan(3_000_000);
      expect(h).toContain(`>${kbit(big)}<`);
      // Control: a table read with the wrong family's addresses does not contain these.
      expect(draw(readTable((lab as Record<string, unknown>)[fam === 'ipv4' ? 'ipv6' : 'ipv4']))).not.toContain(src);
    });
  }
});

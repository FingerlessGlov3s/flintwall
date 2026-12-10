import { describe, expect, it } from 'vitest';
import { CYCLE, SLOT_MS, slotsFor } from './feed';
import { fitParts, formatPct, formatUptime, MORE_W, parseLimit, parseLoads, pctLevel, resourceOf, tempOf, wansOf } from './model';

describe('resource status', () => {
  it('turns the load average and the processors into a percentage of capacity, and memory into use', () => {
    const r = resourceOf({ version: '1.2.3', uptime: 93784, 'cpu-load': '2.00 1.00 0.50', 'cpu-count': 4, 'memory-total': 8_000_000_000, 'memory-free': 2_000_000_000 });
    expect(r.version).toBe('1.2.3');
    expect(r.uptime).toBe(93784);
    expect(r.cpu?.pct).toBeCloseTo(50, 5);
    expect(r.cpu?.loads).toEqual([2, 1, 0.5]);
    expect(r.mem?.pct).toBeCloseTo(75, 5);
    expect(r.mem?.used).toBe(6_000_000_000);
  });
  it('leaves out what the box did not give, never a zero', () => {
    expect(resourceOf({})).toEqual({});
    expect(resourceOf({ 'cpu-load': '', 'cpu-count': 4 }).cpu).toBeUndefined();
    expect(resourceOf({ 'cpu-load': '1 2 3' }).cpu).toBeUndefined();
    expect(resourceOf({ 'cpu-load': '1 2', 'cpu-count': 2 }).cpu).toBeUndefined();
    expect(resourceOf({ 'cpu-load': 'a b c', 'cpu-count': 2 }).cpu).toBeUndefined();
    expect(resourceOf({ 'memory-total': 0, 'memory-free': 0 }).mem).toBeUndefined();
    expect(resourceOf({ 'memory-total': 100 }).mem).toBeUndefined();
    expect(resourceOf({ 'memory-total': 100, 'memory-free': 200 }).mem).toBeUndefined();
    expect(resourceOf({ uptime: -5 }).uptime).toBeUndefined();
  });
  it('keeps a real zero: an idle box is 0 % load, not missing', () => {
    expect(resourceOf({ 'cpu-load': '0.00 0.00 0.00', 'cpu-count': 2 }).cpu?.pct).toBe(0);
    expect(parseLoads('0.00 0.01 0.05 1/200 999')).toEqual([0, 0.01, 0.05]);
  });
  it('shows CPU usage when the box gives it, with the load kept as its own figure', () => {
    const r = resourceOf({ 'cpu-usage': 12.5, 'cpu-core-usage': [25, 0], 'cpu-load': '2.00 1.00 0.50', 'cpu-count': 2 });
    expect(r.cpu).toEqual({ pct: 12.5, source: 'usage', loads: [2, 1, 0.5], count: 2, cores: [25, 0] });
    // Control: the load alone (an older box) is drawn as the load share, and says so.
    const old = resourceOf({ 'cpu-load': '1.00 1.00 1.00', 'cpu-count': 2 });
    expect(old.cpu?.source).toBe('load');
    expect(old.cpu?.pct).toBe(50);
  });
  it('keeps a real zero usage, and ignores usage outside 0 to 100 or a bad core list', () => {
    expect(resourceOf({ 'cpu-usage': 0, 'cpu-count': 1 }).cpu?.pct).toBe(0);
    expect(resourceOf({ 'cpu-usage': 140, 'cpu-count': 1 }).cpu).toBeUndefined();
    expect(resourceOf({ 'cpu-usage': -1, 'cpu-load': '1 1 1', 'cpu-count': 1 }).cpu?.source).toBe('load');
    expect(resourceOf({ 'cpu-usage': 5, 'cpu-core-usage': [5, 'x'], 'cpu-count': 2 }).cpu?.cores).toBeUndefined();
    expect(resourceOf({ 'cpu-usage': 5 }).cpu).toMatchObject({ pct: 5, loads: undefined });
  });
  it('draws a load above the processors as over 100 %, whole, and levels it', () => {
    expect(resourceOf({ 'cpu-load': '8.0 1 1', 'cpu-count': 4 }).cpu?.pct).toBe(200);
    expect(pctLevel(79.9)).toBe('ok');
    expect(pctLevel(80)).toBe('warning');
    expect(pctLevel(95)).toBe('error');
  });
});

describe('formatting', () => {
  it('writes uptime as its two largest units', () => {
    expect(formatUptime(40)).toBe('40s');
    expect(formatUptime(300)).toBe('5m');
    expect(formatUptime(3 * 3600 + 12 * 60 + 9)).toBe('3h 12m');
    expect(formatUptime(4 * 86400 + 2 * 3600 + 59)).toBe('4d 2h');
    expect(formatUptime(-3)).toBe('0s');
  });
  it('writes a percentage whole, and says below 1 when it is not zero', () => {
    expect(formatPct(0)).toBe('0');
    expect(formatPct(0.2)).toBe('<1');
    expect(formatPct(49.6)).toBe('50');
  });
});

const sensor = (o: Record<string, unknown>) => ({ type: 'temp', unit: 'C', judged: true, alarm: false, warn: 'none', crit: 'none', ...o });

describe('temperature', () => {
  it('shows the hottest sensor, and its limits from the sensor view', () => {
    const t = tempOf([sensor({ sensor: 'a', label: 'Package', value: '48', warn: '85 (driver)', crit: '100 (driver)' }), sensor({ sensor: 'b', label: 'Core 1', value: '61.5', warn: '85 (driver)', crit: '100 (driver)' })]);
    expect(t?.sensor).toBe('Core 1');
    expect(t?.value).toBe(61.5);
    expect(t?.level).toBe('ok');
    expect(t?.warn).toBe(85);
    expect(t?.crit).toBe(100);
    expect(t?.all.map((x) => x.sensor)).toEqual(['Core 1', 'Package']);
  });
  it('colours by the limits: at warn is a warning, at crit an error, and the worst sensor is the one shown', () => {
    expect(tempOf([sensor({ label: 'a', value: '85', warn: '85 (override)', crit: '95 (override)' })])?.level).toBe('warning');
    expect(tempOf([sensor({ label: 'a', value: '95', warn: '85 (override)', crit: '95 (override)' })])?.level).toBe('error');
    const t = tempOf([sensor({ label: 'cool', value: '40' }), sensor({ label: 'hot', value: '90', warn: '85 (driver)', crit: '100 (driver)' }), sensor({ label: 'warmer unlimited', value: '91' })]);
    expect(t?.sensor).toBe('hot');
    expect(t?.level).toBe('warning');
  });
  it('treats the driver\'s own alarm flag as a warning, and a sensor with no limits as no level', () => {
    expect(tempOf([sensor({ label: 'a', value: '50', alarm: true })])?.level).toBe('warning');
    expect(tempOf([sensor({ label: 'a', value: '50', judged: false })])?.level).toBe('none');
  });
  it('leaves out a socket with no probe (-70), a failed read, other types and other units; nothing left means nothing shown', () => {
    expect(tempOf([sensor({ label: 'it8786 temp3', value: '-70' })])).toBeUndefined();
    expect(tempOf([sensor({ label: 'x', value: '255' })])).toBeUndefined();
    expect(tempOf([sensor({ label: 'x', value: 'unreadable: no such device' })])).toBeUndefined();
    expect(tempOf([{ type: 'fan', unit: 'RPM', value: '0', label: 'fan1' }])).toBeUndefined();
    expect(tempOf([sensor({ label: 'x', value: '40', unit: 'V' })])).toBeUndefined();
    expect(tempOf([])).toBeUndefined();
    // The no-probe sensor does not hide a real one beside it, nor become the maximum.
    expect(tempOf([sensor({ label: 'it8786 temp3', value: '-70' }), sensor({ label: 'Package', value: '44' })])?.value).toBe(44);
  });
  it('reads a row whose values sit under status, and a limit as the view writes it', () => {
    expect(tempOf([{ status: sensor({ label: 'a', value: '30' }) }])?.value).toBe(30);
    expect(parseLimit('85 (driver)')).toBe(85);
    expect(parseLimit('72.5 (override)')).toBe(72.5);
    expect(parseLimit('none')).toBeUndefined();
    expect(parseLimit(undefined)).toBeUndefined();
  });
});

describe('WANs', () => {
  const zones = [
    { role: 'wan', interfaces: ['eth1', 'ppp0'] },
    { role: 'lan', interfaces: ['eth0'] },
    { interfaces: ['eth2'] },
  ];
  const rows = [
    { name: 'eth0', type: 'ethernet', running: true, 'rx-rate': 5, 'tx-rate': 5 },
    { name: 'eth1', type: 'ethernet', running: true, 'rx-rate': 12_000_000, 'tx-rate': 800_000 },
    { status: { name: 'ppp0', type: 'pppoe', running: false, 'rx-rate': 99, 'tx-rate': 99 } },
  ];
  it('takes the interfaces of the zones whose role is wan, with the kernel\'s running and rates', () => {
    const w = wansOf(zones, rows);
    expect(w.map((x) => [x.name, x.state])).toEqual([['eth1', 'up'], ['ppp0', 'down']]);
    expect(w[0].rx).toBe(12_000_000);
    expect(w[0].tx).toBe(800_000);
    // A down interface has no rate to show, whatever stale number its row carries.
    expect(w[1].rx).toBeUndefined();
  });
  it('says unknown, not down, for an interface the kernel view does not list, and a disabled one is down', () => {
    expect(wansOf([{ role: 'wan', interfaces: ['gone'] }], rows)[0].state).toBe('unknown');
    expect(wansOf([{ role: 'wan', interfaces: ['x'] }], [{ name: 'x', running: true, disabled: true }])[0].state).toBe('down');
  });
  it('has none when no zone is a wan, and lists an interface of two zones once', () => {
    expect(wansOf([{ role: 'lan', interfaces: ['eth0'] }], rows)).toEqual([]);
    expect(wansOf([{ role: 'wan', interfaces: ['eth1'] }, { role: 'wan', interfaces: ['eth1'] }], rows)).toHaveLength(1);
  });
});

describe('what fits', () => {
  const parts = [{ id: 'wan0', w: 100 }, { id: 'cpu', w: 60 }, { id: 'mem', w: 60 }, { id: 'vu', w: 150 }];
  it('keeps parts in order of importance until the room is spent, the rest going to the popover', () => {
    expect(fitParts(1000, parts)).toEqual({ shown: new Set(['wan0', 'cpu', 'mem', 'vu']), overflow: false });
    const r = fitParts(300, parts);
    expect([...r.shown]).toEqual(['wan0', 'cpu', 'mem']);
    expect(r.overflow).toBe(true);
  });
  it('makes room for the button itself, dropping the least important shown part', () => {
    const r = fitParts(225, parts);
    expect(r.overflow).toBe(true);
    expect([...r.shown]).toEqual(['wan0', 'cpu']);
    expect(MORE_W).toBeGreaterThan(0);
  });
  it('never lets a smaller part jump a larger one that did not fit', () => {
    expect([...fitParts(130, [{ id: 'a', w: 100 }, { id: 'b', w: 100 }, { id: 'c', w: 10 }]).shown]).toEqual([]);
  });
  it('shows nothing and only the button when there is no room, as on a phone', () => {
    const r = fitParts(0, parts);
    expect(r.shown.size).toBe(0);
    expect(r.overflow).toBe(true);
  });
});

describe('the feed\'s budget', () => {
  it('asks for one thing every 5 seconds, 12 reads a minute at most, and skips what the schema lacks', () => {
    expect(SLOT_MS).toBe(5000);
    expect((60_000 / SLOT_MS)).toBe(12);
    expect(CYCLE.length).toBe(6);
    expect(slotsFor({ iface: true, res: true, sensors: true })).toEqual([...CYCLE]);
    expect(slotsFor({ iface: false, res: true, sensors: false })).toEqual(['res', 'res']);
    expect(slotsFor({ iface: false, res: false, sensors: false })).toEqual([]);
  });
});

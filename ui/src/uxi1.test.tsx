// T-UI-31's offline part: an interface's Status tab is one tab with the graph on top and the fields in groups, the
// rate history is never a table of numbers, empty and zero values read in words, and a row of the all-interfaces
// list opens its type's own window. Each check has its control.
import { afterEach, describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { schemaStore } from './api/stores';
import { LiveRates } from './special/traffic/LiveRates';
import { StatusView } from './windows/StatusView';
import { openRowWindow } from './windows/open';
import { wm } from './wm/store';
import type { ObjectMeta, StatusMeta } from './schema/types';

const st = (name: string, kind: string, unit?: string): StatusMeta => ({ name, type: { kind, ...(unit ? { unit } : {}) }, help: name }) as StatusMeta;
const wg: StatusMeta[] = [
  st('public-key', 'string'),
  st('listen-port', 'gauge', 'count'),
  st('running', 'bool'),
  st('mtu', 'gauge', 'count'),
  st('fwmark', 'gauge', 'count'),
  st('peer-count', 'gauge', 'count'),
  st('rx-bytes', 'counter', 'bytes'),
  st('managed-by', 'string'),
  st('rx-rate', 'gauge', 'bit/s'),
  st('rx-error-rate', 'gauge', 'packet/s'),
  st('utilisation', 'string'),
  st('rx-error', 'counter', 'packets'),
  st('rate-history', 'json'),
];
const values = { 'public-key': 'AAAA', 'listen-port': 51820, running: true, mtu: 1420, fwmark: 0, 'peer-count': 2, 'rx-bytes': 1024, 'managed-by': '', 'rx-rate': 5, 'rx-error-rate': 0, utilisation: '', 'rx-error': 0, 'rate-history': Array.from({ length: 300 }, (_, i) => [i, i + 1]) };
const count = (h: string, s: string) => h.split(s).length - 1;

describe('the grouped status', () => {
  const html = renderToStaticMarkup(<StatusView status={wg} values={values} config={{ fwmark: 'none' }} fields={[{ name: 'fwmark', type: { kind: 'or' }, impact: 'live', help: '', default: 'none' } as never]} grouped />);
  it('has state, limits and counter groups, and no table of the rate history (control: the plain view of a number list)', () => {
    expect(count(html, 'data-testid="status-group"')).toBe(3);
    expect(html).not.toContain('rate-history');
    expect(html).not.toContain('<table');
    // Control: a status field that is not rate-history and holds a list of records does draw a table.
    const other = renderToStaticMarkup(<StatusView status={[st('history', 'json')]} values={{ history: [{ a: 1, b: 2 }, { a: 3, b: 4 }] }} />);
    expect(other).toContain('<table');
  });
  it('reads a zero mark as Off, with no second badge when the setting is none (control: a set mark that differs keeps its badge)', () => {
    expect(html).toContain('data-testid="status-off"');
    expect(html).not.toContain('status-differs');
    const set = renderToStaticMarkup(<StatusView status={[st('fwmark', 'gauge', 'count')]} values={{ fwmark: 0 }} config={{ fwmark: 5 }} fields={[{ name: 'fwmark', type: { kind: 'int' }, impact: 'live', help: '', default: 'none' } as never]} />);
    expect(set).toContain('status-differs');
  });
  it('says Not set for an empty value, and hides what the live panel shows (controls: a value is shown, the plain view lists the rate)', () => {
    expect(html).toContain('data-testid="status-not-set"');
    expect(html).not.toContain('data-name="utilisation"');
    expect(html).not.toContain('data-name="rx-rate"');
    expect(html).toContain('data-name="peer-count"');
    const plain = renderToStaticMarkup(<StatusView status={wg} values={values} />);
    expect(plain).toContain('data-name="rx-rate"');
  });
  it('hides a zero error counter and shows a non-zero one', () => {
    expect(html).not.toContain('data-name="rx-error"');
    const some = renderToStaticMarkup(<StatusView status={wg} values={{ ...values, 'rx-error': 3 }} grouped />);
    expect(some).toContain('data-name="rx-error"');
  });
});

describe('the error line', () => {
  it('folds to one line at zero and shows the numbers when a rate is non-zero', () => {
    const zero = renderToStaticMarkup(<LiveRates st={{ ...values }} />);
    expect(zero).toContain('data-testid="live-no-errors"');
    expect(zero).not.toContain('data-testid="live-errors"');
    const some = renderToStaticMarkup(<LiveRates st={{ ...values, 'rx-error-rate': 2, 'tx-drop-rate': 1 }} />);
    expect(some).toContain('data-testid="live-errors"');
    expect(some).not.toContain('data-testid="live-no-errors"');
  });
});

describe('a row of the all-interfaces list opens its type window', () => {
  const o = (path: string): ObjectMeta => ({ path, title: path, help: '', kind: 'collection', fields: [] }) as ObjectMeta;
  const opened: { path: string; row?: string }[] = [];
  const real = wm.open.bind(wm);
  afterEach(() => {
    wm.open = real;
    schemaStore.set({ byPath: new Map() });
  });
  const run = (row: Record<string, unknown>, sel: string) => {
    schemaStore.set({ byPath: new Map(['/interface', '/interface/wireguard', '/interface/vlan'].map((p) => [p, o(p)])) });
    wm.open = ((s: { path: string; row?: string }) => (opened.push({ path: s.path, row: s.row }), 1)) as never;
    opened.length = 0;
    openRowWindow('/interface', sel, row);
    return opened[0];
  };
  it('wireguard and vlan rows open their own windows under the row key, dummy and foreign rows the generic one (control: a plain list path is kept)', () => {
    expect(run({ name: 'wg0', type: 'wireguard', owner: 'static' }, 'wg0')).toEqual({ path: '/interface/wireguard', row: 'wg0' });
    expect(run({ name: 'vlan60', type: 'vlan' }, 'vlan60')).toEqual({ path: '/interface/vlan', row: 'vlan60' });
    // No window of its own for this type: the generic one.
    expect(run({ name: 'dummy0', type: 'dummy' }, 'dummy0')).toEqual({ path: '/interface', row: 'dummy0' });
    // One another owner holds has no row under its type.
    expect(run({ name: 'wg9', type: 'wireguard', owner: 'addon:x' }, 'wg9').path).toBe('/interface');
    schemaStore.set({ byPath: new Map() });
    opened.length = 0;
    openRowWindow('/firewall/zone', 'lan', { name: 'lan', type: 'vlan' });
    expect(opened[0]).toEqual({ path: '/firewall/zone', row: 'lan' });
  });
});

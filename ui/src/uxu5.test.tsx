import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { madeBy } from './windows/madeby';
import ResourceStatus, { loadsOf, poolOf, poolTone } from './statuspanels/ResourceStatus';
import { statusPanel } from './statuspanels/panels';
import { sensorOf } from './special/dash/sensor';
import { tempRows } from './topbar/model';
import type { StatusMeta } from './schema/types';

// Who made a row that is not in the configuration, in words (A-5160), and the resources window's
// status as cards (A-5163). Each check has a control that shows it can fail. The window that opens a row the
// configuration does not hold is checked in the browser tour (T-UI-36), where the page is.

const visible = (html: string) => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');

describe('who made a row (A-5160)', () => {
  it('words an addon, a client, a pool and the kernel', () => {
    expect(madeBy('addon:vpn-manager')).toBe('the vpn-manager addon');
    expect(madeBy('dhcp-client:wan0')).toBe('the DHCP client on wan0');
    expect(madeBy('ipv6-pool:isp')).toBe('the IPv6 pool isp');
    expect(madeBy('kernel')).toBe('the kernel');
  });
  it('leaves an owner nobody has words for as it is (control: not rewritten)', () => {
    expect(madeBy('something-new:x')).toBe('something-new:x');
    expect(madeBy('addon')).toBe('addon');
  });
});

const status: StatusMeta[] = [];
const sample = {
  uptime: 93784,
  version: '0.9.0-example',
  kernel: '6.18.2-0-lts',
  'cpu-count': 4,
  'cpu-usage': 2.2,
  'cpu-core-usage': [2.2, 2.2, 0.7, 2.9],
  'cpu-load': '0.12 0.08 0.05',
  'memory-total': 8589934592,
  'memory-free': 6442450944,
  storage: ['zroot: 118G, 118G free, ONLINE', 'tank: 1T, 10G free, DEGRADED'],
  temperatures: ['coretemp Core 0: 31.0 C', 'coretemp Core 1: 33.0 C'],
  'core-state': '',
};

describe('the resources status (A-5163)', () => {
  const html = renderToStaticMarkup(<ResourceStatus st={sample} status={status} />);
  const text = visible(html);

  it('is the panel of /system/resource', () => {
    expect(statusPanel('/system/resource')).toBeDefined();
    expect(statusPanel('/system/nothing')).toBeUndefined();
  });

  it('has a card for the overview, the processor, the memory, the storage and the temperatures', () => {
    for (const id of ['res-overview', 'res-processor', 'res-memory', 'res-storage', 'res-temps']) expect(html).toContain(`data-testid="${id}"`);
    expect(html).toContain('data-testid="res-cpu"');
    expect(html).toContain('data-testid="res-mem"');
  });

  it('has a bar for each processor, not a list of numbers in one line', () => {
    expect((html.match(/data-testid="res-core"/g) ?? []).length).toBe(4);
    expect(text).not.toContain('2.2 %, 2.2 %');
  });

  it('has a row for each sensor and each pool, not one long line', () => {
    expect((html.match(/data-testid="res-temp"/g) ?? []).length).toBe(2);
    expect((html.match(/data-testid="res-pool"/g) ?? []).length).toBe(2);
    expect(text).not.toContain('coretemp Core 0: 31.0 C, coretemp');
    expect(text).toContain('31.0 \u00b0C');
    expect(html).toContain('data-tone="ok"');
    expect(html).toContain('data-tone="warning"');
  });

  it('leaves out a field with nothing to say, and says a problem when there is one (control)', () => {
    expect(text).not.toContain('Not set');
    expect(html).not.toContain('res-problem');
    const bad = renderToStaticMarkup(<ResourceStatus st={{ ...sample, 'core-state': 'the firewall tables are missing' }} status={status} />);
    expect(bad).toContain('res-problem');
    expect(visible(bad)).toContain('the firewall tables are missing');
  });

  it('draws no memory card when the box does not say its memory (control: it does when it does)', () => {
    const none = renderToStaticMarkup(<ResourceStatus st={{ uptime: 5 }} status={status} />);
    expect(none).not.toContain('res-memory');
    expect(none).not.toContain('res-storage');
    expect(html).toContain('res-memory');
  });

  it('reads the words the box writes', () => {
    expect(poolOf('zroot: 118G, 118G free, ONLINE')).toEqual({ name: 'zroot', size: '118G', free: '118G', state: 'ONLINE' });
    expect(poolOf('garbage')).toBeNull();
    expect(poolTone('ONLINE')).toBe('ok');
    expect(poolTone('DEGRADED')).toBe('warning');
    expect(poolTone('FAULTED')).toBe('error');
    expect(loadsOf('0.12 0.08 0.05')).toEqual(['0.12', '0.08', '0.05']);
    expect(loadsOf('')).toEqual([]);
    expect(sensorOf('coretemp Core 0: 31.0 C')).toEqual({ name: 'coretemp Core 0', value: '31.0 \u00b0C' });
  });

  it('gives a sensor the level the top bar gives it, from the same limits', () => {
    const rows = [
      { id: 'a', status: { type: 'temp', unit: 'C', value: 90, label: 'hot', warn: '80', crit: '95' } },
      { id: 'b', status: { type: 'temp', unit: 'C', value: 96, label: 'worse', warn: '80', crit: '95' } },
      { id: 'c', status: { type: 'temp', unit: 'C', value: 30, label: 'cool', warn: '80', crit: '95' } },
    ];
    const lv = Object.fromEntries(tempRows(rows).map((x) => [x.sensor, x.level]));
    expect(lv).toEqual({ hot: 'warning', worse: 'error', cool: 'ok' });
  });
});

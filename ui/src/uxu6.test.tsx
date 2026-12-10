import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import IfaceStatus, { shownByCards } from './statuspanels/IfaceStatus';
import { cleanVersion, inUse, linkState, matching, mbpsOf, modeOf, pairOfSizes, queueRows, speedWords, sumOf } from './statuspanels/ifacefacts';
import type { StatusMeta } from './schema/types';

// An interface's Status tab as cards (A-5200). Each check has a control that shows it can fail.
// The window itself, with its graph, is checked in the browser tour (T-UI-37).

const visible = (html: string) => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');

describe('speeds and modes in words', () => {
  it('reads the box words for a speed, and refuses what is not one', () => {
    expect(mbpsOf('1000Mb/s')).toBe(1000);
    expect(mbpsOf('1Gbps')).toBe(1000);
    expect(mbpsOf('2500Mb/s')).toBe(2500);
    expect(mbpsOf('unknown')).toBeUndefined();
    expect(mbpsOf(undefined)).toBeUndefined();
    expect(speedWords(10)).toBe('10 Mb/s');
    expect(speedWords(1000)).toBe('1 Gb/s');
    expect(speedWords(2500)).toBe('2.5 Gb/s');
  });
  it('words a mode, and leaves a name it cannot read as it is', () => {
    expect(modeOf('100M-baseT-half').text).toBe('100 Mb/s half');
    expect(modeOf('1G-baseT-full').text).toBe('1 Gb/s full');
    expect(modeOf('10G-KR-full').text).toBe('10 Gb/s full KR');
    expect(modeOf('Autoneg').text).toBe('Autoneg');
  });
  it('finds the mode in use by speed and duplex (control: another speed, and half duplex, find another)', () => {
    const l = ['10M-baseT-full', '100M-baseT-half', '100M-baseT-full', '1G-baseT-full'];
    expect(l[inUse(l, 1000, true)]).toBe('1G-baseT-full');
    expect(l[inUse(l, 100, true)]).toBe('100M-baseT-full');
    expect(l[inUse(l, 100, false)]).toBe('100M-baseT-half');
    expect(inUse(l, 2500, true)).toBe(-1);
    expect(inUse(l, undefined, true)).toBe(-1);
  });
  it('words the state of the link', () => {
    expect(linkState('link-ok', 'yes').tone).toBe('ok');
    expect(linkState('no-link', 'no').tone).toBe('error');
    expect(linkState(undefined, 'yes').tone).toBe('ok');
    expect(linkState(undefined, undefined).tone).toBe('unknown');
  });
  it('takes the stray space out of a version, and only that', () => {
    expect(cleanVersion('0. 6-1')).toBe('0.6-1');
    expect(cleanVersion('  1.2   beta ')).toBe('1.2 beta');
    expect(cleanVersion('6.18.66-0-lts')).toBe('6.18.66-0-lts');
  });
  it('reads the ring sizes and the offload search', () => {
    expect(pairOfSizes('rx 256, tx 512')).toEqual({ rx: 256, tx: 512 });
    expect(pairOfSizes('nothing')).toBeUndefined();
    expect(matching(['rx-checksum', 'tx-vlan', 'gro'], 'VLAN')).toEqual(['tx-vlan']);
    expect(matching(['a', 'b'], '')).toEqual(['a', 'b']);
    expect(matching(['a', 'b'], 'zzz')).toEqual([]);
  });
});

describe('the queue counters as rows', () => {
  const lines = ['rx_queue_1_packets=20', 'rx_queue_0_packets=10', 'rx_queue_0_bytes=1000', 'rx_queue_0_drops=2', 'rx_queue_0_csum_err=1', 'rx_queue_1_bytes=2000', 'weird=5'];
  const { rows, rest } = queueRows(lines);
  it('makes a row for each queue, in order, with the driver names in the columns', () => {
    expect(rows.map((r) => r.queue)).toEqual([0, 1]);
    expect(rows[0]).toMatchObject({ packets: 10, bytes: 1000, drops: 2, errors: 1 });
    expect(rows[1].errors).toBeUndefined();
    expect(rest).toEqual(['weird=5']);
  });
  it('sums a column, and says nothing for a column no queue has (control)', () => {
    expect(sumOf(rows, 'packets')).toBe(30);
    expect(sumOf(rows, 'drops')).toBe(2);
    expect(sumOf([rows[1]], 'errors')).toBeUndefined();
  });
});

const status: StatusMeta[] = ['rx-byte', 'tx-byte', 'rx-packet', 'tx-packet', 'rx-error', 'tx-error', 'rx-drop', 'tx-drop', 'rx-fcs-error', 'running', 'status', 'rate', 'mtu', 'public-key'].map((name) => ({ name, type: { kind: 'string' }, help: '' }));
const q = (d: string) => [0, 1, 2, 3].flatMap((i) => [`${d}_queue_${i}_packets=${100 * (i + 1)}`, `${d}_queue_${i}_bytes=${4096 * (i + 1)}`]);
const base: Record<string, unknown> = {
  status: 'link-ok', running: 'yes', rate: '1000Mb/s', 'full-duplex': true, 'auto-negotiation': true, 'orig-mac-address': '02:00:5e:00:53:03',
  supported: ['100M-baseT-full', '1G-baseT-full'], advertising: ['100M-baseT-full', '1G-baseT-full'], 'link-partner-advertising': [],
  'rx-flow-control': 'on', 'tx-flow-control': 'off', driver: 'igb', 'driver-version': '6.18', 'firmware-version': '0. 6-1', 'bus-id': '0000:03:00.0',
  'active-offloads': ['rx-checksum', 'tx-vlan'], 'priv-flags': [], 'rx-queue-stats': q('rx'), 'tx-queue-stats': q('tx'),
  'ring-current': 'rx 256, tx 256', 'ring-max': 'rx 4096, tx 4096', 'channels-current': 2, 'channels-max': 2, 'fec-active': '', mdix: '', 'eee-active': false,
  'rx-byte': 2406000000, 'tx-byte': 1024, 'rx-packet': 1760626, 'tx-packet': 5, 'rx-error': 0, 'tx-error': 0, 'rx-drop': 0, 'tx-drop': 4, 'rx-fcs-error': 0, 'driver-unreported': [], 'driver-refuses': [],
};
const fields = [{ name: 'rx-flow-control', default: 'driver' }, { name: 'tx-flow-control', default: 'driver' }] as never;
const html = (st: Record<string, unknown>, config: Record<string, unknown> = {}) => renderToStaticMarkup(<IfaceStatus st={st} status={status} config={config} fields={fields} />);

describe('the port as cards', () => {
  const h = html(base);
  const text = visible(h);
  it('has a card for each part, and the link in one line', () => {
    for (const id of ['if-link', 'if-speeds', 'if-flow', 'if-counters', 'if-driver', 'if-ring', 'if-offloads', 'if-queues']) expect(h).toContain(`data-testid="${id}"`);
    expect(text).toContain('Up, 1 Gb/s, full duplex, auto-negotiated');
  });
  it('marks the negotiated mode, and says in words that the link partner said nothing', () => {
    expect(h).toMatch(/data-mode="1G-baseT-full" data-use="1"/);
    expect(h).not.toMatch(/data-mode="100M-baseT-full" data-use/);
    expect(text).toContain('Link partner: not reported');
  });
  it('words the flow control, with the driver explanation and no raw badge', () => {
    expect(h).toContain('data-testid="if-flow-driver"');
    expect(h).toContain('Set by the driver; not configured here.');
    expect(text).not.toContain('configured driver');
  });
  it('a configured value that differs is flagged (control), and a yes that matches an on is not', () => {
    expect(html(base, { 'rx-flow-control': 'no' })).toContain('data-testid="if-flow-differs"');
    expect(html(base, { 'rx-flow-control': 'yes', 'tx-flow-control': 'no' })).not.toContain('if-flow-differs');
    expect(html(base, { 'rx-flow-control': 'auto' })).not.toContain('if-flow-differs');
  });
  it('draws no flow control card when the port reports none, as empty text or not at all (control: one value draws it)', () => {
    expect(html({ ...base, 'rx-flow-control': '', 'tx-flow-control': '' })).not.toContain('data-testid="if-flow"');
    expect(html({ ...base, 'rx-flow-control': undefined, 'tx-flow-control': undefined })).not.toContain('data-testid="if-flow"');
    expect(html({ ...base, 'rx-flow-control': 'on', 'tx-flow-control': '' })).toContain('data-testid="if-flow"');
  });
  it('shows the firmware without the stray space, and no driver lists when they are empty', () => {
    expect(text).toContain('0.6-1');
    expect(h).not.toContain('if-unreported');
    expect(h).not.toContain('if-refuses');
    const h2 = html({ ...base, 'driver-unreported': ['ring-current, ring-max: not supported'], 'driver-refuses': ['mdix: invalid argument'] });
    expect(h2).toContain('data-testid="if-unreported"');
    expect(h2).toContain('data-testid="if-refuses"');
    expect(visible(h2)).toContain('This driver cannot report the following');
  });
  it('hides Not set, as FEC and MDI-X have nothing to say (control: a value shows)', () => {
    expect(text).not.toContain('Not set');
    expect(text).not.toContain('Error correction');
    expect(visible(html({ ...base, 'fec-active': 'rs' }))).toContain('Error correction (FEC)');
  });
  it('counts the active offloads, collapsed', () => {
    expect(text).toContain('2 active');
    expect(h).toMatch(/<details class="fw-ifs-offloads"[^>]*data-testid="if-offloads-details"/);
    expect(h).not.toMatch(/<details[^>]*open/);
  });
  it('has a row for each queue, packets in groups and bytes in units, and a total', () => {
    expect((h.match(/data-testid="if-queue"/g) ?? []).length).toBe(8);
    expect((h.match(/data-testid="if-queue-total"/g) ?? []).length).toBe(2);
    expect(text).toContain('4.00 KiB');
    expect(text).toContain('40.0 KiB');
  });
  it('shows rings and channels as sizes against the most', () => {
    expect(text).toContain('256 of 4,096 at most');
    expect(text).toContain('2 of 2 at most');
  });
  it('shows the counters in units and groups, and a problem in a warning, only when not zero', () => {
    expect(text).toContain('2.24 GiB');
    expect(text).toContain('1,760,626');
    expect(h).toContain('data-testid="if-problem" data-name="tx-drop"');
    expect(h).not.toContain('data-testid="if-problem" data-name="rx-drop"');
    expect(h).not.toContain('if-no-problems');
    const clean = html({ ...base, 'tx-drop': 0 });
    expect(clean).toContain('data-testid="if-no-problems"');
    expect(clean).not.toContain('data-testid="if-problem"');
  });
  it('names every field a card shows, so the list under it does not repeat them (control: others stay)', () => {
    const names = shownByCards(base);
    for (const n of ['rate', 'supported', 'driver', 'rx-queue-stats', 'rx-byte', 'link-downs'.replace('link-downs', 'status')]) expect(names.has(n)).toBe(true);
    expect(names.has('mtu')).toBe(false);
  });
});

describe('a tunnel gets what matches', () => {
  const st = { running: 'yes', mtu: 1420, 'public-key': 'AAAA', 'rx-byte': 123456, 'tx-byte': 654321, 'rx-packet': 1, 'tx-packet': 2, 'rx-error': 0, 'tx-error': 0, 'rx-drop': 0, 'tx-drop': 0, 'link-downs': 0 };
  const h = html(st);
  it('has the link and the counters, and no port card', () => {
    expect(h).toContain('data-testid="if-link"');
    expect(h).toContain('data-testid="if-counters"');
    expect(h).toContain('data-testid="if-no-problems"');
    for (const id of ['if-speeds', 'if-flow', 'if-driver', 'if-offloads', 'if-queues', 'if-ring']) expect(h).not.toContain(`data-testid="${id}"`);
  });
  it('leaves the fields the cards do not show in the list (public-key, mtu), not the ones they do', () => {
    expect(h).toContain('data-name="public-key"');
    expect(h).toContain('data-name="mtu"');
    expect(h).not.toContain('data-name="rx-byte"');
  });
});

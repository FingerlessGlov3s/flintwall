import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { firstSentence, shortHelp } from './schema/form';
import type { ActionMeta, ObjectMeta } from './schema/types';
import { ActionPanel } from './windows/Actions';
import { FormView, SHOW_ADVANCED } from './windows/Form';
import { ToolResult } from './windows/ToolResult';
import { TOOL_SIZE, WindowManager } from './wm/store';
import { flushPending, saveLayoutSoon } from './api/stores';
import { errorWord, pingAnswer, pingSoFar, readIntervals, readPing, readTrace, traceAnswer } from './windows/toolparse';

// A-4853 to A-4856: one Show advanced switch a form, in one place; a chevron on every section; an
// action's form inside its window, compact, with its advanced arguments folded; the tools' results as tables and
// cards. Each check has its control.

const rule: ObjectMeta = {
  path: '/firewall/rule',
  title: 'Firewall rules',
  help: '',
  kind: 'ordered',
  groups: ['General', 'Logging', 'Match'],
  collapsed: [{ group: 'Logging' }],
  fields: [
    { name: 'from', type: { kind: 'string' }, required: true, impact: 'live', help: 'h', group: 'General' },
    { name: 'action', type: { kind: 'enum', values: ['accept', 'drop'] }, impact: 'live', help: 'h', group: 'General' },
    { name: 'quota', type: { kind: 'string' }, impact: 'live', help: 'h', group: 'General', advanced: true },
    { name: 'log', type: { kind: 'bool' }, default: false, impact: 'live', help: 'h', group: 'Logging' },
    { name: 'log-level', type: { kind: 'string' }, impact: 'live', help: 'h', group: 'Logging', advanced: true },
    { name: 'src-address', type: { kind: 'string' }, impact: 'live', help: 'h', group: 'Match' },
    { name: 'ttl', type: { kind: 'string' }, impact: 'live', help: 'h', group: 'Match', advanced: true },
    { name: 'nth', type: { kind: 'string' }, impact: 'live', help: 'h', group: 'Match', advanced: true },
  ],
};

const form = (advanced: Record<string, boolean>, values: Record<string, unknown> = {}) =>
  renderToStaticMarkup(<FormView o={rule} winId="t" stored={values} edited={{}} onEdit={() => {}} isNew={false} stateOf={() => ({})} advanced={advanced} onAdvanced={() => {}} />);

const count = (h: string, s: string) => h.split(s).length - 1;

describe('one Show advanced switch, one collapse pattern', () => {
  it('has one switch for the whole form, first in the form, with the total, in both states', () => {
    for (const on of [false, true]) {
      const h = form({ [SHOW_ADVANCED]: on });
      expect(count(h, 'data-testid="show-advanced"')).toBe(1);
      // In the form's bar, before any section: its place does not depend on its state.
      expect(h.indexOf('data-testid="form-bar"')).toBeLessThan(h.indexOf('data-testid="section"'));
      expect(h.indexOf('data-testid="show-advanced"')).toBeLessThan(h.indexOf('data-testid="section"'));
      // The total: quota, log-level, ttl and nth.
      expect(h).toContain('Show advanced (4)');
    }
  });
  it('reveals every section\'s advanced fields at once', () => {
    const off = form({ 'open:Logging': true });
    const on = form({ 'open:Logging': true, [SHOW_ADVANCED]: true });
    for (const f of ['quota', 'log-level', 'ttl', 'nth']) {
      expect(off).not.toContain(`data-field="${f}"`);
      expect(on).toContain(`data-field="${f}"`);
    }
    // The control: a common field is drawn either way.
    expect(off).toContain('data-field="src-address"');
  });
  it('gives every section the same chevron toggle left of its name, and no text button', () => {
    const h = form({ [SHOW_ADVANCED]: true });
    expect(count(h, 'data-testid="section-toggle"')).toBe(count(h, 'data-testid="section"'));
    expect(count(h, 'class="anticon anticon-right fw-chevron"')).toBe(3);
    expect(h).not.toMatch(/>(Show|Hide) Logging</);
    // The chevron is inside the toggle, before the name.
    const head = h.slice(h.indexOf('data-group="Logging"'));
    expect(head.indexOf('fw-chevron')).toBeLessThan(head.indexOf('>Logging<'));
  });
  it('folds a collapsed section to its chevron and one line, and keeps the switch where it was', () => {
    const closed = form({});
    expect(closed).toMatch(/data-group="Logging" data-open="no"/);
    expect(closed).toContain('all at their defaults');
    expect(closed).toMatch(/aria-expanded="false"/);
    const open = form({ 'open:Logging': true });
    expect(open).toMatch(/data-group="Logging" data-open="yes"/);
    expect(open.indexOf('data-testid="show-advanced"')).toBe(closed.indexOf('data-testid="show-advanced"'));
  });
  it('shows an advanced field that holds a value with the switch off, so nothing stored is hidden', () => {
    expect(form({}, { ttl: '5' })).toContain('data-field="ttl"');
    expect(form({}, { ttl: '5' })).toContain('Show advanced (3)');
  });
  it('hides a section whose fields are all advanced until the switch is on (the control: one with a common field stays)', () => {
    const o: ObjectMeta = { ...rule, fields: [...rule.fields!, { name: 'zz', type: { kind: 'string' }, impact: 'live', help: 'h', group: 'Timers', advanced: true }] };
    const h = (on: boolean) => renderToStaticMarkup(<FormView o={o} winId="t" stored={{}} edited={{}} onEdit={() => {}} isNew={false} stateOf={() => ({})} advanced={{ [SHOW_ADVANCED]: on }} onAdvanced={() => {}} />);
    expect(h(false)).not.toContain('data-group="Timers"');
    expect(h(true)).toContain('data-group="Timers"');
    expect(h(false)).toContain('data-group="Match"');
  });
});

describe('a short line under each argument', () => {
  it('takes the first sentence, not one inside a number or brackets', () => {
    expect(firstSentence('How many probes to send. 4 if unset, and 0 for until stopped.')).toBe('How many probes to send.');
    expect(firstSentence('Between probes (2.5 ms is fine. Really) and more. Next.')).toBe('Between probes (2.5 ms is fine. Really) and more.');
    expect(firstSentence('An address or a name.')).toBe('An address or a name.');
    expect(firstSentence('No full stop')).toBe('No full stop');
    expect(firstSentence('Data bytes. 56 if unset.')).toBe('Data bytes.');
  });
  it('shortens a long first sentence to the words before its colon, and keeps a short one whole (the control)', () => {
    expect(shortHelp("The source address: one of the box's own addresses, an interface (its address is used), or <interface>@<pool> for an address from a pool on that interface.")).toBe('The source address.');
    expect(shortHelp("Set the don't-fragment bit, and report the MTU a router names.")).toBe("Set the don't-fragment bit, and report the MTU a router names.");
    // Long, with no colon early on: the sentence is kept as it is.
    const long = 'A sentence of many words that goes on well beyond eighty characters without a single colon anywhere in it.';
    expect(shortHelp(long)).toBe(long);
  });
});

const ping: ObjectMeta = {
  path: '/tool/ping',
  title: 'Ping',
  help: 'Sends ICMP echo.',
  kind: 'singleton',
  fields: [],
  actions: [],
};
const run: ActionMeta = {
  name: 'run',
  scope: 'object',
  run: 'stream',
  cancel: true,
  help: 'Sends the probes and returns the lines and the summary.',
  args: [
    { name: 'address', type: { kind: 'host' }, required: true, impact: 'live', help: 'An address or a name.' },
    { name: 'count', type: { kind: 'int' }, impact: 'live', help: 'How many probes to send. 4 if unset, and 0 for until stopped, which needs a caller watching.' },
    { name: 'interval', type: { kind: 'duration' }, impact: 'live', help: 'Between probes. 1s if unset.', advanced: true },
    { name: 'size', type: { kind: 'int' }, impact: 'live', help: 'Data bytes. 56 if unset.', advanced: true },
    { name: 'do-not-fragment', type: { kind: 'bool' }, impact: 'live', help: "Set the don't-fragment bit." },
    { name: 'src-address', type: { kind: 'string' }, impact: 'live', help: 'The source address.' },
    { name: 'interface', type: { kind: 'string' }, impact: 'live', help: 'Send out of this interface.' },
    { name: 'use-dns', type: { kind: 'bool' }, impact: 'live', help: 'Show names.' },
    { name: 'ttl', type: { kind: 'int' }, impact: 'live', help: 'The TTL. 64 if unset.', advanced: true },
  ],
};
const restart: ActionMeta = { name: 'restart', scope: 'object', impact: 'disrupts', help: 'Restarts it.' };

/** Whether markup holds a dialog: what the tour also looks for while it runs every action. */
const dialog = (h: string) => /role="dialog"|ant-modal/.test(h);

describe('an action runs inside its window', () => {
  const panel = (a: ActionMeta, extra: Record<string, unknown> = {}) => renderToStaticMarkup(<ActionPanel o={ping} a={a} winId={1} primary {...extra} />);
  it('draws the run as a panel, not a dialog (the control: a planted dialog is found)', () => {
    const h = panel(run);
    expect(h).toContain('data-testid="action-panel"');
    expect(h).toContain('data-testid="action-run"');
    expect(dialog(h)).toBe(false);
    expect(dialog('<div class="ant-modal-wrap"><div role="dialog"></div></div>')).toBe(true);
  });
  it("shows ping's common arguments and folds the rest, with the one switch counting them", () => {
    const h = panel(run);
    for (const f of ['address', 'count', 'do-not-fragment', 'src-address', 'interface', 'use-dns']) expect(h).toContain(`data-field="${f}"`);
    for (const f of ['interval', 'size', 'ttl']) expect(h).not.toContain(`data-field="${f}"`);
    expect(count(h, 'data-testid="show-advanced"')).toBe(1);
    expect(h).toContain('Show advanced (3)');
  });
  it('writes one short line under each argument, and the rest behind its help (the control: a one-sentence help has no help button)', () => {
    const h = panel(run);
    const block = h.slice(h.indexOf('data-field="count"'), h.indexOf('data-field="do-not-fragment"'));
    expect(block).toContain('How many probes to send.</div>');
    expect(block).not.toContain('which needs a caller watching');
    expect(block).toContain('data-testid="field-help-more"');
    const addr = h.slice(h.indexOf('data-field="address"'), h.indexOf('data-field="count"'));
    expect(addr).not.toContain('data-testid="field-help-more"');
  });
  it('keeps arguments filled in by whoever opened the window, an advanced one drawn as it holds a value', () => {
    const h = panel(run, { initial: { address: '2001:db8::1', size: 1400 } });
    expect(h).toContain('value="2001:db8::1"');
    expect(h).toContain('data-field="size"');
  });
  it('asks for a disruptive action inside the panel, never in a dialog', () => {
    const h = renderToStaticMarkup(<ActionPanel o={ping} a={restart} winId={1} onClose={() => {}} />);
    expect(dialog(h)).toBe(false);
    expect(h).toContain('data-testid="action-run"');
  });
});

describe("a tool's result, read as it comes", () => {
  const v4 = [
    'PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.',
    '64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.188 ms',
    'no answer yet for icmp_seq=2',
    '64 bytes from 192.0.2.1: icmp_seq=3 ttl=64 time=0.216 ms',
    '64 bytes from 192.0.2.1: icmp_seq=3 ttl=64 time=0.220 ms (DUP!)',
    'From 198.51.100.1 icmp_seq=4 Destination Host Unreachable',
    '--- 192.0.2.1 ping statistics ---',
    '4 packets transmitted, 2 received, +1 duplicates, 50% packet loss, time 3004ms',
    'rtt min/avg/max/mdev = 0.188/0.202/0.216/0.014 ms',
  ];
  it('reads IPv4 replies, a timeout, a duplicate, an error and the totals', () => {
    const r = readPing(v4);
    expect(r.rows.map((x) => x.status)).toEqual(['ok', 'timeout', 'ok', 'duplicate', 'host-unreachable']);
    expect(r.rows[0]).toMatchObject({ seq: 1, host: '192.0.2.1', ttl: 64, time: 0.188 });
    expect(r.rows[4]).toMatchObject({ seq: 4, host: '198.51.100.1' });
    expect(r.sum).toEqual({ sent: 4, received: 2, loss: '50', min: '0.188', avg: '0.202', max: '0.216' });
  });
  it("reads iputils 20250605's own output on a lab VM, both families and a run with no answer (addresses swapped for documentation ones)", () => {
    const v4real = ['PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.', '64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.011 ms', '64 bytes from 192.0.2.1: icmp_seq=2 ttl=64 time=0.016 ms', '64 bytes from 192.0.2.1: icmp_seq=3 ttl=64 time=0.013 ms', '', '--- 192.0.2.1 ping statistics ---', '3 packets transmitted, 3 received, 0% packet loss, time 413ms', 'rtt min/avg/max/mdev = 0.011/0.013/0.016/0.002 ms'];
    const v6real = ['PING 2001:db8::1 (2001:db8::1) 56 data bytes', '64 bytes from 2001:db8::1: icmp_seq=1 ttl=64 time=0.011 ms', '64 bytes from 2001:db8::1: icmp_seq=2 ttl=64 time=0.011 ms', '64 bytes from 2001:db8::1: icmp_seq=3 ttl=64 time=0.011 ms', '', '--- 2001:db8::1 ping statistics ---', '3 packets transmitted, 3 received, 0% packet loss, time 415ms', 'rtt min/avg/max/mdev = 0.011/0.011/0.011/0.000 ms'];
    const lost = ['ping: Warning: source address might be selected on device other than: lo', 'PING 192.0.2.77 (192.0.2.77) from 192.0.2.10 lo: 56(84) bytes of data.', 'no answer yet for icmp_seq=1', '', '--- 192.0.2.77 ping statistics ---', '2 packets transmitted, 0 received, 100% packet loss, time 207ms'];
    for (const [lines, host] of [[v4real, '192.0.2.1'], [v6real, '2001:db8::1']] as const) {
      const r = readPing([...lines]);
      expect(r.rows.map((x) => [x.seq, x.host, x.status])).toEqual([[1, host, 'ok'], [2, host, 'ok'], [3, host, 'ok']]);
      expect(r.sum.sent).toBe(3);
      expect(r.sum.loss).toBe('0');
      expect(r.other).toEqual([]);
    }
    const l = readPing(lost);
    expect(l.rows).toEqual([{ seq: 1, status: 'timeout' }]);
    expect(l.sum).toMatchObject({ sent: 2, received: 0, loss: '100' });
    // The warning is kept, as a message, not dropped (the control: it is the one line not read as a row).
    expect(l.other).toEqual(['ping: Warning: source address might be selected on device other than: lo']);
  });
  it('reads IPv6 replies, a name with its address, and a too-big error', () => {
    const r = readPing([
      'PING 2001:db8::1 (2001:db8::1) 56 data bytes',
      '64 bytes from host.example (2001:db8::1): icmp_seq=1 ttl=63 time=1.05 ms',
      'From 2001:db8::ff icmp_seq=2 Packet too big: mtu=1280',
    ]);
    expect(r.rows[0]).toMatchObject({ seq: 1, host: '2001:db8::1', name: 'host.example', ttl: 63, time: 1.05, status: 'ok' });
    expect(r.rows[1]).toMatchObject({ seq: 2, host: '2001:db8::ff', status: 'packet-too-big' });
  });
  it('words an error as the core does (the control: a word it does not know is kept, joined)', () => {
    expect(errorWord('Destination Host Unreachable')).toBe('host-unreachable');
    expect(errorWord('Time to live exceeded')).toBe('ttl-exceeded');
    expect(errorWord('Frag needed and DF set (mtu = 1400)')).toBe('fragmentation-needed');
    expect(errorWord('Something odd: here')).toBe('something-odd-here');
  });
  it('works out the totals so far until ping prints its own, then takes them', () => {
    const r = readPing(v4.slice(0, 4));
    expect(pingSoFar(r.rows, r.sum)).toMatchObject({ sent: 3, received: 2, loss: '33.3', min: '0.188', max: '0.216' });
    expect(pingSoFar(r.rows, { sent: 9 })).toEqual({ sent: 9 });
  });
  it("takes a finished run's rows and totals over what was read", () => {
    const a = pingAnswer({ lines: [{ seq: 1, host: '2001:db8::1', ttl: 64, time: 0.5, status: 'ok' }, { 'error-from': '2001:db8::ff', 'error-type': 'packet-too-big', status: 'packet-too-big', mtu: 1280 }], sent: 2, received: 1, 'packet-loss': '50', 'min-rtt': '0.5', 'avg-rtt': '0.5', 'max-rtt': '0.5' });
    expect(a.rows[1]).toMatchObject({ host: '2001:db8::ff', status: 'packet-too-big', mtu: 1280 });
    expect(a.sum).toMatchObject({ sent: 2, received: 1, loss: '50' });
  });
  it('draws ping as cards and a table, a row a reply, live and final', () => {
    const live = renderToStaticMarkup(<ToolResult path="/tool/ping" lines={v4.slice(0, 4)} out={null} running />);
    expect(count(live, 'data-testid="ping-row"')).toBe(3);
    expect(live).toContain('data-testid="ping-sent" data-value="3"');
    expect(live).toContain('data-state="running"');
    const done = renderToStaticMarkup(<ToolResult path="/tool/ping" lines={v4} out={{ lines: [{ seq: 1, host: '192.0.2.1', status: 'ok', time: 0.1 }], sent: 1, received: 1, 'packet-loss': '0', command: 'ping -c 1 192.0.2.1' }} running={false} />);
    expect(count(done, 'data-testid="ping-row"')).toBe(1);
    expect(done).toContain('data-testid="ping-loss" data-value="0"');
    expect(done).toContain('data-testid="tool-command"');
    // The lines as they came stay one click away.
    expect(done).toContain('data-testid="tool-raw"');
  });
  it("reads a traceroute's hops, IPv4 and IPv6, a refusal and a hop with no answer", () => {
    const hops = readTrace([' 1   192.0.2.1  0.512 ms  0.488 ms  0.501 ms', ' 2  * * *', ' 3   2001:db8::1  4.100 ms  198.51.100.9  4.200 ms !H', ' 4  error: no route']);
    expect(hops.map((h) => h.status)).toEqual(['answered', 'timeout', '!H', 'error']);
    expect(hops[0]).toMatchObject({ hop: 1, addresses: ['192.0.2.1'], times: [0.512, 0.488, 0.501] });
    expect(hops[2].addresses).toEqual(['2001:db8::1', '198.51.100.9']);
    expect(hops[3].error).toBe('no route');
  });
  it("reads traceroute's repeating table, the latest round for each hop", () => {
    const hops = readTrace([' 1  192.0.2.1                                 loss   0.0%  sent 3  last 0.500  avg 0.400  best 0.300  worst 0.500  std-dev 0.100', ' 1  192.0.2.1                                 loss  25.0%  sent 4  last 0.600  avg 0.450  best 0.300  worst 0.600  std-dev 0.120', ' 2  ???                                       loss 100.0%  sent 4']);
    expect(hops).toHaveLength(2);
    expect(hops[0]).toMatchObject({ loss: '25.0', sent: 4, avg: 0.45 });
    expect(hops[1]).toMatchObject({ addresses: [], status: 'timeout', loss: '100.0' });
  });
  it("gathers a finished traceroute's probes by hop", () => {
    const hops = traceAnswer({ lines: [{ hop: 1, address: '192.0.2.1', time: 0.5, status: 'timeout' }, { hop: 1, status: 'timeout' }, { hop: 2, address: '2001:db8::2', time: 1, status: 'reached' }] });
    expect(hops[0]).toMatchObject({ hop: 1, addresses: ['192.0.2.1'], times: [0.5, null], status: 'answered' });
    expect(hops[1].status).toBe('reached');
    const h = renderToStaticMarkup(<ToolResult path="/tool/traceroute" lines={[]} out={{ lines: [{ hop: 1, address: '192.0.2.1', time: 0.5, status: 'reached' }], reached: true }} running={false} />);
    expect(count(h, 'data-testid="trace-hop"')).toBe(1);
    expect(h).toContain('data-testid="trace-reached"');
  });
  it("reads the bandwidth test's seconds", () => {
    const iv = readIntervals(['  0.00-1.00   sec  11.2 MBytes  94.1 Mbits/sec  3 retr', '  1.00-2.00   sec  11.3 MBytes  94.8 Mbits/sec  2/900 lost  RX', 'connected 192.0.2.2 port 40000 to 192.0.2.1 port 5201']);
    expect(iv).toHaveLength(2);
    expect(iv[0]).toMatchObject({ start: 0, end: 1, rate: '94.1 Mbits/sec', retr: 3 });
    expect(iv[1]).toMatchObject({ lost: '2/900', dir: 'RX' });
  });
});

describe("a tool's window size", () => {
  it('opens a tool taller than other object windows, and at a size the user gave it once there is one (the control)', () => {
    const wm = new WindowManager();
    expect(wm.baseSizeFor({ kind: 'object', path: '/tool/ping', row: '' })).toEqual(TOOL_SIZE);
    expect(wm.baseSizeFor({ kind: 'object', path: '/firewall/rule' })).toEqual([560, 520]);
    expect(wm.sizeFor({ kind: 'object', path: '/tool/ping', row: '' })[1]).toBeGreaterThan(wm.sizeFor({ kind: 'object', path: '/firewall/rule' })[1]);
    wm.setSizes(['object:/tool/ping=600x500']);
    expect(wm.sizeFor({ kind: 'object', path: '/tool/ping', row: '' })).toEqual([600, 500]);
  });
});

describe('what waits to be saved goes with the page', () => {
  it('sends a layout saved a moment before the page goes, once (the control: nothing waiting sends nothing)', () => {
    const sent: Record<string, unknown>[] = [];
    expect(flushPending((b) => sent.push(b))).toBe(false);
    saveLayoutSoon({ version: 1, windows: [] }, 60_000);
    expect(flushPending((b) => sent.push(b))).toBe(true);
    expect(sent).toEqual([{ layout: JSON.stringify({ version: 1, windows: [] }) }]);
    expect(flushPending((b) => sent.push(b))).toBe(false);
  });
});

// T-UI-25's offline part (A-4910 to A-4919): the run panel's state machine, when Enter runs a tool, the live reading
// of a continuous run with its bounds, and the traceroute's probe columns and names. Each deny has its control.
import { stripOf } from './windows/actionlayout';
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { ActionPanel, ActionStrip } from './windows/Actions';
import { ToolResult } from './windows/ToolResult';
import { MAX_LINES, MAX_ROWS, enterRuns, feed, keptLines, newLive, nextRun, pingTotals, runControl, runName, traceHops, type EnterKey, type RunState } from './windows/runlive';
import type { ActionMeta, ObjectMeta } from './schema/types';

const count = (h: string, s: string) => h.split(s).length - 1;

describe('the run panel: Run, Stop, done', () => {
  it('goes Run -> Stop -> done, and Run is refused while a run goes (the control: Run again after the end)', () => {
    let s: RunState = 'idle';
    expect(runControl(s, true)).toBe('run');
    s = nextRun(s, 'run');
    expect(s).toBe('running');
    expect(runControl(s, true)).toBe('stop');
    expect(nextRun(s, 'run')).toBe('running');
    s = nextRun(s, 'stop');
    expect(s).toBe('stopping');
    expect(runControl(s, true)).toBe('stop');
    expect(nextRun(s, 'run')).toBe('stopping');
    s = nextRun(s, 'end');
    expect(s).toBe('done');
    expect(runControl(s, true)).toBe('again');
    expect(nextRun(s, 'run')).toBe('running');
  });
  it('has no Stop when nothing runs, and none for a run that cannot be stopped (the control: one that can)', () => {
    expect(nextRun('idle', 'stop')).toBe('idle');
    expect(nextRun('done', 'stop')).toBe('done');
    expect(runControl('running', false)).toBe('busy');
    expect(runControl('running', true)).toBe('stop');
  });
  it("draws Run and no Stop before a run, and no tool-wide stop in a tool's strip (the control: another action is drawn)", () => {
    const ping: ObjectMeta = { path: '/tool/ping', title: 'Ping', help: '', kind: 'singleton', fields: [] };
    const run: ActionMeta = { name: 'run', scope: 'object', run: 'stream', help: 'Sends the probes.', args: [{ name: 'address', type: { kind: 'string' }, impact: 'live', help: 'An address.', required: true }] };
    const stop: ActionMeta = { name: 'stop', scope: 'object', impact: 'disrupts', help: 'Stops the runs.' };
    const other: ActionMeta = { name: 'list', scope: 'object', help: 'Lists.' };
    const h = renderToStaticMarkup(<ActionPanel o={ping} a={run} winId={1} primary />);
    expect(count(h, 'data-testid="action-run"')).toBe(1);
    expect(h).not.toContain('data-testid="action-stop"');
    expect(h).not.toContain('data-testid="action-cancel"');
    const strip = renderToStaticMarkup(<ActionStrip o={{ ...ping, actions: [run, stop, other] }} where="object" onRun={() => {}} except={['run', 'stop']} />);
    expect(strip).not.toContain('data-action="stop"');
    expect(strip).toContain('data-action="list"');
    // The control: not skipped, stop is offered (in the More menu, which is drawn when open).
    expect(stripOf([stop, other]).menu.map((a) => a.name)).toContain('stop');
  });
  it('names each run with 128 random bits, never twice the same', () => {
    const a = runName();
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(runName()).not.toBe(a);
  });
});

describe('Enter runs the tool', () => {
  const input = (over: Partial<EnterKey['target']> & { inside?: string } = {}): EnterKey['target'] => ({
    tagName: 'INPUT',
    type: 'text',
    getAttribute: () => null,
    closest: (sel: string) => (over.inside && sel.split(',').some((x) => x.trim() === over.inside) ? {} : null),
    ...over,
  });
  it('in a single-line field, when nothing runs (the control for every case below)', () => {
    expect(enterRuns({ key: 'Enter', target: input() }, false)).toBe(true);
    expect(enterRuns({ key: 'Enter', target: input({ type: 'number' }) }, false)).toBe(true);
  });
  it('never while a run goes', () => expect(enterRuns({ key: 'Enter', target: input() }, true)).toBe(false));
  it('not for Tab, Shift-Enter or another key', () => {
    expect(enterRuns({ key: 'Tab', target: input() }, false)).toBe(false);
    expect(enterRuns({ key: 'Enter', shiftKey: true, target: input() }, false)).toBe(false);
    expect(enterRuns({ key: 'a', target: input() }, false)).toBe(false);
  });
  it('not in a text area, a list field, a dropdown, a switch or while composing', () => {
    expect(enterRuns({ key: 'Enter', target: { tagName: 'TEXTAREA' } }, false)).toBe(false);
    expect(enterRuns({ key: 'Enter', target: input({ inside: '.fw-tags' }) }, false)).toBe(false);
    expect(enterRuns({ key: 'Enter', target: input({ inside: '.ant-select' }) }, false)).toBe(false);
    expect(enterRuns({ key: 'Enter', target: input({ getAttribute: (n: string) => (n === 'aria-expanded' ? 'true' : null) }) }, false)).toBe(false);
    expect(enterRuns({ key: 'Enter', target: { tagName: 'BUTTON' } }, false)).toBe(false);
    expect(enterRuns({ key: 'Enter', target: input({ type: 'checkbox' }) }, false)).toBe(false);
    expect(enterRuns({ key: 'Enter', isComposing: true, target: input() }, false)).toBe(false);
    expect(enterRuns({ key: 'Enter', defaultPrevented: true, target: input() }, false)).toBe(false);
  });
});

describe('a continuous ping, read as it comes, bounded', () => {
  const reply = (seq: number, host: string, ms: number) => `64 bytes from ${host}: icmp_seq=${seq} ttl=64 time=${ms.toFixed(3)} ms`;
  for (const host of ['192.0.2.1', '2001:db8::1']) {
    it(`counts the totals for the whole run and keeps the newest ${MAX_ROWS} rows (${host})`, () => {
      const l = newLive();
      const n = MAX_ROWS + 500;
      for (let s = 1; s <= n; s++) feed(l, '/tool/ping', { text: s % 10 === 0 ? `no answer yet for icmp_seq=${s}` : reply(s, host, s === 7 ? 0.1 : s === 9 ? 9.9 : 1) });
      const tot = pingTotals(l);
      expect(tot.sent).toBe(n);
      expect(tot.received).toBe(n - n / 10);
      expect(tot.loss).toBe('10');
      expect(tot.min).toBe('0.100');
      expect(tot.max).toBe('9.900');
      expect(l.rows).toHaveLength(MAX_ROWS);
      expect(l.rowsDropped).toBe(500);
      expect(l.rows[l.rows.length - 1].seq).toBe(n);
      const h = renderToStaticMarkup(<ToolResult path="/tool/ping" live={l} out={null} running />);
      expect(count(h, 'data-testid="ping-row"')).toBe(MAX_ROWS);
      expect(h).toContain('data-testid="tool-rows-kept"');
      expect(h).toContain(`data-testid="ping-sent" data-value="${n}"`);
    });
  }
  it('counts a late reply once, a duplicate not at all, and an error as sent (the control: an ordinary reply)', () => {
    const l = newLive();
    for (const text of ['no answer yet for icmp_seq=1', reply(1, '192.0.2.1', 2), reply(2, '192.0.2.1', 1), '64 bytes from 192.0.2.1: icmp_seq=2 ttl=64 time=1.100 ms (DUP!)', 'From 198.51.100.1 icmp_seq=3 Destination Host Unreachable']) feed(l, '/tool/ping', { text });
    expect(pingTotals(l)).toMatchObject({ sent: 3, received: 2 });
    expect(l.count.duplicates).toBe(1);
  });
  it("takes ping's own summary over the counts once it prints it", () => {
    const l = newLive();
    feed(l, '/tool/ping', { text: reply(1, '192.0.2.1', 1) });
    feed(l, '/tool/ping', { text: '3 packets transmitted, 1 received, 66.6667% packet loss, time 2003ms' });
    expect(pingTotals(l)).toMatchObject({ sent: 3, received: 1, loss: '66.6667' });
  });
  it(`keeps the newest ${MAX_LINES} lines as they came, and says how many went (the control: a short run keeps all)`, () => {
    const l = newLive();
    for (let i = 0; i < MAX_LINES * 2; i++) feed(l, '/tool/bandwidth-test', { text: `line ${i}` });
    const kept = keptLines(l);
    expect(kept).toHaveLength(MAX_LINES);
    expect(kept[kept.length - 1]).toBe(`line ${MAX_LINES * 2 - 1}`);
    expect(l.lines.length).toBeLessThanOrEqual(MAX_LINES * 1.2);
    const s = newLive();
    feed(s, '/tool/ping', { text: 'a' });
    expect(keptLines(s)).toEqual(['a']);
  });
});

describe("traceroute's table", () => {
  it('has a column a probe with ms in the header, a lost probe as a dash with the word, both families', () => {
    const l = newLive();
    for (const text of [' 1   192.0.2.1  0.512 ms  0.488 ms  0.501 ms', ' 2   2001:db8::2  1.000 ms *  1.250 ms', ' 3  * * *']) feed(l, '/tool/traceroute', { text });
    const h = renderToStaticMarkup(<ToolResult path="/tool/traceroute" live={l} out={null} running queries={3} />);
    for (const n of [1, 2, 3]) expect(h).toContain(`Probe ${n} (ms)`);
    expect(h).not.toContain('Probe 4 (ms)');
    expect(h).toContain('Avg (ms)');
    expect(h).toContain('Loss (%)');
    expect(count(h, 'data-testid="probe-lost"')).toBe(4);
    const hop2 = h.slice(h.indexOf('data-hop="2"'), h.indexOf('data-hop="3"'));
    expect(count(hop2, 'data-testid="probe-lost"')).toBe(1);
    expect(hop2).toContain('1.125');
    expect(hop2).toContain('>33.3<');
  });
  it('has as many probe columns as queries (the control: 3 when unset)', () => {
    const l = newLive();
    feed(l, '/tool/traceroute', { text: ' 1   192.0.2.1  0.512 ms  0.488 ms' });
    expect(count(renderToStaticMarkup(<ToolResult path="/tool/traceroute" live={l} out={null} running queries={2} />), 'data-testid="probe-col"')).toBe(2);
    expect(count(renderToStaticMarkup(<ToolResult path="/tool/traceroute" live={l} out={null} running />), 'data-testid="probe-col"')).toBe(3);
  });
  it('fills a hop\'s name as it comes, by its address, and never reads the name line as a hop (both families)', () => {
    const l = newLive();
    feed(l, '/tool/traceroute', { text: ' 1   192.0.2.1  0.512 ms' });
    feed(l, '/tool/traceroute', { text: ' 2   2001:db8::2  1.000 ms' });
    expect(traceHops(l).map((h) => h.names)).toEqual([[], []]);
    feed(l, '/tool/traceroute', { name: { hop: 2, address: '2001:db8::2', name: 'r2.example.net' }, text: '    2001:db8::2 is r2.example.net' });
    feed(l, '/tool/traceroute', { name: { hop: 1, address: '192.0.2.1', name: 'r1.example.net' }, text: '    192.0.2.1 is r1.example.net' });
    const hops = traceHops(l);
    expect(hops.map((h) => h.hop)).toEqual([1, 2]);
    expect(hops.map((h) => h.names)).toEqual([['r1.example.net'], ['r2.example.net']]);
    // The finished run's lines without names (as from a run stopped early) still show the names that came.
    const h = renderToStaticMarkup(<ToolResult path="/tool/traceroute" live={l} out={{ lines: [{ hop: 1, address: '192.0.2.1', time: 0.5, status: 'ok' }], reached: false }} running={false} />);
    expect(h).toContain('r1.example.net');
  });
  it('draws the repeating table with units in its headers', () => {
    const l = newLive();
    feed(l, '/tool/traceroute', { text: ' 1  192.0.2.1                                 loss   0.0%  sent 3  last 0.500  avg 0.400  best 0.300  worst 0.500  std-dev 0.100' });
    const h = renderToStaticMarkup(<ToolResult path="/tool/traceroute" live={l} out={null} running />);
    for (const x of ['Loss (%)', 'Last (ms)', 'Avg (ms)', 'Best (ms)', 'Worst (ms)']) expect(h).toContain(x);
    expect(h).not.toContain('Probe 1');
  });
});

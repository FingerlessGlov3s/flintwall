import { describe, expect, it } from 'vitest';
import { cleanPaste, keyRoute, parseControl, pasteNeedsAsk, terminalURL } from './term/protocol';
import { problemText, statusReply } from '../api/statusreply';
import { pieces, Retransmits } from './capture/highlight';
import { flowFilter, hostTerm } from './capture/filters';
import { DEFAULT_FORM, flagsOf, NDJSON, pcapName, runArgs } from './capture/args';
import { historyPath, linkName, liveCols, summary } from './traffic/history';
import { rowPair } from './traffic/Spark2';
import { trafficColumns } from './traffic/columns';
import { addWidget, DEFAULT_LAYOUT, encodeLayout, MAX_WIDGETS, moveWidget, parseLayout, removeWidget, resizeWidget, topTalkers } from './dash/layout';
import { ifaceOf, isTunnel, layoutMap, wans, windowPathOf, type Iface, type Zone } from './net/model';
import { isSpecialKind, SPECIAL_SIZE, specialTitle } from './kinds';
import { registerSpecialB } from './register-b';
import { kindSpec } from '../wm/kinds';
import { defaultColumns } from '../schema/columns';
import { titleOf } from '../wm/store';
import type { ObjectMeta } from '../schema/types';

// Expected values here are written from the protocol, tcpdump's output and the spec, not from the code under test.

describe('terminal protocol', () => {
  it('asks the page own host, wss on https, with size, type and candidate', () => {
    expect(terminalURL({ protocol: 'https:', host: '[2001:db8::1]:8443' }, { rows: 40, cols: 120, term: 'xterm-256color', candidate: 'c1' })).toBe('wss://[2001:db8::1]:8443/rest/terminal?rows=40&cols=120&term=xterm-256color&candidate=c1');
    expect(terminalURL({ protocol: 'http:', host: '192.0.2.1' }, { rows: 24, cols: 80, term: 'xterm' })).toBe('ws://192.0.2.1/rest/terminal?rows=24&cols=80&term=xterm');
  });
  it('reads ping and exit, and nothing else', () => {
    expect(parseControl('{"type":"ping"}')).toEqual({ type: 'ping' });
    expect(parseControl('{"type":"exit","code":3}')).toEqual({ type: 'exit', code: 3 });
    expect(parseControl('{"type":"exit"}')).toEqual({ type: 'exit', code: -1 });
    expect(parseControl('not json')).toEqual({ type: 'other' });
    expect(parseControl('{"type":"resize"}')).toEqual({ type: 'other' });
  });
  it('a paste loses control characters, and counts lines and what it lost', () => {
    // An escape sequence in a paste could drive the terminal; a bidi override could hide what runs.
    const p = cleanPaste('ls\u001b[31m\r\nrm -rf x\u202e\n');
    expect(p.text).toBe('ls[31m\rrm -rf x\r');
    expect(p.lines).toBe(2);
    expect(p.stripped).toBe(2);
    // Control: one command and its Enter is one line, nothing lost; a tab is kept.
    expect(cleanPaste('show\tall\n')).toEqual({ text: 'show\tall\r', lines: 1, stripped: 0 });
    expect(cleanPaste('').lines).toBe(0);
  });
  it('several lines are asked about when the program did not ask for bracketed paste; one plain line is not (the control)', () => {
    expect(pasteNeedsAsk(cleanPaste('show\nexit\n'), false)).toBe(true);
    expect(pasteNeedsAsk(cleanPaste('show\nexit\n'))).toBe(true);
    expect(pasteNeedsAsk(cleanPaste('a\u001b\n'), false)).toBe(true);
    expect(pasteNeedsAsk(cleanPaste('show all\n'), false)).toBe(false);
  });
  it('several lines are not asked about when the program asked for bracketed paste, which holds them (A-4429)', () => {
    // IPv4 and IPv6 values in the lines, as the CLI is pasted.
    const p = cleanPaste('/ip/address add address=192.0.2.1/24 interface=x\n/ipv6/address add address=2001:db8::1/64 interface=x\n');
    expect(p.lines).toBe(2);
    expect(pasteNeedsAsk(p, true)).toBe(false);
    expect(pasteNeedsAsk(p, false)).toBe(true); // the control: the same paste, mode off
    // Lost characters are still reported either way.
    expect(pasteNeedsAsk(cleanPaste('a\u001b\n'), true)).toBe(true);
  });
  it('a problem says its code once', () => {
    expect(problemText({ code: 'E-CAPTURE-1', message: 'E-CAPTURE-1: tcpdump refused the filter' })).toBe('E-CAPTURE-1: tcpdump refused the filter');
    expect(problemText({ code: 'E-PERM', message: 'no capture permission' })).toBe('E-PERM: no capture permission');
    expect(problemText({ message: 'plain' })).toBe('plain');
  });
  it('a status reply is the status itself, even with a field called status', () => {
    // An Ethernet port's status has status: "link-ok"; the reply is never unwrapped by it.
    const real = { status: 'link-ok', rate: '1Gbps', 'rx-rate': 1000, 'rate-history': [{ rx: 1, tx: 2 }] };
    expect(statusReply(real)).toBe(real);
    expect(statusReply(real)['rx-rate']).toBe(1000);
    expect(statusReply(null)).toEqual({});
    expect(statusReply('x')).toEqual({});
  });
  it('every key goes to the terminal but Ctrl+Shift ones', () => {    const k = (key: string, m: Partial<{ ctrlKey: boolean; shiftKey: boolean; altKey: boolean; metaKey: boolean }> = {}) => keyRoute({ type: 'keydown', key, ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, ...m });
    expect(k('c', { ctrlKey: true })).toBe('terminal'); // Ctrl-C interrupts
    expect(k('k', { ctrlKey: true })).toBe('terminal'); // the webtop's search does not take it from the CLI
    expect(k('x', { ctrlKey: true })).toBe('terminal');
    expect(k('Tab')).toBe('terminal');
    expect(k('C', { ctrlKey: true, shiftKey: true })).toBe('copy');
    expect(k('V', { ctrlKey: true, shiftKey: true })).toBe('paste');
    expect(k('K', { ctrlKey: true, shiftKey: true })).toBe('webtop');
    expect(k('c', { metaKey: true })).toBe('copy');
  });
});

describe('tcpdump colour', () => {
  const lines = {
    syn: '12:01:03.114 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [S], seq 1000, win 64240, length 0',
    synack: '12:01:03.126 IP 198.51.100.20.443 > 192.0.2.10.51515: Flags [S.], seq 9, ack 1001, win 65160, length 0',
    rst: '12:01:04.402 IP6 2001:db8::20.443 > 2001:db8::10.51515: Flags [R.], seq 1, ack 1, win 0, length 0',
    fin: '12:01:05.000 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [F.], seq 1, ack 1, win 501, length 0',
    ack: '12:01:03.126 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [.], ack 1, win 502, length 0',
    unreach: '12:01:06.000 IP 192.0.2.1 > 192.0.2.10: ICMP 198.51.100.20 udp port 33434 unreachable, length 36',
    unreach6: '12:01:06.100 IP6 2001:db8::1 > 2001:db8::10: ICMP6, destination unreachable, unreachable port, 2001:db8::20 udp port 33434, length 72',
    ptb: '12:01:06.200 IP6 2001:db8::1 > 2001:db8::10: ICMP6, packet too big, mtu 1280, length 1240',
    echo: '12:01:07.000 IP 192.0.2.10 > 198.51.100.20: ICMP echo request, id 1, seq 1, length 64',
  };
  const markOf = (l: string) => pieces(l, true, false).find((p) => p.mark)?.mark;
  it('marks what the spec names, and not an ACK or an echo', () => {
    expect(markOf(lines.syn)).toBe('syn');
    expect(markOf(lines.synack)).toBe('synack');
    expect(markOf(lines.rst)).toBe('rst');
    expect(markOf(lines.fin)).toBe('fin');
    expect(markOf(lines.unreach)).toBe('icmperr');
    expect(markOf(lines.unreach6)).toBe('icmperr');
    expect(markOf(lines.ptb)).toBe('icmperr');
    expect(markOf(lines.ack)).toBeUndefined();
    expect(markOf(lines.echo)).toBeUndefined();
    // The word in a name is not an ICMP error: only an ICMP line's are.
    expect(markOf('12:01:08.0 IP 192.0.2.53.53 > 192.0.2.10.40000: 4242 NXDomain 0/1/0 (98) unreachable.example.')).toBeUndefined();
    expect(pieces(lines.syn, true, false).find((p) => p.mark)?.text).toBe('Flags [S]');
  });
  it('never changes the text, colour on or off', () => {
    for (const l of [...Object.values(lines), 'skipped 12 lines', '']) {
      for (const colour of [true, false]) for (const r of [true, false]) expect(pieces(l, colour, r).map((p) => p.text).join('')).toBe(l);
    }
    expect(pieces(lines.syn, false, true)).toEqual([{ text: lines.syn }]);
  });
  it('a segment seen again on its flow is a retransmit; the reply and the next segment are not', () => {
    const r = new Retransmits();
    const seg = '12:00:00.1 IP 192.0.2.10.40000 > 198.51.100.20.80: Flags [P.], seq 1:101, ack 1, win 502, length 100';
    const next = '12:00:00.2 IP 192.0.2.10.40000 > 198.51.100.20.80: Flags [P.], seq 101:201, ack 1, win 502, length 100';
    const back = '12:00:00.2 IP 198.51.100.20.80 > 192.0.2.10.40000: Flags [P.], seq 1:101, ack 101, win 502, length 100';
    expect(r.check(seg)).toBe(false);
    expect(r.check(next)).toBe(false);
    expect(r.check(back)).toBe(false);
    expect(r.check(seg)).toBe(true);
    // A pure ACK carries no data and repeats legitimately.
    const ack = '12:00:00.3 IP 192.0.2.10.40000 > 198.51.100.20.80: Flags [.], ack 101, win 502, length 0';
    expect(r.check(ack)).toBe(false);
    expect(r.check(ack)).toBe(false);
    // A SYN sent again, IPv6.
    const syn6 = '12:00:01 IP6 2001:db8::10.40001 > 2001:db8::20.443: Flags [S], seq 77, win 64800, length 0';
    expect(r.check(syn6)).toBe(false);
    expect(r.check(syn6)).toBe(true);
    expect(pieces(seg, true, true).every((p) => p.mark)).toBe(true);
    // A FIN sent again is one; a reset sent again is not (it takes no sequence space).
    const fin = '12:00:02 IP 192.0.2.10.40000 > 198.51.100.20.80: Flags [F.], seq 201, ack 1, win 502, length 0';
    const rst = '12:00:03 IP 198.51.100.20.80 > 192.0.2.10.40000: Flags [R.], seq 101, ack 202, win 0, length 0';
    expect(r.check(fin)).toBe(false);
    expect(r.check(fin)).toBe(true);
    expect(r.check(rst)).toBe(false);
    expect(r.check(rst)).toBe(false);
  });
});

describe('retransmits in every shape tcpdump prints', () => {
  // tcpdump 4.99's own formats (print-ip.c, print-ip6.c, print-tcp.c, print-sll.c, print-ether.c), each line twice:
  // the second is the retransmit. -X's hex lines and -v's IPv4 header line carry no flags and are never one.
  const shapes: Record<string, string[]> = {
    '-nn': ['12:00:00.000001 IP 192.0.2.10.40000 > 198.51.100.20.443: Flags [S], seq 1000, win 64240, length 0'],
    '-i any': ['12:00:00.000001 eth0  Out IP 192.0.2.10.40000 > 198.51.100.20.443: Flags [P.], seq 1:518, ack 1, win 502, length 517'],
    '-e': ['12:00:00.000001 52:54:00:12:34:56 > 52:54:00:65:43:21, ethertype IPv4 (0x0800), length 74: 192.0.2.10.40000 > 198.51.100.20.443: Flags [S], seq 1000, win 64240, options [mss 1460], length 0'],
    '-e -i any': ['12:00:00.000001 eth0  Out ifindex 2 52:54:00:12:34:56 ethertype IPv6 (0x86dd), length 100: 2001:db8::10.40000 > 2001:db8::20.443: Flags [S], seq 77, win 64800, length 0'],
    '-v IPv4 (two lines)': [
      '12:00:00.000001 IP (tos 0x0, ttl 64, id 4242, offset 0, flags [DF], proto TCP (6), length 60)',
      '    192.0.2.10.40000 > 198.51.100.20.443: Flags [S], cksum 0x1c46 (incorrect -> 0x9d2b), seq 1000, win 64240, options [mss 1460,sackOK,TS val 1 ecr 0,nop,wscale 7], length 0',
    ],
    '-vv IPv6': ['12:00:00.000001 IP6 (flowlabel 0x6a1b2, hlim 64, next-header TCP (6) payload length: 40) 2001:db8::10.40000 > 2001:db8::20.443: Flags [S], cksum 0x7a3c (correct), seq 77, win 64800, length 0'],
    '-e -vv IPv4': [
      '12:00:00.000001 52:54:00:12:34:56 > 52:54:00:65:43:21, ethertype IPv4 (0x0800), length 571: (tos 0x0, ttl 64, id 4243, offset 0, flags [DF], proto TCP (6), length 557)',
      '    192.0.2.10.40000 > 198.51.100.20.443: Flags [P.], cksum 0x1d3f (correct), seq 1:518, ack 1, win 502, length 517',
    ],
    '-X': ['12:00:00.000001 IP 192.0.2.10.40000 > 198.51.100.20.80: Flags [P.], seq 1:101, ack 1, win 502, length 100', '\t0x0000:  4500 0098 1092 4000 4006 a8b4 c000 020a  E.....@.@.......'],
  };
  for (const [name, lines] of Object.entries(shapes)) {
    it(name, () => {
      const r = new Retransmits();
      const first = lines.map((l) => r.check(l));
      const again = lines.map((l) => r.check(l));
      expect(first.every((x) => !x)).toBe(true);
      // Exactly the line with the flags is the retransmit the second time.
      expect(again).toEqual(lines.map((l) => /Flags \[/.test(l)));
    });
  }
  it('the reply of the same segment numbers is not one (the control)', () => {
    const r = new Retransmits();
    expect(r.check('12:00:00 52:54:00:12:34:56 > 52:54:00:65:43:21, ethertype IPv4 (0x0800), length 74: 192.0.2.10.40000 > 198.51.100.20.443: Flags [P.], seq 1:101, ack 1, win 502, length 100')).toBe(false);
    expect(r.check('12:00:01 52:54:00:65:43:21 > 52:54:00:12:34:56, ethertype IPv4 (0x0800), length 74: 198.51.100.20.443 > 192.0.2.10.40000: Flags [P.], seq 1:101, ack 101, win 502, length 100')).toBe(false);
  });
});
describe('capture filters and arguments', () => {
  it('an address is host, a prefix net, either family; junk is nothing', () => {
    expect(hostTerm('192.0.2.10')).toBe('host 192.0.2.10');
    expect(hostTerm('[2001:db8::7]')).toBe('host 2001:db8::7');
    expect(hostTerm('2001:db8:5::/48', 'src')).toBe('src net 2001:db8:5::/48');
    expect(hostTerm('host 1; rm')).toBe('');
    expect(hostTerm('')).toBe('');
  });
  it('a connection is its protocol, both hosts and both ports, with no direction', () => {
    expect(flowFilter({ proto: 'tcp', src: '192.0.2.10', sport: 51515, dst: '198.51.100.20', dport: 443 })).toBe('tcp and host 192.0.2.10 and host 198.51.100.20 and port 51515 and port 443');
    expect(flowFilter({ proto: 'ipv6-icmp', src: '2001:db8::1', dst: '2001:db8::2' })).toBe('icmp6 and host 2001:db8::1 and host 2001:db8::2');
    expect(flowFilter({ proto: 'gre', src: '192.0.2.1' })).toBe('host 192.0.2.1');
  });
  it('the options map to the action, and only what differs from its defaults is sent', () => {
    expect(runArgs(DEFAULT_FORM, 'f')).toEqual({ interface: 'any', save: true, 'file-name': 'f' });
    const f = { ...DEFAULT_FORM, interface: 'pppoe-wan0', filter: ' port 53 ', nn: false, e: true, verbosity: 2, x: true, snap: 'headers' as const, count: 100, seconds: 60, sizeMiB: 10, direction: 'rx' as const };
    expect(runArgs(f, 'f')).toEqual({ interface: 'pppoe-wan0', save: true, 'file-name': 'f', filter: 'port 53', 'use-dns': true, 'link-header': true, verbosity: 2, payload: 'hex-with-link', 'only-headers': true, direction: 'rx', count: 100, duration: '60s', 'size-limit': '10M' });
    expect(flagsOf(f)).toBe('-e -vv -XX -s 192');
    expect(runArgs({ ...DEFAULT_FORM, snap: 20 }, 'f')['max-packet-size']).toBe(64);
  });
  it('the pcap name is one a capture may have', () => {
    const n = pcapName('wg0/../x', new Date(Date.UTC(2026, 10, 29, 9, 5, 7)));
    expect(n).toBe('wg0_.._x-20261129T090507Z-web');
    expect(n).toMatch(/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/);
    expect(pcapName('.hidden', new Date(0)).startsWith('hidden-')).toBe(true);
  });
  it('a stream cut anywhere gives the same lines', () => {
    const text = '{"text":"a é"}\n{"text":"b"}\n\n{"result":{"packets":2}}\n';
    const bytes = new TextEncoder().encode(text);
    for (let cut = 0; cut <= bytes.length; cut++) {
      const nd = new NDJSON();
      const got = [...nd.push(bytes.slice(0, cut)), ...nd.push(bytes.slice(cut)), ...nd.push(new Uint8Array(), true)];
      expect(got).toEqual([{ text: 'a é' }, { text: 'b' }, { result: { packets: 2 } }]);
    }
    expect(new NDJSON().push(new TextEncoder().encode('oops\n'))[0].error?.message).toContain('not JSON');
  });
});

describe('traffic', () => {
  it('rate-history ends now, a second apart, and a missing point is a gap', () => {
    const c = liveCols([{ rx: 1, tx: 2 }, { rx: 'x' }, { rx: 5, tx: 6 }], 1_000_000_500);
    expect(c.time).toEqual([999_998, 999_999, 1_000_000]);
    expect(c.rx).toEqual([1, null, 5]);
    expect(c.tx).toEqual([2, null, 6]);
    expect(liveCols(undefined, 0).time).toEqual([]);
  });
  it('the link name of a row, and the path its history is asked by', () => {
    expect(linkName('/interface/ethernet', { 'default-name': 'eth0' }, 'eth0')).toBe('eth0');
    expect(linkName('/interface/ethernet', { name: 'lan', 'default-name': 'eth0' }, 'eth0')).toBe('lan');
    expect(linkName('/interface/vlan', { name: 'vlan10' }, 'vlan10')).toBe('vlan10');
    expect(historyPath('/interface/vlan', { '/interface': 'read' })).toBe('/interface');
    expect(historyPath('/interface/vlan', { '/interface': 'none' })).toBe('/interface/vlan');
    expect(historyPath('/interface/vlan', undefined)).toBe('/interface/vlan');
  });
  it('a summary counts only what is known', () => {
    expect(summary([null, 4, 2, null])).toEqual({ peak: 4, avg: 3, known: 2 });
    expect(summary([null])).toEqual({ peak: 0, avg: 0, known: 0 });
  });
  it('a long list row gathers its own points, once a second at most', () => {
    expect(rowPair('k0', [{ rx: 1, tx: 2 }], 9, 9)).toEqual({ rx: [1], tx: [2] });
    expect(rowPair('k1', undefined, 10, 20, 1000)).toEqual({ rx: [10], tx: [20] });
    expect(rowPair('k1', undefined, 11, 21, 1500)).toEqual({ rx: [10], tx: [20] });
    expect(rowPair('k1', undefined, 12, 22, 2000)).toEqual({ rx: [10, 12], tx: [20, 22] });
  });
  it('something with rates lists them and its graph by default; something without keeps its columns', () => {
    const st = (n: string) => ({ name: n, type: { kind: 'gauge' }, help: '' });
    const o = { path: '/interface/vlan', title: '', help: '', kind: 'collection', key: 'name', fields: [{ name: 'name', type: { kind: 'string' }, help: '' }], status: [st('running'), st('rx-rate'), st('tx-rate'), st('rate-history')] } as unknown as ObjectMeta;
    expect(trafficColumns(o)).toEqual(['status:rx-rate', 'status:tx-rate', 'status:rate-history']);
    expect(defaultColumns(o)).toEqual(['name', 'status:rx-rate', 'status:tx-rate', 'status:rate-history']);
    const plain = { ...o, status: [st('running')] } as ObjectMeta;
    expect(trafficColumns(plain)).toBeNull();
    expect(defaultColumns(plain)).toEqual(['name', 'status:running']);
  });
});

describe('dashboard layout', () => {
  it('round-trips, and anything not a layout is not read', () => {
    expect(parseLayout(encodeLayout(DEFAULT_LAYOUT))).toEqual({ layout: DEFAULT_LAYOUT, dropped: 0 });
    expect(parseLayout('')).toBeNull();
    expect(parseLayout('{"version":2,"widgets":[]}')).toBeNull();
    expect(parseLayout('[]')).toBeNull();
    const p = parseLayout(JSON.stringify({ version: 1, widgets: [{ id: 'a', type: 'system', w: 1 }, { id: 'a', type: 'wan', w: 1 }, { id: 'b', type: 'html', w: 1 }, { id: 'c', type: 'traffic', w: 2, name: '<img>' }, { id: 'd', type: 'traffic', w: 2, name: 'wan0' }] }));
    expect(p).toEqual({ layout: { version: 1, widgets: [{ id: 'a', type: 'system', w: 1 }, { id: 'd', type: 'traffic', w: 2, name: 'wan0' }] }, dropped: 3 });
  });
  it('add, move, resize and remove', () => {
    let l = addWidget({ version: 1, widgets: [] }, 'alarms');
    l = addWidget(l, 'traffic', 'wan0');
    l = addWidget(l, 'traffic', 'bad name'); // refused
    expect(l.widgets.map((w) => [w.id, w.type, w.w, w.name])).toEqual([['w1', 'alarms', 1, undefined], ['w2', 'traffic', 1, 'wan0']]);
    l = moveWidget(l, 'w2', -1);
    expect(l.widgets.map((w) => w.id)).toEqual(['w2', 'w1']);
    expect(moveWidget(l, 'w2', -1)).toBe(l);
    l = resizeWidget(l, 'w1');
    expect(l.widgets[1].w).toBe(2);
    expect(removeWidget(l, 'w2').widgets.map((w) => w.id)).toEqual(['w1']);
    let full = { version: 1 as const, widgets: [] as typeof l.widgets };
    for (let i = 0; i < MAX_WIDGETS + 3; i++) full = addWidget(full, 'pending');
    expect(full.widgets.length).toBe(MAX_WIDGETS);
  });
  it('top talkers sum both directions by source', () => {
    const rows = [
      { 'src-address': '192.0.2.10', 'orig-rate': 100, 'repl-rate': 900 },
      { 'src-address': '2001:db8::10', 'orig-rate': 600, 'repl-rate': 0 },
      { 'src-address': '192.0.2.10', 'orig-rate': 1, 'repl-rate': 0 },
      { 'src-address': '', 'orig-rate': 1e9 },
    ];
    expect(topTalkers(rows)).toEqual([{ src: '192.0.2.10', bps: 1001, conns: 2 }, { src: '2001:db8::10', bps: 600, conns: 1 }]);
  });
});

describe('network map', () => {
  const ifs: Iface[] = [
    { name: 'ether2', type: 'ethernet', running: true, disabled: false, rx: 5, tx: 6 },
    { name: 'ether1', type: 'ethernet', running: true, disabled: false, rx: 1, tx: 2 },
    { name: 'wg0', type: 'wireguard', running: false, disabled: false, rx: 0, tx: 0 },
    { name: 'lo', type: 'loopback', running: true, disabled: false, rx: 0, tx: 0 },
  ];
  const zs: Zone[] = [
    { name: 'TRUST', color: 'green', interfaces: ['ether1', 'wg0'] },
    { name: 'UPLINK', color: 'red', role: 'wan', interfaces: ['ether2', 'pppoe-out'] },
  ];
  it('WAN zones first, interfaces by name, the rest in a column of their own, a missing one not running', () => {
    const m = layoutMap(zs, ifs);
    expect(m.map((c) => [c.zone?.name ?? null, c.wan, c.nodes.map((n) => `${n.name}:${n.running ? 'up' : 'down'}`)])).toEqual([
      ['UPLINK', true, ['ether2:up', 'pppoe-out:down']],
      ['TRUST', false, ['ether1:up', 'wg0:down']],
      [null, false, ['lo:up']],
    ]);
    expect(wans(zs, ifs).map((i) => i.name)).toEqual(['ether2', 'pppoe-out']);
    expect(layoutMap([], ifs)).toHaveLength(1);
  });
  it('reads a view row either way, and opens the type own window', () => {
    expect(ifaceOf({ name: 'x', status: { name: 'x', type: 'vlan', running: 'yes', 'rx-rate': 3 } })).toMatchObject({ name: 'x', type: 'vlan', running: true, rx: 3 });
    expect(ifaceOf({ name: 'y', type: 'bridge', running: false })).toMatchObject({ name: 'y', type: 'bridge', running: false });
    const has = (p: string) => ['/interface/vlan', '/interface/pppoe-client'].includes(p);
    expect(windowPathOf({ type: 'vlan' }, has)).toBe('/interface/vlan');
    expect(windowPathOf({ type: 'pppoe' }, has)).toBe('/interface/pppoe-client');
    expect(windowPathOf({ type: 'loopback' }, has)).toBe('/interface');
    // One no config row names opens the view's row, whatever its type (the management port of a first config).
    expect(windowPathOf({ type: 'vlan', owner: 'kernel' }, has)).toBe('/interface');
    expect(windowPathOf({ type: 'vlan', owner: 'static' }, has)).toBe('/interface/vlan');
    expect(isTunnel({ type: 'wireguard', name: 'x' })).toBe(true);
    expect(isTunnel({ type: 'ethernet', name: 'ether1' })).toBe(false);
  });
});

describe('window kinds', () => {
  it('the special kinds are registered with the window manager, with their titles', () => {
    for (const k of ['terminal', 'capture', 'traffic', 'dashboard', 'netmap']) expect(kindSpec(k)).toBeUndefined();
    registerSpecialB();
    for (const k of ['terminal', 'capture', 'traffic', 'dashboard', 'netmap']) {
      expect(isSpecialKind(k)).toBe(true);
      expect(kindSpec(k)?.size).toEqual(SPECIAL_SIZE[k as keyof typeof SPECIAL_SIZE]);
    }
    expect(isSpecialKind('list')).toBe(false);
    expect(specialTitle({ kind: 'list' })).toBeUndefined();
    expect(titleOf({ kind: 'capture', path: '/tool/capture', arg: '{"interface":"wan0"}' })).toBe('tcpdump: wan0');
    expect(titleOf({ kind: 'capture', path: '/tool/capture', arg: 'nope' })).toBe('tcpdump');
    expect(titleOf({ kind: 'traffic', path: '/interface', arg: '{"name":"vlan10"}' })).toBe('Traffic: vlan10');
    expect(titleOf({ kind: 'list', path: '/interface/vlan' })).toBe('/interface/vlan');
  });
});

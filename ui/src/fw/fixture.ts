import { fromConn, fromHistory, fromLog, withService, type FwEvent } from './model';

// The events the search's tests run against, as the core would send them: four firewall log lines, three tracked
// connections and three connection log records, of both families. Every value is from the documentation ranges.
// The tests' expected results are written out by hand from these rows, not computed.

export const NOW = Date.parse('2026-11-29T12:00:00Z');

export const logRows: Record<string, unknown>[] = [
  { id: '101', time: '2026-11-29T11:59:01Z', topic: 'firewall', severity: 'warning', object: 'default-drop', message: 'fw', source: 'nflog', program: 'kernel',
    fields: 'action=drop rule=default-drop zone-pair=TRUST->INTERNET in=vlan10 out=wan0 proto=tcp src=192.0.2.10 spt=51515 dst=198.51.100.20 dpt=443 len=60 ttl=63 flags=SYN ct=new' },
  { id: '102', time: '2026-11-29T11:59:02Z', topic: 'firewall', severity: 'info', object: 'web-out', message: 'fw', source: 'nflog', program: 'kernel',
    fields: 'action=accept rule=web-out zone-pair=DMZ->INTERNET in=vlan20 out=wan0 proto=tcp src=192.0.2.80 spt=40022 dst=203.0.113.9 dpt=443 len=60 ttl=64 flags=SYN ct=new' },
  { id: '103', time: '2026-11-29T11:59:03Z', topic: 'firewall', severity: 'warning', object: 'block scan', message: 'fw', source: 'nflog', program: 'kernel',
    fields: 'action=reject rule="block scan" zone-pair=INTERNET->DMZ in=wan0 out=vlan20 proto=tcp src=2001:db8:5::7 spt=61000 dst=2001:0db8:0100::0080 dpt=22 len=80 hlim=58 flags=SYN ct=new' },
  { id: '104', time: '2026-11-29T11:59:04Z', topic: 'firewall', severity: 'warning', object: 'deny-iot-to-lan', message: 'fw', source: 'nflog', program: 'kernel',
    fields: 'action=drop rule=deny-iot-to-lan zone-pair=IOT->LAN in=vlan30 out=vlan10 proto=udp src=192.0.2.130 spt=5353 dst=192.0.2.10 dpt=53 len=72 ttl=64 ct=new' },
];

export const connRows: Record<string, unknown>[] = [
  { 'connection-id': 7001, protocol: 'tcp', 'src-address': '192.0.2.10', 'src-port': 51600, 'dst-address': '198.51.100.20', 'dst-port': 443,
    'reply-src-address': '198.51.100.20', 'reply-src-port': 443, 'reply-dst-address': '203.0.113.1', 'reply-dst-port': 40001, srcnat: true, dstnat: false,
    'from-zone': 'TRUST', 'to-zone': 'INTERNET', rule: 'web-out', 'src-nat-rule': 'lan-masq', 'in-interface': 'vlan10', 'out-interface': 'wan0',
    'dst-country': 'GB', 'dst-as': 'AS64500', service: 'https', flags: 'ARs', 'tcp-state': 'established', age: 14, timeout: 431986,
    'orig-bytes': 1000, 'repl-bytes': 12000000, 'orig-packets': 10, 'repl-packets': 9000, 'total-bytes': 12001000, 'orig-rate': 1000000, 'repl-rate': 8000000 },
  { 'connection-id': 7002, protocol: 'tcp', 'src-address': '2001:db8:5::7', 'src-port': 50000, 'dst-address': '2001:db8:ffff::1', 'dst-port': 443,
    'reply-src-address': '2001:db8:100::80', 'reply-src-port': 8443, 'reply-dst-address': '2001:db8:5::7', 'reply-dst-port': 50000, srcnat: false, dstnat: true,
    'from-zone': 'INTERNET', 'to-zone': 'DMZ', rule: 'web-from-uk', 'dst-nat-rule': 'web-forward', 'in-interface': 'wan0', 'out-interface': 'vlan20',
    'src-country': 'GB', 'src-as': 'AS64501', service: 'https', flags: 'ARd', 'tcp-state': 'established', age: 540, timeout: 431000, 'total-bytes': 1200000000 },
  { 'connection-id': 7003, protocol: 'udp', 'src-address': '2001:db8:1::10', 'src-port': 40000, 'dst-address': '2001:db8:53::53', 'dst-port': 53,
    'reply-src-address': '2001:db8:53::53', 'reply-src-port': 53, 'reply-dst-address': '2001:db8:1::10', 'reply-dst-port': 40000, srcnat: false, dstnat: false,
    'from-zone': 'TRUST', 'to-zone': 'INTERNET', rule: 'dns-out', 'in-interface': 'vlan10', 'out-interface': 'wan0',
    'dst-country': 'FR', 'dst-as': 'AS64502', service: 'dns', flags: 'R', timeout: 25 },
];

export const historyRows: Record<string, unknown>[] = [
  { sequence: 9001, time: '2026-11-29T11:58:00Z', event: 'connection-start', 'from-zone': 'TRUST', 'to-zone': 'INTERNET', rule: 'web-out', nat: 'source', 'src-nat-rule': 'wan-masq',
    protocol: 'tcp', 'in-interface': 'vlan10', 'out-interface': 'wan0', src: '[2001:db8:1::10]:41000', dst: '[2001:db8:ffff::20]:443', 'translated-src': '[2001:db8:ffff::1]:41000',
    'dst-country': 'US', 'dst-as': 'AS64500', verdict: 'accepted', 'connection-id': '7010', commit: 124 },
  { sequence: 9002, time: '2026-11-29T11:58:30Z', event: 'connection-denied', 'from-zone': 'INTERNET', 'to-zone': 'self', rule: 'default-drop', nat: 'none',
    protocol: 'tcp', 'in-interface': 'wan0', src: '203.0.113.50:6000', dst: '198.51.100.1:22', 'src-country': 'FR', 'src-as': 'AS64502', verdict: 'dropped', count: 3, commit: 124 },
  { sequence: 9003, time: '2026-11-29T11:59:30Z', event: 'connection-start', 'from-zone': 'DMZ', 'to-zone': 'INTERNET', rule: 'web-out', nat: 'source', 'src-nat-rule': 'wan-masq',
    protocol: 'tcp', 'in-interface': 'vlan20', 'out-interface': 'wan0', src: '192.0.2.80:40100', dst: '203.0.113.9:80', 'translated-src': '198.51.100.1:40100',
    'dst-country': 'DE', 'dst-as': 'AS64503', verdict: 'accepted', 'connection-id': '7011', commit: 125 },
];

export const services = new Map([
  ['tcp/443', 'https'],
  ['tcp/80', 'http'],
  ['tcp/22', 'ssh'],
  ['udp/53', 'dns'],
]);

/** Each event under a short name: L1 to L4 the log, C1 to C3 the connections, H1 to H3 the history. */
export function fixture(): Record<string, FwEvent> {
  const out: Record<string, FwEvent> = {};
  logRows.forEach((r, i) => (out[`L${i + 1}`] = withService(fromLog(r), services)));
  connRows.forEach((r, i) => (out[`C${i + 1}`] = withService(fromConn(r, NOW), services)));
  historyRows.forEach((r, i) => (out[`H${i + 1}`] = withService(fromHistory(r), services)));
  return out;
}

/** The office alias: one IPv4 host and an IPv6 /48. */
export const officeRanges = [
  { v6: false, lo: 0xc000020an, hi: 0xc000020an },
  { v6: true, lo: 0x20010db8000100000000000000000000n, hi: 0x20010db80001ffffffffffffffffffffn },
];

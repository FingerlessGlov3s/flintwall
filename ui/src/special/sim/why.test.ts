import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromLog } from '../../fw/model';
import { evaluateBody } from './packet';

// The Why tab's request for real ICMP events, IPv4 type 8 and IPv6 type 143: the simulator refuses an ICMP packet
// with no type, so the body carries it for either family. The file is also read by the Go test that gives each body
// to the simulator itself (internal/recon/fw/whyicmp_test.go).
const fx = JSON.parse(readFileSync(join(import.meta.dirname, 'why-icmp.fixture.json'), 'utf8')) as { events: { name: string; row: Record<string, unknown>; body: Record<string, unknown> }[] };

describe('the Why tab builds the simulator body of an event', () => {
  for (const ev of fx.events) {
    it(ev.name, () => {
      expect(evaluateBody(fromLog(ev.row))).toEqual(ev.body);
    });
  }
  it('an ICMP event with its type removed has none in the body (control: the check can fail)', () => {
    const icmp = fx.events.filter((e) => e.body['icmp-type']);
    expect(icmp.length).toBe(2);
    for (const ev of icmp) {
      const row = { ...ev.row, fields: String(ev.row.fields).replace(/ type=\d+/, '') };
      expect(evaluateBody(fromLog(row))).not.toHaveProperty('icmp-type');
      expect(evaluateBody(fromLog(row))).not.toEqual(ev.body);
    }
  });
  it('a connection of ICMP carries its type, and a TCP one never does (0 is echo-reply, not no type)', () => {
    const icmp = fromConnRow('icmpv6', 143);
    expect(evaluateBody(icmp)['icmp-type']).toBe('143');
    expect(evaluateBody(fromConnRow('tcp', 0))).not.toHaveProperty('icmp-type');
  });
});

import { fromConn } from '../../fw/model';
function fromConnRow(protocol: string, type: number) {
  return fromConn({ 'connection-id': 1, protocol, 'src-address': '2001:db8:5::7', 'dst-address': 'ff02::16', 'icmp-type': type, 'icmp-code': 0, 'in-interface': 'ether2' });
}

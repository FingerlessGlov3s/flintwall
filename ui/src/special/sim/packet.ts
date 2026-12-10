import type { FwEvent } from '../../fw/model';

/** The simulator's own body for an event's packet: what the Why tab asks. An ICMP packet carries its type, for either
 * family (the simulator takes ICMPv6 as protocol icmp on an IPv6 pair, and refuses a packet with no type). */
export function evaluateBody(e: FwEvent): Record<string, unknown> {
  const proto = e.proto === 'icmpv6' || e.proto === 'ipv6-icmp' ? 'icmp' : e.proto;
  const body: Record<string, unknown> = { src: e.src, dst: e.dst, proto };
  if (e.sport !== undefined && (proto === 'tcp' || proto === 'udp' || proto === 'sctp')) body.sport = e.sport;
  if (e.dport !== undefined && (proto === 'tcp' || proto === 'udp' || proto === 'sctp')) body.dport = e.dport;
  if (proto === 'icmp' && e.icmpType) body['icmp-type'] = e.icmpType;
  if (e.inIf) body['in-interface'] = e.inIf;
  return body;
}

/** An event's packet as the simulator's form holds it: its addresses, protocol, ports where it has them, and the
 * interface it came in on. */
export function simPacket(e: FwEvent): Record<string, string> {
  const proto = e.proto === 'icmpv6' || e.proto === 'ipv6-icmp' ? 'icmp' : (e.proto ?? '');
  const ports = proto === 'tcp' || proto === 'udp' || proto === 'sctp';
  const p: Record<string, string> = { src: e.src ?? '', dst: e.dst ?? '', proto };
  if (ports && e.sport !== undefined) p.sport = String(e.sport);
  if (ports && e.dport !== undefined) p.dport = String(e.dport);
  if (e.inIf) p['in-interface'] = e.inIf;
  p.origin = e.inIf ? 'host' : 'box';
  if (e.icmpType) p['icmp-type'] = e.icmpType;
  return p;
}

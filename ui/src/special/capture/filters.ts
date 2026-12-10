// The filters a right-click "Capture" fills in (06-webui.md, tcpdump: From anywhere). They are pcap-filter(7)
// text, shown in the window for review and checked by the core with tcpdump -d before anything runs. An address
// of either family is "host", a prefix "net"; ports go with their protocol. Pure, unit-tested.

const isPrefix = (a: string) => a.includes('/');

/** "host a" or "net p", for one address or prefix of either family; an empty or unusable value gives "". */
export function hostTerm(a: string, dir: '' | 'src' | 'dst' = ''): string {
  const v = a.trim().replace(/^\[|\]$/g, '');
  if (!/^[0-9A-Fa-f:.]+(\/\d{1,3})?$/.test(v) || !/[.:]/.test(v)) return '';
  return `${dir ? `${dir} ` : ''}${isPrefix(v) ? 'net' : 'host'} ${v}`;
}

export interface Flow {
  proto?: string;
  src?: string;
  sport?: number | string;
  dst?: string;
  dport?: number | string;
}

const PORTED = new Set(['tcp', 'udp', 'sctp']);

/**
 * One connection, both directions: the two hosts, and its ports when its protocol has them. A connection's reply
 * comes back with source and destination swapped, so the terms are not given a direction.
 */
export function flowFilter(f: Flow): string {
  const parts: string[] = [];
  const proto = (f.proto ?? '').toLowerCase();
  for (const h of [f.src, f.dst]) {
    const t = h ? hostTerm(h) : '';
    if (t) parts.push(t);
  }
  if (PORTED.has(proto)) {
    parts.unshift(proto);
    for (const p of [f.sport, f.dport]) if (p !== undefined && p !== '' && Number(p) > 0) parts.push(`port ${Number(p)}`);
  } else if (proto === 'icmp' || proto === 'ipv6-icmp' || proto === 'icmp6' || proto === 'icmpv6') {
    parts.unshift(proto === 'icmp' ? 'icmp' : 'icmp6');
  }
  return parts.join(' and ');
}

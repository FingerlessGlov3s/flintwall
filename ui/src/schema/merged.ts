import { meansSomething } from './form';
import { formatStatus } from './status';
import { refTargetOf, refText } from '../windows/RefCell';
import type { FieldMeta, ObjectMeta, Row } from './types';

// A merged column's cell (A-4542): each of its fields that the row sets and that means something on the row, in the
// schema's order, as a short part. A part that would read alike in another field says which it is ("port 443",
// "in e-wan"); a name of something (an alias, a service) is drawn as a chip. A row that sets none of them matches
// anything there, and its cell is blank.

/** The word before a part's value, where the value alone could be another field's. */
const LABEL: Record<string, string> = {
  'src-port': 'port',
  'dst-port': 'port',
  'in-interface': 'in',
  'out-interface': 'out',
  'dst-interface': 'to the addresses of',
  'src-address-type': 'type',
  'dst-address-type': 'type',
  'src-mac-address': 'MAC',
  'orig-dst-address': 'sent to',
  'in-zone': 'zone',
  'out-zone': 'zone',
  'icmp-type': 'ICMP',
  'src-service': 'from service',
  'to-ports': 'port',
  'inside-prefix': 'inside',
  'outside-prefix': 'outside',
  'inside-pool': 'inside pool',
  'outside-pool': 'outside pool',
  'clamp-interface': 'MSS of',
  'connection-state': 'state',
  'connection-nat-state': 'NAT state',
  'tcp-flags': 'flags',
  'tcp-mss': 'MSS',
  dscp: 'DSCP',
  'packet-mark': 'packet mark',
  'connection-mark': 'connection mark',
  'routing-mark': 'routing mark',
  'packet-size': 'size',
  'connection-bytes': 'bytes',
  'connection-direction': 'direction',
  time: 'time',
  limit: 'limit',
  'dst-limit': 'destination limit',
  'connection-limit': 'connection limit',
  'new-packet-mark': 'packet mark',
  'new-connection-mark': 'connection mark',
  'new-routing-mark': 'routing mark',
  'new-tin': 'tin',
  'new-dscp': 'DSCP',
  'new-ttl': 'TTL',
  'new-hop-limit': 'hop limit',
  'new-mss': 'MSS',
  interface: 'in',
  oif: 'out',
  fwmark: 'mark',
  'ip-protocol': 'protocol',
  'uid-range': 'user',
  tos: 'TOS',
};

/** Names of other things, drawn as chips: aliases and services. */
const NAMES = new Set(['src-alias', 'dst-alias', 'dst-service', 'src-service']);

export interface Part {
  field: string;
  label: string;
  text: string;
  name: boolean;
}

const isEmpty = (v: unknown) => v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);

/** The parts of a merged cell for a row. */
export function mergedParts(o: ObjectMeta, parts: FieldMeta[], row: Row): Part[] {
  const out: Part[] = [];
  for (const f of parts) {
    const v = row[f.name];
    if (isEmpty(v) || !meansSomething(f, row, o)) continue;
    const text = refTargetOf(f.type) ? refText(f.type, v) : (formatStatus(f.type, v, true)?.text ?? String(v));
    if (!text) continue;
    out.push({ field: f.name, label: LABEL[f.name] ?? '', text, name: NAMES.has(f.name) });
  }
  return out;
}

/** A merged cell as one line of text: what it sorts and filters by, and its hover. */
export function mergedText(o: ObjectMeta, parts: FieldMeta[], row: Row): string {
  return mergedParts(o, parts, row)
    .map((p) => (p.label ? `${p.label} ${p.text}` : p.text))
    .join(' · ');
}

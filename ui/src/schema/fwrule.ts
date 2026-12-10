import type { FieldMeta, ObjectMeta, Row } from './types';

// The firewall's protocol-dependent matches, hidden by the UI itself (A-3611, M8-WHEN-FW-1; A-4262). A schema
// condition cannot say "the protocol list holds a protocol with ports, or a service is named", so the rule is
// written once here, against the schema, not per object: it applies to any object whose fields include a
// protocol list and a dst-service, which today are /firewall/rule, /firewall/nat and /firewall/mangle.
//
// Ports (src-port, dst-port, to-ports) follow E-FW-18's own test (portBearing in
// internal/schema/firewall/validate.go): shown when a service is named, or when every protocol in the list has
// ports. TCP's own matches (tcp-flags, tcp-mss) are shown unless the list names protocols and none is TCP, as nft
// takes a TCP match with no protocol and implies it, so a working rule with tcp-flags and no protocol keeps them
// in sight. A field that holds a value is always shown (form.ts, shown).

/** The protocols E-FW-18 counts as having ports, by name and number. */
export const PORTED = ['tcp', 'udp', 'sctp', 'udplite', 'dccp', '6', '17', '132', '136', '33'];
const TCP = ['tcp', '6'];
const PORT_FIELDS = new Set(['src-port', 'dst-port', 'to-ports']);
const TCP_FIELDS = new Set(['tcp-flags', 'tcp-mss']);

export function fwRuleApplies(o: ObjectMeta): boolean {
  const fs = o.fields ?? [];
  return fs.some((f) => f.name === 'protocol' && f.type.kind === 'list') && fs.some((f) => f.name === 'dst-service');
}

const items = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : typeof v === 'string' && v ? [v] : []);
const has = (v: unknown) => items(v).length > 0;

/** Whether the rule hides this field, given the row's values. */
export function fwHidden(o: ObjectMeta, f: FieldMeta, values: Row): boolean {
  if (!PORT_FIELDS.has(f.name) && !TCP_FIELDS.has(f.name)) return false;
  if (!fwRuleApplies(o)) return false;
  const protos = items(values.protocol);
  if (PORT_FIELDS.has(f.name)) {
    if (has(values['dst-service']) || has(values['src-service'])) return false;
    return protos.length === 0 || !protos.every((p) => PORTED.includes(p));
  }
  return protos.length > 0 && !protos.some((p) => TCP.includes(p));
}

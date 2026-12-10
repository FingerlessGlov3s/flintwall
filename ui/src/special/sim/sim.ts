import { parseAddr } from '../../ip/ip';

// The simulator's form and answer, apart from the window (04-firewall.md, Debug tools): the packet as the action's
// arguments, checked for what the core would refuse, so the form says it before asking; and the answer's parts in
// the order a packet meets them.

export interface Form {
  src: string;
  dst: string;
  proto: string;
  sport: string;
  dport: string;
  service: string;
  serviceSide: 'dst' | 'src';
  'icmp-type': string;
  'in-interface': string;
  'out-interface': string;
  mark: string;
  ttl: string;
  against: 'running' | 'candidate';
  /** Where the packet comes from: a host, arriving on in-interface, or the box itself. Never left to a default the
   * answer does not show. */
  origin: 'host' | 'box';
}

export const emptyForm = (): Form => ({ src: '', dst: '', proto: 'tcp', sport: '', dport: '', service: '', serviceSide: 'dst', 'icmp-type': '', 'in-interface': '', 'out-interface': '', mark: '', ttl: '', against: 'running', origin: 'host' });

export type FormError = 'in-interface' | 'src' | 'dst' | 'family' | 'proto' | 'port' | 'mark' | 'ttl' | 'service-port' | 'candidate';

const intIn = (s: string, lo: number, hi: number) => /^\d+$/.test(s.trim()) && Number(s) >= lo && Number(s) <= hi;

/** The action's arguments for a form, or what is wrong with it. Empty fields are left out; numbers go as numbers. */
export function toArgs(f: Form, candidate: string): { args: Record<string, string | number> } | { error: FormError } {
  const src = parseAddr(f.src);
  const dst = parseAddr(f.dst);
  if (!src) return { error: 'src' };
  if (!dst) return { error: 'dst' };
  if (src.v6 !== dst.v6) return { error: 'family' };
  const args: Record<string, string | number> = { src: f.src.trim().replace(/^\[|\]$/g, ''), dst: f.dst.trim().replace(/^\[|\]$/g, '') };
  const svc = f.service.trim();
  if (svc) {
    args[f.serviceSide === 'dst' ? 'dst-service' : 'src-service'] = svc;
    // A service says its own ports on its side; the other side's port may still be given.
    if ((f.serviceSide === 'dst' && f.dport.trim()) || (f.serviceSide === 'src' && f.sport.trim())) return { error: 'service-port' };
  } else {
    if (!f.proto.trim()) return { error: 'proto' };
    args.proto = f.proto.trim();
  }
  for (const k of ['sport', 'dport'] as const) {
    if (!f[k].trim()) continue;
    if (!intIn(f[k], 0, 65535)) return { error: 'port' };
    args[k] = Number(f[k]);
  }
  if (f.mark.trim()) {
    if (!intIn(f.mark, 0, 4294967295)) return { error: 'mark' };
    args.mark = Number(f.mark);
  }
  if (f.ttl.trim()) {
    if (!intIn(f.ttl, 1, 255)) return { error: 'ttl' };
    args.ttl = Number(f.ttl);
  }
  for (const k of ['icmp-type', 'out-interface'] as const) if (f[k].trim()) args[k] = f[k].trim();
  // A host's packet arrives on an interface, which decides its zone; the box's own has none.
  if (f.origin === 'host') {
    if (!f['in-interface'].trim()) return { error: 'in-interface' };
    args['in-interface'] = f['in-interface'].trim();
  }
  if (f.against === 'candidate') {
    if (!candidate) return { error: 'candidate' };
    args.candidate = candidate;
  }
  return { args };
}

/** A packet given by another window (an event's), as the form holds it. */
export function fromPacket(p: Record<string, string>): Form {
  const f = emptyForm();
  for (const k of Object.keys(f) as (keyof Form)[]) if (typeof p[k] === 'string') (f as unknown as Record<string, string>)[k] = p[k];
  if (p.origin !== 'box' && p.origin !== 'host') f.origin = 'host';
  return f;
}

export interface Answer {
  route?: string;
  gateway?: string;
  'from-zone'?: string;
  'to-zone'?: string;
  pair?: string;
  tracking?: string;
  'rows-checked'?: string[] | null;
  rule?: string;
  verdict?: string;
  'dst-nat-rule'?: string;
  'translated-dst'?: string;
  'src-nat-rule'?: string;
  'translated-src'?: string;
  note?: string;
  'may-match'?: string[] | null;
  'unresolved-hostnames'?: string[] | null;
  path?: string[] | null;
  proto?: string;
  sport?: number;
  dport?: number;
  'icmp-type'?: string;
}

/** One answer, or a service's several: each is one packet of the service. */
export function answers(out: Answer & { answers?: Answer[]; service?: string }): Answer[] {
  return Array.isArray(out.answers) ? out.answers : [out];
}

/** The verdict as the action tag draws it: accept, drop or reject, whatever words the core used around it. */
export function verdictWord(v: string | undefined): string {
  const s = (v ?? '').toLowerCase();
  if (s.startsWith('accept')) return 'accept';
  if (s.startsWith('reject')) return 'reject';
  if (s.startsWith('drop') || s.startsWith('deny')) return 'drop';
  return s;
}

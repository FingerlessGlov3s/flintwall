// Addresses as the firewall's windows read them: either family, parsed to a number so a prefix test and an
// equality hold however the address was written (2001:db8::1 and 2001:0db8:0:0::1 are one address), written back
// in RFC 5952 form, and with a port as [addr]:port for IPv6 (06-webui.md, Long addresses). Nothing here looks
// anything up: it is the text and the arithmetic.

export interface Addr {
  v6: boolean;
  /** The address as a number: 32 bits for IPv4, 128 for IPv6. */
  n: bigint;
}

export interface Prefix extends Addr {
  bits: number;
}

function parse4(s: string): bigint | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    // No leading zeros (01 is octal to some parsers) and no empty part, as Go's netip refuses both.
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = (n << 8n) | BigInt(v);
  }
  return n;
}

function parse6(s: string): bigint | null {
  if (s.includes('%')) return null; // a zone is no address of ours
  let tail4: bigint | null = null;
  let body = s;
  const lastColon = s.lastIndexOf(':');
  if (s.slice(lastColon + 1).includes('.')) {
    tail4 = parse4(s.slice(lastColon + 1));
    if (tail4 === null) return null;
    body = `${s.slice(0, lastColon + 1)}0:0`;
  }
  const halves = body.split('::');
  if (halves.length > 2) return null;
  const words = (h: string) => (h === '' ? [] : h.split(':'));
  const head = words(halves[0]);
  const rest = halves.length === 2 ? words(halves[1]) : [];
  const total = head.length + rest.length;
  if (halves.length === 1 ? total !== 8 : total > 7) return null;
  const all = [...head, ...Array(8 - total).fill('0'), ...rest];
  let n = 0n;
  for (const w of all) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(w)) return null;
    n = (n << 16n) | BigInt(parseInt(w, 16));
  }
  if (tail4 !== null) n = (n & ~0xffffffffn) | tail4;
  return n;
}

/** An address of either family, or null. An IPv4-mapped IPv6 address is read as the IPv4 address it holds. */
export function parseAddr(s: string): Addr | null {
  const t = s.trim();
  if (t === '') return null;
  if (!t.includes(':')) {
    const n = parse4(t);
    return n === null ? null : { v6: false, n };
  }
  const n = parse6(t.replace(/^\[|\]$/g, ''));
  if (n === null) return null;
  if (n >> 32n === 0xffffn) return { v6: false, n: n & 0xffffffffn };
  return { v6: true, n };
}

/** A prefix (address/bits), or a single address as its host prefix. Host bits are cleared. */
export function parsePrefix(s: string): Prefix | null {
  const t = s.trim();
  const slash = t.indexOf('/');
  const a = parseAddr(slash < 0 ? t : t.slice(0, slash));
  if (!a) return null;
  const max = a.v6 ? 128 : 32;
  let bits = max;
  if (slash >= 0) {
    const b = t.slice(slash + 1);
    if (!/^(0|[1-9][0-9]{0,2})$/.test(b)) return null;
    bits = Number(b);
    if (bits > max) return null;
  }
  return { ...a, n: a.n & mask(a.v6, bits), bits };
}

function mask(v6: boolean, bits: number): bigint {
  const max = v6 ? 128 : 32;
  const all = (1n << BigInt(max)) - 1n;
  return bits === 0 ? 0n : (all >> BigInt(max - bits)) << BigInt(max - bits);
}

export function contains(p: Prefix, a: Addr): boolean {
  return p.v6 === a.v6 && (a.n & mask(a.v6, p.bits)) === p.n;
}

/** The first and last address of an alias entry: a prefix, a single address, or first-last. */
export function parseRange(s: string): { v6: boolean; lo: bigint; hi: bigint } | null {
  const t = s.trim();
  const dash = t.indexOf('-');
  if (dash > 0) {
    const a = parseAddr(t.slice(0, dash));
    const b = parseAddr(t.slice(dash + 1));
    if (!a || !b || a.v6 !== b.v6 || b.n < a.n) return null;
    return { v6: a.v6, lo: a.n, hi: b.n };
  }
  const p = parsePrefix(t);
  if (!p) return null;
  const max = p.v6 ? 128 : 32;
  return { v6: p.v6, lo: p.n, hi: p.n | ((1n << BigInt(max - p.bits)) - 1n) };
}

/** RFC 5952: lower case, no leading zeros, the longest run of two or more zero words as ::, the first if tied. */
export function formatAddr(a: Addr): string {
  if (!a.v6) return [24n, 16n, 8n, 0n].map((s) => String((a.n >> s) & 0xffn)).join('.');
  const w: number[] = [];
  for (let i = 7; i >= 0; i--) w.push(Number((a.n >> BigInt(i * 16)) & 0xffffn));
  let best = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (w[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && w[j] === 0) j++;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(':');
  if (best < 0) return hex(w);
  return `${hex(w.slice(0, best))}::${hex(w.slice(best + bestLen))}`;
}

/** The canonical text of an address, or the text as it was when it is not one. */
export function canonical(s: string): string {
  const a = parseAddr(s);
  return a ? formatAddr(a) : s;
}

/** An address with its port: [2001:db8::1]:443 for IPv6, 192.0.2.1:443 for IPv4, the address alone with no port. */
export function withPort(addr: string, port?: number | string | null): string {
  const p = port === undefined || port === null || port === '' || port === 0 ? '' : String(port);
  const a = canonical(addr);
  if (!p) return a;
  return a.includes(':') ? `[${a}]:${p}` : `${a}:${p}`;
}

/** An endpoint as the connection log writes it ("[addr]:port", "addr:port" or a bare address) split in two. */
export function splitEndpoint(s: string): { addr: string; port?: number } {
  const t = s.trim();
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(t);
  if (v6) return { addr: canonical(v6[1]), port: v6[2] ? Number(v6[2]) : undefined };
  const v4 = /^([0-9.]+):(\d+)$/.exec(t);
  if (v4) return { addr: v4[1], port: Number(v4[2]) };
  return { addr: canonical(t) };
}

const special: [string, string][] = [
  ['0.0.0.0/8', 'this-network'],
  ['10.0.0.0/8', 'private'],
  ['100.64.0.0/10', 'shared'],
  ['127.0.0.0/8', 'loopback'],
  ['169.254.0.0/16', 'link-local'],
  ['172.16.0.0/12', 'private'],
  ['192.168.0.0/16', 'private'],
  ['224.0.0.0/4', 'multicast'],
  ['240.0.0.0/4', 'reserved'],
  ['::/128', 'unspecified'],
  ['::1/128', 'loopback'],
  ['fc00::/7', 'private'],
  ['fe80::/10', 'link-local'],
  ['ff00::/8', 'multicast'],
];
const specialPrefixes = special.map(([p, k]) => [parsePrefix(p)!, k] as const);

/**
 * Why an address is not one to look up a country for: private, loopback, link-local, multicast and the like. An
 * empty answer is a global address, which the box's own database decides about (documentation ranges included,
 * as no database has them and its answer is "unknown", not a guess).
 */
export function localKind(a: Addr): string {
  for (const [p, k] of specialPrefixes) if (contains(p, a)) return k;
  return '';
}

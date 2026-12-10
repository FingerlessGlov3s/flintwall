// The Firewall rules window's pure parts (06-webui.md, Special windows; 04-firewall.md, Implicit rules are visible):
// which rules are in a zone pair, the rows a pair's section draws (the implicit rows the compiled chain has above and
// below the rules, the rules in the list's order, and the default action), and the moves that dragging a rule or the
// keyboard asks of the global ordered list.

export interface PairInfo {
  from: string;
  to: string;
  verdict?: string;
  explicit?: boolean;
  tracking?: string;
  offload?: string;
  'rule-count'?: number;
  'implicit-row-count'?: number;
  packets?: number;
  bytes?: number;
  'default-hits'?: number;
  findings?: string[] | null;
  note?: string;
  unreadable?: string[] | null;
}

export interface RuleRow {
  id: string;
  name?: string;
  from?: string;
  to?: string;
  action?: string;
  disabled?: boolean;
  comment?: string;
  'both-directions'?: boolean;
  [k: string]: unknown;
}

export interface RuleStatus {
  packets?: number;
  bytes?: number;
  pairs?: string[];
  owner?: string;
  dynamic?: boolean;
  'last-hit'?: string;
  'last-hit-within'?: number;
  'last-hit-since'?: string;
  'last-hit-before'?: boolean;
}

/** A line of a pair's compiled chain, as the pair's compile view gives it (A-4304). */
export interface ChainRow {
  tag: string;
  text: string;
  kind: 'implicit' | 'rule' | 'other';
  rule?: string;
  part?: string;
  folded?: boolean;
  counter?: string;
  packets?: number;
  bytes?: number;
  'last-hit'?: string;
  'last-hit-within'?: number;
  'last-hit-since'?: string;
  'last-hit-before'?: boolean;
}

export const pairKey = (from: string, to: string) => `${from}>${to}`;

/** A pair's findings, each distinct line once, so the chip's count is the number the window lists (A-5191). */
export const pairFindings = (p: { findings?: string[] | null }): string[] => [...new Set(p.findings ?? [])];

export function splitPair(key: string): { from: string; to: string } | null {
  const i = key.indexOf('>');
  if (i <= 0 || i === key.length - 1) return null;
  return { from: key.slice(0, i), to: key.slice(i + 1) };
}

/** A zone reference of a rule, as a name: zones are referred to by id, and self and any by their word. */
export const zoneName = (v: unknown, byId: Map<string, string>) => (typeof v === 'string' ? (byId.get(v) ?? v) : '');

/**
 * Whether a rule is in a pair. A rule the compiled table has placed says so in its pairs, which is the kernel's
 * order of things (narrowed by family, both directions, any); a rule not compiled yet (a pending one) is placed by
 * its from and to, any matching every zone but the box itself.
 */
export function inPair(r: RuleRow, st: RuleStatus | undefined, from: string, to: string, byId: Map<string, string>): boolean {
  if (st?.pairs) return st.pairs.includes(pairKey(from, to));
  const f = zoneName(r.from, byId);
  const tt = zoneName(r.to, byId);
  const fits = (a: string, b: string) => (a === b || (a === 'any' && b !== 'self')) as boolean;
  if (fits(f, from) && fits(tt, to)) return true;
  return !!r['both-directions'] && fits(f, to) && fits(tt, from);
}

/** The pairs a list shows: those with a policy row or a rule, or every pair when asked. One pair alone when filtered. */
export function shownPairs(pairs: PairInfo[], showAll: boolean, only?: string): PairInfo[] {
  if (only) return pairs.filter((p) => pairKey(p.from, p.to) === only);
  return pairs.filter((p) => showAll || p.explicit || (p['rule-count'] ?? 0) > 0);
}

export type SectionRow =
  | { kind: 'implicit'; row: ChainRow; at: 'head' | 'tail' }
  | { kind: 'rule'; rule: RuleRow; compiled: boolean | null }
  | { kind: 'compiled-only'; id: string }
  | { kind: 'default'; verdict: string; packets?: number; row?: ChainRow };

/**
 * A pair's section: the chain's implicit rows above its first rule line, the pair's rules in the list's order, any
 * rule the chain has that the list does not (an addon's), the implicit rows after the last rule line but the default,
 * and the default action last. Without the chain (not read yet, or no compile view), the rules and the default only.
 * compiled says whether a rule is in the chain: null when there is no chain to say.
 */
export function sectionRows(rules: RuleRow[], chain: ChainRow[] | null, verdict: string): SectionRow[] {
  const out: SectionRow[] = [];
  let tailDefault: ChainRow | undefined;
  if (chain) {
    const firstRule = chain.findIndex((c) => c.kind === 'rule');
    let lastRule = -1;
    chain.forEach((c, i) => c.kind === 'rule' && (lastRule = i));
    const head = firstRule < 0 ? chain : chain.slice(0, firstRule);
    const tail = firstRule < 0 ? [] : chain.slice(lastRule + 1);
    for (const c of head) {
      if (c.tag === 'implicit:default') tailDefault = c;
      else if (c.kind !== 'rule') out.push({ kind: 'implicit', row: c, at: 'head' });
    }
    const inChain = new Set(chain.filter((c) => c.kind === 'rule').map((c) => c.rule ?? ''));
    for (const r of rules) out.push({ kind: 'rule', rule: r, compiled: inChain.has(r.id) });
    const listed = new Set(rules.map((r) => r.id));
    for (const id of inChain) if (id && !listed.has(id)) out.push({ kind: 'compiled-only', id });
    for (const c of tail) {
      if (c.tag === 'implicit:default') tailDefault = c;
      else if (c.kind !== 'rule') out.push({ kind: 'implicit', row: c, at: 'tail' });
    }
  } else {
    for (const r of rules) out.push({ kind: 'rule', rule: r, compiled: null });
  }
  out.push({ kind: 'default', verdict, packets: tailDefault?.packets, row: tailDefault });
  return out;
}

export type Move = { id: string; before: string } | { id: string; after: string };

/**
 * Dropping rule id on rule target, in a pair's order: a rule dragged down goes after the one it is dropped on, and a
 * rule dragged up before it, so it lands where the pointer is. Nothing to do for a drop on itself or off the list.
 */
export function dropMove(order: string[], id: string, target: string): Move | null {
  const a = order.indexOf(id);
  const b = order.indexOf(target);
  if (a < 0 || b < 0 || a === b) return null;
  return a < b ? { id, after: target } : { id, before: target };
}

/** The keyboard's move: up goes before the rule above it in the pair, down after the one below. */
export function stepMove(order: string[], id: string, dir: -1 | 1): Move | null {
  const a = order.indexOf(id);
  const b = a + dir;
  if (a < 0 || b < 0 || b >= order.length) return null;
  return dir < 0 ? { id, before: order[b] } : { id, after: order[b] };
}

/**
 * Rows that count into one counter (the established rows of both directions, the ICMP errors rows of both
 * families): each later one mapped to the first, whose count is the counter's whole, so it is shown once and the
 * others say whose it is, never the same count twice to be added up.
 */
export function sharedWith(chain: ChainRow[]): Map<ChainRow, ChainRow> {
  const first = new Map<string, ChainRow>();
  const out = new Map<ChainRow, ChainRow>();
  for (const r of chain) {
    if (!r.counter) continue;
    const f = first.get(r.counter);
    if (f) out.set(r, f);
    else first.set(r.counter, r);
  }
  return out;
}

/** The implicit rows' catalogue words. */
export const IMPLICIT_WORDS = ['pair', 'established', 'invalid-drop', 'icmp-errors', 'record-zones', 'untracked-log', 'untracked-drop', 'nd', 'mld', 'default-record', 'management', 'dhcp', 'stateless'];

/** An implicit row's catalogue word, by its tag: implicit:established is established. */
export const implicitKind = (tag: string) => tag.replace(/^implicit:/, '');

/** A short summary of what a rule matches, from its fields, for the row. */
export function matchSummary(r: RuleRow): string {
  const parts: string[] = [];
  const list = (k: string) => (Array.isArray(r[k]) ? (r[k] as unknown[]).map(String).join(',') : typeof r[k] === 'string' && r[k] ? String(r[k]) : '');
  for (const [k, label] of [
    ['family', ''],
    ['protocol', ''],
    ['src-address', 'src '],
    ['src-alias', 'src '],
    ['dst-address', 'dst '],
    ['dst-alias', 'dst '],
    ['src-port', 'sport '],
    ['dst-port', 'dport '],
    ['dst-service', ''],
    ['src-service', 'from '],
    ['in-interface', 'in '],
    ['out-interface', 'out '],
  ] as const) {
    const v = list(k);
    if (v && !(k === 'family' && v === 'both')) parts.push(`${label}${v}`);
  }
  return parts.join(' ');
}

/** The pairs by their from zone, in the matrix's order of first appearance (06-webui.md, Firewall rules; A-4504). */
export function bySource(pairs: PairInfo[]): { zone: string; pairs: PairInfo[] }[] {
  const out: { zone: string; pairs: PairInfo[] }[] = [];
  for (const p of pairs) {
    let g = out.find((x) => x.zone === p.from);
    if (!g) out.push((g = { zone: p.from, pairs: [] }));
    g.pairs.push(p);
  }
  return out;
}

/**
 * Whether a rule matches the window's search: its name, comment, action, zones (by name) and what it matches,
 * every word of the search somewhere, case aside. An empty search matches every rule.
 */
export function ruleMatches(r: RuleRow, q: string, byId: Map<string, string>): boolean {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return true;
  const text = [r.name ?? '', r.comment ?? '', r.action ?? 'accept', zoneName(r.from, byId), zoneName(r.to, byId), matchSummary(r), r.disabled ? 'disabled' : ''].join(' ').toLowerCase();
  return words.every((w) => text.includes(w));
}

/** What a new rule is filled in with, from where it is added: a pair, or a from zone alone; nothing from nowhere. */
export function ruleFill(from: string | undefined, to: string | undefined, idOf: (zone: string) => string | undefined): Record<string, string> {
  const ref = (z: string | undefined) => (!z ? undefined : z === 'self' || z === 'any' ? z : idOf(z));
  const out: Record<string, string> = {};
  const f = ref(from);
  const t = ref(to);
  if (f) out.from = f;
  if (t) out.to = t;
  return out;
}

/** The pairs a rule list names, from and to by name, in the list's order: the window's pairs where the matrix is
 * not to be had. A rule of both directions names its reverse pair too. */
export function pairsOfRules(rules: RuleRow[], byId: Map<string, string>): PairInfo[] {
  const out: PairInfo[] = [];
  const add = (from: string, to: string) => from && to && !out.some((p) => p.from === from && p.to === to) && out.push({ from, to, explicit: true });
  for (const r of rules) {
    const f = zoneName(r.from, byId);
    const t = zoneName(r.to, byId);
    add(f, t);
    if (r['both-directions']) add(t, f);
  }
  return out;
}

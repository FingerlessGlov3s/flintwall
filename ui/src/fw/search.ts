import { contains, parseAddr, parsePrefix, splitEndpoint } from '../ip/ip';
import type { FwEvent, Source } from './model';

// The Firewall window's search, one syntax for the log, the connections and the history (06-webui.md, Firewall
// log). A query is terms separated by spaces, and an event must match every term:
//
//   key:value        src: dst: port: service: zone: rule: action: interface: country: as: nat: alias: kind:
//   key:a,b          any of the values
//   -key:value       negation, also !key:value
//   key:"two words"  a quoted value
//   word             free text, anywhere in the event
//
// Text values take * and ? as wildcards and are matched without regard to case. Addresses take an address, a
// prefix (CIDR) or a wildcard pattern of the address's text, in either family; an address is compared as an
// address, so 2001:db8::1 finds 2001:0db8:0:0::1. src: and dst: are the addresses as the client sent them,
// before NAT. A term on something a source does not record (NAT and countries on a log line) matches nothing,
// and its negation everything, and the window says so.

export const OPERATORS = ['src', 'dst', 'port', 'service', 'zone', 'rule', 'action', 'interface', 'country', 'as', 'nat', 'alias', 'kind'] as const;
export type Operator = (typeof OPERATORS)[number];

export interface Term {
  key: Operator | '';
  values: string[];
  neg: boolean;
  /** Where the term starts and ends in the query, for completion and for removing it. */
  start: number;
  end: number;
}

const isOp = (k: string): k is Operator => (OPERATORS as readonly string[]).includes(k);

/** Splits a value on commas that are not inside quotes, and takes the quotes off. */
function splitValues(v: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (const c of v) {
    if (c === '"') {
      q = !q;
      continue;
    }
    if (c === ',' && !q) {
      out.push(cur);
      cur = '';
      continue;
    }
    cur += c;
  }
  out.push(cur);
  return out.filter((x) => x !== '');
}

export function parseQuery(q: string): Term[] {
  const terms: Term[] = [];
  let i = 0;
  while (i < q.length) {
    while (i < q.length && /\s/.test(q[i])) i++;
    if (i >= q.length) break;
    const start = i;
    let inQ = false;
    while (i < q.length && (inQ || !/\s/.test(q[i]))) {
      if (q[i] === '"') inQ = !inQ;
      i++;
    }
    let tok = q.slice(start, i);
    let neg = false;
    if (tok.length > 1 && (tok[0] === '-' || tok[0] === '!')) {
      neg = true;
      tok = tok.slice(1);
    }
    const colon = tok.indexOf(':');
    const k = colon > 0 ? tok.slice(0, colon).toLowerCase() : '';
    if (colon > 0 && isOp(k)) terms.push({ key: k, values: splitValues(tok.slice(colon + 1)), neg, start, end: i });
    else terms.push({ key: '', values: splitValues(tok), neg, start, end: i });
  }
  return terms;
}

/** A wildcard pattern as a regular expression: * any run, ? one character, the rest literal; case ignored. */
export function wildcard(p: string): RegExp {
  const body = p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${body}$`, 'i');
}
const hasWild = (s: string) => /[*?]/.test(s);
const textIs = (pattern: string, have: string | undefined) => have !== undefined && have !== '' && wildcard(pattern).test(have);

/** What the search needs to know beyond the event: the contents of aliases, as ranges. */
export interface SearchContext {
  /** An alias's ranges, or null while they are not known (not loaded yet, or too many to load). */
  alias(name: string): { v6: boolean; lo: bigint; hi: bigint }[] | null;
}

export const noContext: SearchContext = { alias: () => null };

/** Whether an address value of a term matches an address. */
function addrIs(v: string, have: string): boolean {
  if (!have) return false;
  if (hasWild(v)) return wildcard(v).test(have);
  const ep = /^\[.*\]:\d+$|^[0-9.]+:\d+$/.test(v) ? splitEndpoint(v) : null;
  const p = parsePrefix(ep ? ep.addr : v);
  const a = parseAddr(have);
  return !!p && !!a && contains(p, a);
}

function addrPortIs(v: string, have: string, port: number | undefined): boolean {
  const ep = /^\[.*\]:\d+$|^[0-9.]+:\d+$/.test(v) ? splitEndpoint(v) : null;
  if (ep && ep.port !== undefined && ep.port !== port) return false;
  return addrIs(v, have);
}

function portIs(v: string, ports: (number | undefined)[]): boolean {
  const m = /^(\d+)(?:-(\d+))?$/.exec(v);
  if (!m) return false;
  const lo = Number(m[1]);
  const hi = m[2] ? Number(m[2]) : lo;
  return ports.some((p) => p !== undefined && p >= lo && p <= hi);
}

function zoneIs(v: string, e: FwEvent): boolean {
  const gt = v.indexOf('>');
  if (gt < 0) return textIs(v, e.from) || textIs(v, e.to);
  const f = v.slice(0, gt) || '*';
  const t = v.slice(gt + 1) || '*';
  return (f === '*' || textIs(f, e.from)) && (t === '*' || textIs(t, e.to));
}

function ifIs(v: string, e: FwEvent): boolean {
  const gt = v.indexOf('>');
  if (gt < 0) return textIs(v, e.inIf) || textIs(v, e.outIf);
  const f = v.slice(0, gt) || '*';
  const t = v.slice(gt + 1) || '*';
  return (f === '*' || textIs(f, e.inIf)) && (t === '*' || textIs(t, e.outIf));
}

const ACTIONS: Record<string, string> = { accept: 'accept', accepted: 'accept', allow: 'accept', drop: 'drop', dropped: 'drop', deny: 'drop', reject: 'reject', rejected: 'reject' };

function natIs(v: string, e: FwEvent): boolean {
  const w = v.toLowerCase();
  const n = e.nat;
  switch (w) {
    case 'none':
    case 'no':
      return n === 'none';
    case 'yes':
      return n === 'source' || n === 'destination' || n === 'both';
    case 'source':
    case 'src':
    case 'snat':
      return n === 'source' || n === 'both';
    case 'destination':
    case 'dst':
    case 'dnat':
      return n === 'destination' || n === 'both';
    case 'both':
      return n === 'both';
  }
  // Anything else names a NAT rule.
  return textIs(v, e.srcNatRule) || textIs(v, e.dstNatRule);
}

/** The History's kinds (A-4721): allowed is a connection the firewall let through, open one still tracked, denied an
 * attempt it dropped or rejected, packet a logged packet with no connection. A tracked connection is allowed and
 * open. */
export const KINDS = ['allowed', 'open', 'denied', 'packet'] as const;
function kindIs(v: string, e: FwEvent): boolean {
  const w = v.toLowerCase();
  if (e.source === 'conn') return w === 'allowed' || w === 'open';
  switch (w) {
    case 'allowed':
      return e.kind === 'connection';
    case 'open':
      return e.kind === 'connection' && e.state === 'open';
    case 'denied':
      return e.kind === 'denied';
    case 'packet':
      return e.kind === 'packet';
  }
  return false;
}

const asNorm = (s: string) => (/^\d+$/.test(s) ? `AS${s}` : s.toUpperCase());

function inAlias(ranges: { v6: boolean; lo: bigint; hi: bigint }[], have: string): boolean {
  const a = parseAddr(have);
  return !!a && ranges.some((r) => r.v6 === a.v6 && a.n >= r.lo && a.n <= r.hi);
}

/** The text free words are looked for in. */
function freeText(e: FwEvent): string[] {
  return [e.src, e.dst, e.xsrc, e.xdst, e.rule, e.from, e.to, e.inIf, e.outIf, e.proto, e.service, e.action, e.event, e.srcNatRule, e.dstNatRule, e.srcCountry, e.dstCountry, e.srcAS, e.dstAS, e.flags, e.tcpState]
    .concat([e.sport, e.dport].map((p) => (p === undefined ? undefined : String(p))))
    .filter((x): x is string => !!x);
}

/** Whether an operator means anything on a source: the log's packet lines record no NAT, no country, no AS. */
export function applies(k: Operator | '', s: Source): boolean {
  if (s !== 'log') return true;
  return !(k === 'nat' || k === 'country' || k === 'as');
}

/** One value of a term against an event, before negation. */
export function valueMatches(t: Term, v: string, e: FwEvent, ctx: SearchContext): boolean {
  switch (t.key) {
    case 'src':
      return addrPortIs(v, e.src, e.sport);
    case 'dst':
      return addrPortIs(v, e.dst, e.dport);
    case 'port':
      return portIs(v, [e.sport, e.dport]);
    case 'service':
      return textIs(v, e.service);
    case 'zone':
      return zoneIs(v, e);
    case 'rule':
      return textIs(v, e.rule);
    case 'action':
      return (ACTIONS[v.toLowerCase()] ?? v.toLowerCase()) === e.action;
    case 'interface':
      return ifIs(v, e);
    case 'country':
      return textIs(v, e.srcCountry) || textIs(v, e.dstCountry);
    case 'as':
      return textIs(asNorm(v), e.srcAS) || textIs(asNorm(v), e.dstAS);
    case 'nat':
      return natIs(v, e);
    case 'kind':
      return kindIs(v, e);
    case 'alias': {
      const r = ctx.alias(v);
      return !!r && (inAlias(r, e.src) || inAlias(r, e.dst));
    }
    case '': {
      const re = hasWild(v) ? wildcard(`*${v}*`) : null;
      const low = v.toLowerCase();
      return freeText(e).some((x) => (re ? re.test(x) : x.toLowerCase().includes(low)));
    }
  }
}

export function termMatches(t: Term, e: FwEvent, ctx: SearchContext): boolean {
  if (!applies(t.key, e.source)) return t.neg;
  const any = t.values.some((v) => valueMatches(t, v, e, ctx));
  return t.neg ? !any : any;
}

export function matches(terms: Term[], e: FwEvent, ctx: SearchContext = noContext): boolean {
  return terms.every((t) => termMatches(t, e, ctx));
}

/** What a query says that a person should know: a value that can't be what its key takes, a key that means nothing here. */
export function problemsOf(terms: Term[], source: Source): { term: Term; why: 'bad-address' | 'bad-port' | 'bad-action' | 'bad-kind' | 'not-recorded' | 'empty' }[] {
  const out: { term: Term; why: 'bad-address' | 'bad-port' | 'bad-action' | 'bad-kind' | 'not-recorded' | 'empty' }[] = [];
  for (const t of terms) {
    if (t.values.length === 0) out.push({ term: t, why: 'empty' });
    else if (!applies(t.key, source)) out.push({ term: t, why: 'not-recorded' });
    else if ((t.key === 'src' || t.key === 'dst') && t.values.some((v) => !hasWild(v) && !parsePrefix(/^\[.*\]:\d+$|^[0-9.]+:\d+$/.test(v) ? splitEndpoint(v).addr : v))) out.push({ term: t, why: 'bad-address' });
    else if (t.key === 'port' && t.values.some((v) => !/^\d+(-\d+)?$/.test(v))) out.push({ term: t, why: 'bad-port' });
    else if (t.key === 'action' && t.values.some((v) => !ACTIONS[v.toLowerCase()])) out.push({ term: t, why: 'bad-action' });
    else if (t.key === 'kind' && t.values.some((v) => !(KINDS as readonly string[]).includes(v.toLowerCase()))) out.push({ term: t, why: 'bad-kind' });
  }
  return out;
}

/** A value written so that it reads back as one value: quoted when it holds a space, a comma or a quote. */
export function quoteValue(v: string): string {
  return /[\s,"]/.test(v) ? `"${v.replace(/"/g, '')}"` : v;
}

/** The query with a term added: what click-to-filter does. A term already there is not added twice. */
export function addTerm(q: string, key: Operator | '', value: string, neg: boolean): string {
  const text = `${neg ? '-' : ''}${key ? `${key}:` : ''}${quoteValue(value)}`;
  const have = parseQuery(q);
  if (have.some((t) => t.key === key && t.neg === neg && t.values.length === 1 && t.values[0] === value)) return q;
  // The opposite term goes: including what was excluded replaces the exclusion.
  const opposite = have.find((t) => t.key === key && t.neg !== neg && t.values.length === 1 && t.values[0] === value);
  const base = opposite ? (q.slice(0, opposite.start) + q.slice(opposite.end)).replace(/\s+/g, ' ').trim() : q.trim();
  return base ? `${base} ${text}` : text;
}

/**
 * The filters a view can apply in the core, exactly as the search means them, so the core reads less: only a term
 * whose meaning the view's own filter has (one value, not negated, no wildcard). The search is applied to what
 * comes back as well, so a filter the core does not take changes nothing but the cost.
 */
export function pushdown(terms: Term[], source: Source, names: Names = {}): Record<string, string> {
  const out: Record<string, string> = {};
  // The core compares names exactly and the search ignores case: a name goes to the core only as one of the
  // box's own, written as the box writes it, so the core never leaves out a row the search would keep.
  const known = (set: Set<string> | undefined, v: string) => !!set?.has(v);
  for (const t of terms) {
    if (t.neg || t.values.length !== 1) continue;
    const v = t.values[0];
    if ((t.key === 'src' || t.key === 'dst') && !hasWild(v) && parsePrefix(v)) {
      if (source === 'conn') out[t.key === 'src' ? 'src-address' : 'dst-address'] = v;
      if (source === 'history') out[t.key] = v;
    }
    if (t.key === 'zone' && v.includes('>') && source !== 'log') {
      const [f, to] = v.split('>');
      if (f && f !== '*' && known(names.zones, f)) out['from-zone'] = f;
      if (to && to !== '*' && known(names.zones, to)) out['to-zone'] = to;
    }
    // A structured firewall line's object is its rule.
    if (t.key === 'rule' && source === 'log' && known(names.rules, v)) out.object = v;
    if (t.key === 'rule' && source === 'history' && known(names.rules, v)) out.rule = v;
  }
  // The History's kinds, any of them, as the core takes them: kind:a,b is one term with both values.
  for (const t of terms) {
    if (t.key !== 'kind' || t.neg || source !== 'history') continue;
    const ks = t.values.map((v) => v.toLowerCase()).filter((v) => (KINDS as readonly string[]).includes(v));
    if (ks.length === t.values.length && !out.kind) out.kind = ks.join(',');
  }
  return out;
}

/** The box's own names, as it writes them, for pushdown. */
export interface Names {
  zones?: Set<string>;
  rules?: Set<string>;
}

/**
 * The kill action's arguments that end exactly the connections the search matches, or null when the search says
 * something kill cannot (a wildcard, a negation, free text, a port on either side, a country): then the window
 * kills the listed rows one by one instead, or refuses, and never kills more than was shown (fail closed).
 */
export function killArgs(terms: Term[]): Record<string, string | number | boolean> | null {
  // Typed as the action's arguments are: a port is a whole number and NAT a yes or no, never text, which the core
  // refuses (found in the lab: a port search's kill was a 400).
  const out: Record<string, string | number | boolean> = {};
  if (terms.length === 0) return null;
  for (const t of terms) {
    if (t.neg || t.values.length !== 1 || hasWild(t.values[0])) return null;
    const v = t.values[0];
    switch (t.key) {
      case 'src':
      case 'dst': {
        if (/^\[.*\]:\d+$|^[0-9.]+:\d+$/.test(v)) {
          const ep = splitEndpoint(v);
          out[`${t.key}-address`] = ep.addr;
          if (ep.port === undefined) return null;
          out[`${t.key}-port`] = ep.port;
        } else if (parsePrefix(v)) out[`${t.key}-address`] = v;
        else return null;
        break;
      }
      case 'zone': {
        if (!v.includes('>')) return null;
        const [f, to] = v.split('>');
        if (f && f !== '*') out['from-zone'] = f;
        if (to && to !== '*') out['to-zone'] = to;
        break;
      }
      case 'nat': {
        const w = v.toLowerCase();
        if (w === 'none' || w === 'no') Object.assign(out, { srcnat: false, dstnat: false });
        else if (w === 'both') Object.assign(out, { srcnat: true, dstnat: true });
        else if (w === 'source' || w === 'src' || w === 'snat') out.srcnat = true;
        else if (w === 'destination' || w === 'dst' || w === 'dnat') out.dstnat = true;
        else return null;
        break;
      }
      case 'action':
        // Every tracked connection was accepted: accept narrows nothing, and anything else matches none.
        if ((ACTIONS[v.toLowerCase()] ?? '') !== 'accept') return null;
        break;
      default:
        return null;
    }
  }
  return Object.keys(out).length ? out : null;
}

/** Words completion offers for each key. */
export type Vocab = Partial<Record<Operator, string[]>>;

/** Completion at the cursor: the operators while a key is typed, then the key's values. */
export function complete(q: string, cursor: number, vocab: Vocab): { from: number; to: number; options: string[] } {
  let s = cursor;
  while (s > 0 && !/\s/.test(q[s - 1])) s--;
  const word = q.slice(s, cursor);
  const lead = word.startsWith('-') || word.startsWith('!') ? word[0] : '';
  const w = word.slice(lead.length);
  const colon = w.indexOf(':');
  if (colon < 0) {
    const opts = OPERATORS.filter((o) => o.startsWith(w.toLowerCase())).map((o) => `${lead}${o}:`);
    return { from: s, to: cursor, options: opts };
  }
  const k = w.slice(0, colon).toLowerCase();
  if (!isOp(k)) return { from: s, to: cursor, options: [] };
  const typed = w.slice(colon + 1);
  const lastComma = typed.lastIndexOf(',');
  const done = typed.slice(0, lastComma + 1);
  const part = typed.slice(lastComma + 1).toLowerCase();
  const fixed: Partial<Record<Operator, string[]>> = { action: ['accept', 'drop', 'reject'], nat: ['none', 'source', 'destination', 'both', 'yes'], kind: [...KINDS] };
  const pool = [...new Set([...(fixed[k] ?? []), ...(vocab[k] ?? [])])];
  const options = pool
    .filter((v) => v.toLowerCase().startsWith(part))
    .slice(0, 50)
    .map((v) => `${lead}${k}:${done}${quoteValue(v)}`);
  return { from: s, to: cursor, options };
}

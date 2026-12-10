import { parseAddr, withPort } from '../ip/ip';
import { localTime } from '../schema/status';
import { fromConn, fromHistory, fromLog, pairText, type FwEvent } from './model';

// Event details' pure parts: the one-line headline, the whole event as text to copy, a rule filled in from an event
// for review, and the lists a details window steps through (06-webui.md, Event details).

const word: Record<string, string> = { accept: 'ACCEPT', drop: 'DROP', reject: 'REJECT' };

/** What happened, in one line: "DROP https from 192.0.2.10 to 198.51.100.20". */
export function headline(e: FwEvent): string {
  const act = word[e.action] ?? (e.action ? e.action.toUpperCase() : e.source === 'conn' ? 'CONNECTION' : 'EVENT');
  return [act, headlineRest(e)].filter(Boolean).join(' ');
}

/**
 * The headline without its action, for a header that shows the action once as its badge beside it
 * ("https from 192.0.2.10 to 198.51.100.20"), so the action is never said twice (A-4482).
 */
export function headlineRest(e: FwEvent): string {
  const what = e.service ?? (e.proto ? `${e.proto}${e.dport !== undefined ? `/${e.dport}` : ''}` : '');
  return [what, e.src ? `from ${e.src}` : '', e.dst ? `to ${e.dst}` : ''].filter(Boolean).join(' ');
}

/** The word a header's badge shows for an action: the action itself, or what the record is when it has none. */
export function actionWord(e: FwEvent): string {
  // A History row's badge is its decision, as its list shows it (A-4721).
  if (e.source === 'history' && e.decision) return e.state === 'open' ? 'OPEN' : e.decision === 'denied' ? 'DENIED' : 'ALLOWED';
  return word[e.action] ?? (e.action ? e.action.toUpperCase() : e.source === 'conn' ? 'CONNECTION' : 'EVENT');
}

/** The second line: the pair, what decided it, and when. */
export function subline(e: FwEvent): string {
  const by = e.rule ? (e.rule.startsWith('default') ? 'by default action' : `by rule ${e.rule}`) : 'by an unknown rule';
  const when = e.time === undefined ? '' : localTime(new Date(e.time).toISOString());
  return [pairText(e).replace('>', ' > '), by, when].filter(Boolean).join(', ');
}

/** The whole event as text, for a ticket or a chat: every value it has, one a line, the row as sent at the end. */
export function asText(e: FwEvent): string {
  const lines = [headline(e), subline(e), ''];
  const add = (k: string, v: unknown) => {
    if (v !== undefined && v !== null && v !== '') lines.push(`${k.padEnd(16)} ${v}`);
  };
  add('source', e.source === 'log' ? 'packet log' : e.source === 'conn' ? 'tracked connection' : 'history');
  add('decision', e.decision);
  add('kind', e.kind);
  add('state', e.state);
  add('action', e.action);
  add('from zone', e.from);
  add('to zone', e.to);
  add('rule', e.rule);
  add('interfaces', e.inIf || e.outIf ? `${e.inIf || '-'} > ${e.outIf || '-'}` : '');
  add('protocol', e.proto);
  add('source', e.src ? withPort(e.src, e.sport) : '');
  add('destination', e.dst ? withPort(e.dst, e.dport) : '');
  add('translated src', e.xsrc ? withPort(e.xsrc, e.xsport) : '');
  add('translated dst', e.xdst ? withPort(e.xdst, e.xdport) : '');
  add('nat', e.nat);
  add('source nat', e.srcNatRule);
  add('dest nat', e.dstNatRule);
  add('service', e.service);
  add('src country', e.srcCountry);
  add('dst country', e.dstCountry);
  add('src as', e.srcAS);
  add('dst as', e.dstAS);
  add('event', e.event);
  add('flags', e.flags);
  add('tcp state', e.tcpState);
  add('bytes', e.bytes);
  add('packets', e.packets);
  add('connection id', e.connectionId);
  add('commit', e.commit);
  add('log prefix', e.logPrefix);
  add('kernel line', e.logText);
  lines.push('', JSON.stringify(e.raw));
  return lines.join('\n');
}

/** An event back from what a details window keeps of it: the source and the row as sent. */
export function revive(arg: { source: string; raw: Record<string, unknown> }): FwEvent | null {
  if (!arg?.raw || typeof arg.raw !== 'object') return null;
  if (arg.source === 'log') return fromLog(arg.raw);
  if (arg.source === 'conn') return fromConn(arg.raw);
  if (arg.source === 'history') return fromHistory(arg.raw);
  return null;
}

export interface RuleFill {
  from?: string;
  to?: string;
  action: string;
  'src-address'?: string[];
  'dst-address'?: string[];
  protocol?: string[];
  'dst-port'?: string[];
  'dst-service'?: string[];
  comment: string;
}

/**
 * A rule filled in from an event, for review: "allow" takes its zones, addresses and service; "block" its zones and
 * source. Zones are references, given by the zone's id. Nothing is staged by this: the rule opens in a form, which
 * stages it only when the user adds it, and the user commits it (06-webui.md, Actions never change anything).
 */
export function ruleFrom(e: FwEvent, kind: 'allow' | 'block', zoneId: (name: string) => string | undefined): RuleFill {
  const from = e.from ? zoneId(e.from) ?? (e.from === 'self' ? 'self' : undefined) : undefined;
  const to = e.to ? zoneId(e.to) ?? (e.to === 'self' ? 'self' : undefined) : undefined;
  const at = e.time === undefined ? '' : ` at ${new Date(e.time).toISOString()}`;
  if (kind === 'block') return { from, to, action: 'drop', 'src-address': e.src ? [e.src] : undefined, comment: `Block ${e.src}, from an event${at}` };
  const out: RuleFill = { from, to, action: 'accept', 'src-address': e.src ? [e.src] : undefined, 'dst-address': e.dst ? [e.dst] : undefined, comment: `Allow ${headline(e).replace(/^\S+ /, '')}${at}` };
  if (e.service) out['dst-service'] = [e.service];
  else if (e.proto) {
    out.protocol = [e.proto === 'icmpv6' ? 'ipv6-icmp' : e.proto];
    if (e.dport !== undefined && (e.proto === 'tcp' || e.proto === 'udp' || e.proto === 'sctp')) out['dst-port'] = [String(e.dport)];
  }
  return out;
}

// The lists details windows step through, by the window they were opened from. A list that has gone (its window
// closed or reloaded) leaves the steps off, said so.
const lists = new Map<number, () => FwEvent[]>();
export const registerList = (winId: number, read: () => FwEvent[]) => {
  lists.set(winId, read);
  return () => void lists.delete(winId);
};
export function neighbour(listWin: number | undefined, key: string, source: string, step: -1 | 1): FwEvent | null | undefined {
  if (listWin === undefined) return undefined;
  const read = lists.get(listWin);
  if (!read) return undefined;
  const l = read();
  const i = l.findIndex((x) => x.key === key && x.source === source);
  if (i < 0) return null;
  return l[i + step] ?? null;
}

/** The commit in force at a time: the newest applied one at or before it, from the history, newest first. */
export function commitAt(history: { rev: number; time: string; status: string }[], at: number): { rev: number; time: string } | null {
  for (const h of history) if (h.status === 'applied' && Date.parse(h.time) <= at) return h;
  return null;
}

/** The NAT rows the box has, as a note needs them: the fields that say what a row translates and where it matches. */
export type NatRow = Record<string, unknown>;

const SRC_SIDE = ['masquerade', 'source-nat'];
const DST_SIDE = ['dest-nat', 'redirect'];

/** A row's list-or-string field as words: "!lan0" is a negation, an empty field says nothing. */
function listOf(v: unknown): string[] {
  return Array.isArray(v) ? v.map(String) : typeof v === 'string' && v ? [v] : [];
}

/** Whether a constraint holds for a value the event has. A value the event lacks never satisfies one. */
function holds(want: string[], have: string): boolean {
  if (!want.length) return true;
  if (!have) return false;
  const pos = want.filter((w) => !w.startsWith('!'));
  const neg = want.filter((w) => w.startsWith('!')).map((w) => w.slice(1));
  return !neg.includes(have) && (!pos.length || pos.includes(have));
}

/**
 * The enabled NAT rows that translate IPv4 only (family ipv4, which is the default) and that would match this
 * event's interfaces and zones, when the event is an IPv6 connection that was let through and not translated, and
 * no IPv6 or both row of the same kind matches it too. These are the rows to name in event details: the connection
 * went through without translation because the row is for IPv4 only. Empty for everything else, including a
 * connection that was refused, which nothing would translate (A-4428).
 */
export function ipv4OnlyNatRows(e: FwEvent, rows: NatRow[]): string[] {
  if (e.nat !== 'none' || e.action === 'drop' || e.action === 'reject' || e.event === 'connection-denied') return [];
  if (parseAddr(e.src)?.v6 !== true) return [];
  const matches = (r: NatRow) =>
    r.disabled !== true &&
    holds(listOf(r['in-interface']), e.inIf) &&
    holds(listOf(r['out-interface']), e.outIf) &&
    holds(listOf(r['in-zone']), e.from) &&
    holds(listOf(r['out-zone']), e.to);
  const kind = (r: NatRow) => (SRC_SIDE.includes(String(r.action)) ? 'src' : DST_SIDE.includes(String(r.action)) ? 'dst' : '');
  const fam = (r: NatRow) => (typeof r.family === 'string' && r.family ? r.family : 'ipv4');
  const names: string[] = [];
  for (const k of ['src', 'dst']) {
    const of = rows.filter((r) => kind(r) === k && matches(r));
    if (of.some((r) => fam(r) !== 'ipv4')) continue;
    for (const r of of) names.push(String(r.name || '(unnamed)'));
  }
  return names;
}

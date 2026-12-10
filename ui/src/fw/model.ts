import { canonical, splitEndpoint } from '../ip/ip';

// One event, whatever it came from: a firewall log line (/log, topic firewall), a tracked connection
// (/firewall/connection) or a connection log record (/firewall/connection-log). The three tabs of the Firewall
// window, its search and event details all read this one shape, so one search syntax works on all three
// (06-webui.md, Firewall log). A value a source does not record is left undefined, never filled with a guess:
// the log's packet lines carry no NAT and no country, a connection no packet length.

export type Source = 'log' | 'conn' | 'history';

export interface FwEvent {
  source: Source;
  /** The row's identity, from the view's key: a log entry's id, a connection's id, a record's sequence. */
  key: string;
  /** When it happened, in ms: a log line's or record's time, a connection's start where its age is known. */
  time?: number;
  /** accept, drop or reject; empty where the source says nothing about it. */
  action: string;
  from: string;
  to: string;
  rule: string;
  inIf: string;
  outIf: string;
  proto: string;
  src: string;
  sport?: number;
  dst: string;
  dport?: number;
  /** After NAT: the source the box sent from, the destination it really went to. */
  xsrc?: string;
  xsport?: number;
  xdst?: string;
  xdport?: number;
  /** none, source, destination or both; undefined where the source does not record it (log lines). */
  nat?: string;
  srcNatRule?: string;
  dstNatRule?: string;
  srcCountry?: string;
  dstCountry?: string;
  srcAS?: string;
  dstAS?: string;
  srcOrg?: string;
  dstOrg?: string;
  srcHost?: string;
  dstHost?: string;
  service?: string;
  /** A record's event (connection-start, -end, -denied), a log line's conntrack state. */
  event?: string;
  flags?: string;
  tcpState?: string;
  bytes?: number;
  packets?: number;
  origBytes?: number;
  replBytes?: number;
  origPackets?: number;
  replPackets?: number;
  origRate?: number;
  replRate?: number;
  timeout?: number;
  age?: number;
  duration?: number;
  connectionId?: string;
  commit?: number;
  /** How many: a denied record's packets, or a collapsed run of repeats. */
  count?: number;
  len?: number;
  ttl?: number;
  tcpFlags?: string;
  icmpType?: string;
  icmpCode?: string;
  mark?: string;
  offload?: boolean;
  ended?: string;
  severity?: string;
  /** A History row's kind: a connection allowed, an attempt denied, a logged packet with no connection, or a pushed
   * end record to fold into its start (A-4721). */
  kind?: 'connection' | 'denied' | 'packet' | 'end';
  /** allowed or denied: what the firewall did, whichever source said it. */
  decision?: string;
  /** A connection's state, open or ended, when the box knows it. */
  state?: string;
  /** The packet log also has this row's packets (a rule's or a pair's log setting): how many lines, and the first's
   * prefix and text, shown only in the details. */
  logged?: boolean;
  logLines?: number;
  logPrefix?: string;
  logText?: string;
  /** The row as the core sent it. */
  raw: Record<string, unknown>;
}

const str = (v: unknown) => (v === undefined || v === null ? '' : String(v));
const num = (v: unknown): number | undefined => {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  return undefined;
};
const opt = (v: unknown) => (str(v) === '' ? undefined : str(v));

/**
 * The fields of a log line, as the core writes them: key=value with spaces between, and a value that holds a space,
 * a quote, an equals sign or a backslash written as a Go string literal (logd.QuoteValue).
 */
export function parseFields(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  let i = 0;
  while (i < s.length) {
    while (s[i] === ' ') i++;
    const eq = s.indexOf('=', i);
    if (eq < 0) break;
    const k = s.slice(i, eq);
    i = eq + 1;
    let v = '';
    if (s[i] === '"') {
      i++;
      while (i < s.length && s[i] !== '"') {
        if (s[i] !== '\\') {
          v += s[i++];
          continue;
        }
        const c = s[i + 1];
        const simple: Record<string, string> = { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\', a: '\x07', b: '\b', f: '\f', v: '\v', "'": "'" };
        if (c in simple) {
          v += simple[c];
          i += 2;
        } else if (c === 'x' || c === 'u' || c === 'U') {
          const n = c === 'x' ? 2 : c === 'u' ? 4 : 8;
          const hex = s.slice(i + 2, i + 2 + n);
          v += /^[0-9a-fA-F]+$/.test(hex) && hex.length === n ? String.fromCodePoint(parseInt(hex, 16)) : '';
          i += 2 + n;
        } else if (/[0-7]/.test(c ?? '')) {
          v += String.fromCharCode(parseInt(s.slice(i + 1, i + 4), 8));
          i += 4;
        } else {
          i += 2;
        }
      }
      i++; // the closing quote
    } else {
      const sp = s.indexOf(' ', i);
      v = s.slice(i, sp < 0 ? s.length : sp);
      i = sp < 0 ? s.length : sp;
    }
    if (k) out[k] = v;
  }
  return out;
}

/** accept, drop or reject, from any of the words the sources use. */
export function normAction(v: string): string {
  const s = v.toLowerCase();
  if (s === 'accept' || s === 'accepted' || s === 'allow') return 'accept';
  if (s === 'drop' || s === 'dropped' || s === 'deny' || s === 'denied') return 'drop';
  if (s === 'reject' || s === 'rejected') return 'reject';
  return s;
}

function pair(zp: string): [string, string] {
  const i = zp.indexOf('->');
  if (i > 0) return [zp.slice(0, i), zp.slice(i + 2)];
  const j = zp.indexOf('>');
  if (j > 0) return [zp.slice(0, j), zp.slice(j + 1)];
  return [zp, ''];
}

/** A firewall log line, from /log. */
export function fromLog(row: Record<string, unknown>): FwEvent {
  const f = parseFields(str(row.fields));
  const [from, to] = pair(f['zone-pair'] ?? '');
  const t = Date.parse(str(row.time));
  return {
    source: 'log',
    key: str(row.id),
    time: Number.isNaN(t) ? undefined : t,
    action: normAction(f.action ?? ''),
    from,
    to,
    rule: f.rule ?? str(row.object),
    inIf: f.in ?? '',
    outIf: f.out ?? '',
    proto: f.proto ?? '',
    src: f.src ? canonical(f.src) : '',
    sport: num(f.spt),
    dst: f.dst ? canonical(f.dst) : '',
    dport: num(f.dpt),
    event: f.ct,
    len: num(f.len),
    ttl: num(f.ttl ?? f.hlim),
    tcpFlags: f.flags,
    icmpType: f.type,
    icmpCode: f.code,
    severity: opt(row.severity),
    logPrefix: f.prefix ?? (f.rule ? `fw:${(f['zone-pair'] ?? '').replace('->', '>')}:${f.rule}` : undefined),
    logText: opt(row.fields),
    raw: row,
  };
}

/** NAT as one word, from two yes/no. */
export function natWord(src: boolean, dst: boolean): string {
  return src && dst ? 'both' : src ? 'source' : dst ? 'destination' : 'none';
}

/** A tracked connection, from /firewall/connection. */
export function fromConn(row: Record<string, unknown>, now = Date.now()): FwEvent {
  const srcnat = row.srcnat === true;
  const dstnat = row.dstnat === true;
  const age = num(row.age);
  const ob = num(row['orig-bytes']);
  const rb = num(row['repl-bytes']);
  const op = num(row['orig-packets']);
  const rp = num(row['repl-packets']);
  return {
    source: 'conn',
    key: str(row['connection-id']),
    time: age === undefined ? undefined : now - age * 1000,
    action: 'accept',
    from: str(row['from-zone']),
    to: str(row['to-zone']),
    rule: str(row.rule),
    inIf: str(row['in-interface']),
    outIf: str(row['out-interface']),
    proto: str(row.protocol),
    // Only an ICMP connection has a type: 0 on any other is no type at all, and 0 is echo-reply's.
    icmpType: /^(icmp|icmpv6|ipv6-icmp)$/.test(str(row.protocol)) && num(row['icmp-type']) !== undefined ? String(num(row['icmp-type'])) : undefined,
    icmpCode: /^(icmp|icmpv6|ipv6-icmp)$/.test(str(row.protocol)) && num(row['icmp-code']) !== undefined ? String(num(row['icmp-code'])) : undefined,
    src: canonical(str(row['src-address'])),
    sport: num(row['src-port']),
    dst: canonical(str(row['dst-address'])),
    dport: num(row['dst-port']),
    // Replies come from where the connection really went (destination NAT), to where it really came from
    // (source NAT): the reply tuple is the translated one.
    xsrc: srcnat ? canonical(str(row['reply-dst-address'])) : undefined,
    xsport: srcnat ? num(row['reply-dst-port']) : undefined,
    xdst: dstnat ? canonical(str(row['reply-src-address'])) : undefined,
    xdport: dstnat ? num(row['reply-src-port']) : undefined,
    nat: natWord(srcnat, dstnat),
    srcNatRule: opt(row['src-nat-rule']),
    dstNatRule: opt(row['dst-nat-rule']),
    srcCountry: opt(row['src-country']),
    dstCountry: opt(row['dst-country']),
    srcAS: opt(row['src-as']),
    dstAS: opt(row['dst-as']),
    srcHost: opt(row['src-host']),
    dstHost: opt(row['dst-host']),
    service: opt(row.service),
    flags: str(row.flags),
    tcpState: opt(row['tcp-state']),
    bytes: num(row['total-bytes']),
    packets: op !== undefined && rp !== undefined ? op + rp : undefined,
    origBytes: ob,
    replBytes: rb,
    origPackets: op,
    replPackets: rp,
    origRate: num(row['orig-rate']),
    replRate: num(row['repl-rate']),
    timeout: num(row.timeout),
    age,
    connectionId: str(row['connection-id']),
    mark: opt(row['connection-mark']),
    offload: row.offload === true,
    raw: row,
  };
}

/** A History row (/firewall/history: a record or a packet log line, merged in the core), or a connection log record
 * (/firewall/connection-log), which the History's rows are a superset of. */
export function fromHistory(row: Record<string, unknown>): FwEvent {
  const s = splitEndpoint(str(row.src));
  const d = splitEndpoint(str(row.dst));
  const xs = row['translated-src'] ? splitEndpoint(str(row['translated-src'])) : undefined;
  const xd = row['translated-dst'] ? splitEndpoint(str(row['translated-dst'])) : undefined;
  const t = Date.parse(str(row.time));
  const ob = num(row['orig-bytes']);
  const rb = num(row['reply-bytes']);
  const op = num(row['orig-packets']);
  const rp = num(row['reply-packets']);
  const event = str(row.event);
  // A start or end record is of a connection the rules let in; a denied one says its verdict. A History row says its
  // action itself.
  const action = row.action ? normAction(str(row.action)) : row.verdict ? normAction(str(row.verdict)) : event === 'connection-denied' ? 'drop' : 'accept';
  const kindRaw = str(row.kind);
  const kind = kindRaw === 'connection' || kindRaw === 'denied' || kindRaw === 'packet' || kindRaw === 'end' ? kindRaw : event === 'connection-denied' ? 'denied' : event ? 'connection' : undefined;
  return {
    source: 'history',
    key: row.id !== undefined ? str(row.id) : str(row.sequence),
    time: Number.isNaN(t) ? undefined : t,
    action,
    from: str(row['from-zone']),
    to: str(row['to-zone']),
    rule: str(row.rule),
    inIf: str(row['in-interface']),
    outIf: str(row['out-interface']),
    proto: str(row.protocol),
    src: s.addr,
    sport: s.port,
    dst: d.addr,
    dport: d.port,
    xsrc: xs?.addr,
    xsport: xs?.port,
    xdst: xd?.addr,
    xdport: xd?.port,
    nat: opt(row.nat),
    srcNatRule: opt(row['src-nat-rule']),
    dstNatRule: opt(row['dst-nat-rule']),
    srcCountry: opt(row['src-country']),
    dstCountry: opt(row['dst-country']),
    srcAS: opt(row['src-as']),
    dstAS: opt(row['dst-as']),
    srcOrg: opt(row['src-org']),
    dstOrg: opt(row['dst-org']),
    event,
    bytes: ob !== undefined || rb !== undefined ? (ob ?? 0) + (rb ?? 0) : undefined,
    packets: op !== undefined || rp !== undefined ? (op ?? 0) + (rp ?? 0) : undefined,
    origBytes: ob,
    replBytes: rb,
    origPackets: op,
    replPackets: rp,
    duration: num(row.duration),
    connectionId: opt(row['connection-id']),
    commit: num(row.commit),
    count: num(row.count),
    ended: opt(row.ended),
    kind,
    decision: opt(row.decision) ?? (kind === 'denied' ? 'denied' : kind ? 'allowed' : undefined),
    state: opt(row.state),
    age: num(row.age),
    logged: row.logged === true,
    logLines: num(row['log-lines']),
    logPrefix: opt(row['log-prefix']),
    logText: opt(row['log-text']),
    len: num(row.len),
    ttl: num(row.ttl),
    tcpFlags: opt(row['tcp-flags']),
    icmpType: opt(row['icmp-type']),
    icmpCode: opt(row['icmp-code']),
    severity: opt(row['log-severity']),
    raw: row,
  };
}

/** The pair as the log writes it, FROM>TO, or the one zone a line names. */
export const pairText = (e: Pick<FwEvent, 'from' | 'to'>) => (e.from && e.to ? `${e.from}>${e.to}` : e.from || e.to);

/** Service names by protocol and destination port, for the sources that record only the port. */
export type ServiceIndex = Map<string, string>;
export const serviceKey = (proto: string, port: number) => `${proto.toLowerCase()}/${port}`;

export function withService(e: FwEvent, idx: ServiceIndex): FwEvent {
  if (e.service || e.dport === undefined || !e.proto) return e;
  const n = idx.get(serviceKey(e.proto, e.dport));
  return n ? { ...e, service: n } : e;
}

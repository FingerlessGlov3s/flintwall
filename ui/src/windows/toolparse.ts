// A tool's run, read as it comes (A-4855). The box streams a tool's own lines while it runs and returns the rows
// it parsed when it ends; the window shows a table and a summary from the first line, not the raw lines alone.
// These read the lines the core writes (recon/tool: ping's and arping's own output, the traceroute's hop lines,
// the bandwidth test's interval lines) with the same patterns the core parses them with; the rows the run returns
// at its end replace what was read on the way.

export interface PingRow {
  seq?: number;
  host?: string;
  name?: string;
  size?: number;
  ttl?: number;
  time?: number;
  status: string;
  error?: string;
  mtu?: number;
}

export interface PingSummary {
  sent?: number;
  received?: number;
  loss?: string;
  min?: string;
  avg?: string;
  max?: string;
}

const pingReply = /^(\d+) bytes from (\S+?)(?: \(([^)]+)\))?: icmp_seq=(\d+)(?: ttl=(\d+))?(?: time=([\d.]+) ms)?(.*)$/;
const pingError = /^From (\S+?)(?: \(([^)]+)\))?(?: icmp_seq=(\d+))? (.+)$/;
const pingMissing = /^no answer yet for icmp_seq=(\d+)/;
const pingTotals = /^(\d+) packets transmitted, (\d+) (?:packets )?received(?:, \+(\d+) (?:errors|duplicates))*,? ?(?:\+\d+ \w+, )?(\d+(?:\.\d+)?)% packet loss/;
const pingRTT = /^rtt min\/avg\/max\/mdev = ([\d.]+)\/([\d.]+)\/([\d.]+)/;
const arpingReply = /^(?:Unicast|Broadcast) (?:reply|request) from (\S+) \[([0-9A-Fa-f:]+)\]\s+([\d.]+)ms/;

/** A router's error words as the core writes them (recon/tool errorWord): "Destination Host Unreachable" is host-unreachable. */
export function errorWord(text: string): string {
  let s = text.toLowerCase();
  if (s.includes('frag needed') || s.includes('fragmentation needed')) return 'fragmentation-needed';
  if (s.includes('packet too big')) return 'packet-too-big';
  if (s.includes('time to live exceeded') || s.includes('hop limit exceeded') || s.includes('time exceeded')) return 'ttl-exceeded';
  s = s.replace(/destination /g, '').trim();
  const i = s.indexOf(' (');
  if (i > 0) s = s.slice(0, i);
  return s.replace(/[,:]/g, ' ').split(/\s+/).filter(Boolean).join('-');
}

/**
 * Adds a ping row, so that a probe shows once. A router's error for a probe and the timeout ping gives that same probe
 * up with are one probe: the error takes the place of the timeout, and a timeout after the error is not added.
 */
export function putPingRow(rows: PingRow[], r: PingRow): void {
  const lost = (x: PingRow) => x.status === 'timeout' || x.error !== undefined;
  if (r.seq !== undefined && lost(r)) {
    for (let i = rows.length - 1; i >= 0; i--) {
      const x = rows[i];
      if (x.seq !== r.seq || !lost(x)) continue;
      if (r.status !== 'timeout' && x.status === 'timeout') rows[i] = r;
      if (r.status === 'timeout' || x.status === 'timeout') return;
      break;
    }
  }
  rows.push(r);
}

/** Ping's lines as they came: a row a reply, a timeout or an error, and the totals when it printed them. */
export function readPing(lines: string[]): { rows: PingRow[]; sum: PingSummary; other: string[] } {
  const rows: PingRow[] = [];
  const sum: PingSummary = {};
  const other: string[] = [];
  const seen = new Set<number>();
  for (const raw of lines) {
    const l = raw.replace(/[\r ]+$/, '');
    if (!l) continue;
    let m: RegExpMatchArray | null;
    if ((m = l.match(pingReply))) {
      const seq = Number(m[4]);
      const row: PingRow = { seq, host: m[3] || m[2], size: Number(m[1]), status: 'ok' };
      if (m[3]) row.name = m[2];
      if (m[5]) row.ttl = Number(m[5]);
      if (m[6]) row.time = Number(m[6]);
      if (m[7].includes('DUP!') || seen.has(seq)) row.status = 'duplicate';
      seen.add(seq);
      rows.push(row);
    } else if ((m = l.match(pingMissing))) {
      putPingRow(rows, { seq: Number(m[1]), status: 'timeout' });
    } else if ((m = l.match(pingTotals))) {
      sum.sent = Number(m[1]);
      sum.received = Number(m[2]);
      sum.loss = m[4];
    } else if ((m = l.match(pingRTT))) {
      sum.min = m[1];
      sum.avg = m[2];
      sum.max = m[3];
    } else if ((m = l.match(arpingReply))) {
      rows.push({ seq: rows.length + 1, host: m[1], name: m[2], time: Number(m[3]), status: 'ok' });
    } else if ((m = l.match(pingError))) {
      const row: PingRow = { host: m[1], status: errorWord(m[4]), error: m[4] };
      if (m[3]) row.seq = Number(m[3]);
      putPingRow(rows, row);
    } else if (!l.startsWith('PING ') && !l.startsWith('---')) {
      other.push(l);
    }
  }
  return { rows, sum, other };
}

const num = (v: unknown): number | undefined => (typeof v === 'number' ? v : typeof v === 'string' && v !== '' && !Number.isNaN(Number(v)) ? Number(v) : undefined);
const str = (v: unknown): string | undefined => (v === undefined || v === null || v === '' ? undefined : String(v));

/** The rows and the totals a finished run returned, in the same shape. */
export function pingAnswer(out: Record<string, unknown>): { rows: PingRow[]; sum: PingSummary } {
  const all = (Array.isArray(out.lines) ? out.lines : []).filter((r): r is Record<string, unknown> => !!r && typeof r === 'object').map((r): PingRow => ({
    seq: num(r.seq),
    host: str(r['error-from']) ?? str(r.host),
    name: str(r.name) ?? str(r.mac),
    size: num(r.size),
    ttl: num(r.ttl),
    time: num(r.time),
    status: str(r.status) ?? 'ok',
    error: str(r['error-type']),
    mtu: num(r.mtu),
  }));
  const rows: PingRow[] = [];
  for (const r of all) putPingRow(rows, r);
  return { rows, sum: { sent: num(out.sent), received: num(out.received), loss: str(out['packet-loss']), min: str(out['min-rtt']), avg: str(out['avg-rtt']), max: str(out['max-rtt']) } };
}

/** The totals so far, from the rows read, until ping prints its own. */
export function pingSoFar(rows: PingRow[], sum: PingSummary): PingSummary {
  if (sum.sent !== undefined) return sum;
  const seqs = new Set(rows.filter((r) => r.seq !== undefined).map((r) => r.seq));
  const got = new Set(rows.filter((r) => r.status === 'ok').map((r) => r.seq));
  const times = rows.filter((r) => r.status === 'ok' && r.time !== undefined).map((r) => r.time!);
  const sent = seqs.size;
  const f = (n: number) => n.toFixed(3);
  return {
    sent,
    received: got.size,
    loss: sent ? String(Math.round(((sent - got.size) * 1000) / sent) / 10) : undefined,
    min: times.length ? f(Math.min(...times)) : undefined,
    avg: times.length ? f(times.reduce((a, b) => a + b, 0) / times.length) : undefined,
    max: times.length ? f(Math.max(...times)) : undefined,
  };
}

export interface Hop {
  hop: number;
  /** Who answered, in the order they did: a hop can answer from more than one address. */
  addresses: string[];
  names: string[];
  /** Each probe's round trip in milliseconds, or null for one with no answer. */
  times: (number | null)[];
  status: string;
  error?: string;
  /** With repeat: the hop's loss and latency. */
  loss?: string;
  sent?: number;
  last?: number;
  avg?: number;
  best?: number;
  worst?: number;
  stddev?: number;
}

const hopLine = /^\s*(\d+)\s+(.*)$/;
const statsLine = /^\s*(\d+)\s+(\S+)\s+loss\s+([\d.]+)%\s+sent (\d+)(?:\s+last ([\d.]+)\s+avg ([\d.]+)\s+best ([\d.]+)\s+worst ([\d.]+)\s+std-dev ([\d.]+))?/;

/** A traceroute's lines as they came: a hop a line, or with repeat the table of every hop, again each round. */
export function readTrace(lines: string[]): Hop[] {
  const hops = new Map<number, Hop>();
  for (const l of lines) {
    let m = l.match(statsLine);
    if (m) {
      const h: Hop = { hop: Number(m[1]), addresses: m[2] === '???' ? [] : [m[2]], names: [], times: [], status: m[5] ? 'reached' : 'timeout', loss: m[3], sent: Number(m[4]) };
      if (m[5]) Object.assign(h, { last: Number(m[5]), avg: Number(m[6]), best: Number(m[7]), worst: Number(m[8]), stddev: Number(m[9]) });
      hops.set(h.hop, h);
      continue;
    }
    m = l.match(hopLine);
    if (!m) continue;
    const h: Hop = { hop: Number(m[1]), addresses: [], names: [], times: [], status: 'timeout' };
    const rest = m[2];
    const err = rest.indexOf(' error: ') >= 0 || rest.startsWith('error: ');
    if (err) h.error = rest.replace(/^.*?error: /, '');
    for (const tok of rest.replace(/error: .*$/, '').split(/\s+/).filter(Boolean)) {
      if (tok === '*') h.times.push(null);
      else if (tok === 'ms') continue;
      else if (/^\d+(\.\d+)?$/.test(tok)) h.times.push(Number(tok));
      else if (/^![A-Z]$/.test(tok)) h.status = tok;
      else if (!h.addresses.includes(tok)) h.addresses.push(tok);
    }
    if (h.status === 'timeout' && h.times.some((x) => x !== null)) h.status = 'answered';
    if (err && !h.times.some((x) => x !== null)) h.status = 'error';
    hops.set(h.hop, h);
  }
  return [...hops.values()].sort((a, b) => a.hop - b.hop);
}

/** The hops a finished run returned: a row a probe (or a hop, with repeat), gathered by hop. */
export function traceAnswer(out: Record<string, unknown>): Hop[] {
  const hops = new Map<number, Hop>();
  for (const r of Array.isArray(out.lines) ? out.lines : []) {
    if (!r || typeof r !== 'object') continue;
    const x = r as Record<string, unknown>;
    const n = num(x.hop);
    if (n === undefined) continue;
    const h = hops.get(n) ?? { hop: n, addresses: [], names: [], times: [], status: 'timeout' };
    const a = str(x.address);
    if (a && !h.addresses.includes(a)) h.addresses.push(a);
    const nm = str(x.name);
    if (nm && !h.names.includes(nm)) h.names.push(nm);
    const st = str(x.status) ?? 'timeout';
    if (x.loss !== undefined) {
      Object.assign(h, { loss: str(x.loss), sent: num(x.sent), last: num(x.time), avg: num(x.avg), best: num(x.best), worst: num(x.worst), stddev: num(x['std-dev']) });
      h.status = st;
    } else {
      h.times.push(a ? (num(x.time) ?? null) : null);
      if (st === 'reached' || h.status === 'timeout' || st.startsWith('!')) h.status = st === 'timeout' && a ? 'answered' : st;
    }
    if (str(x.error)) h.error = str(x.error);
    hops.set(n, h);
  }
  return [...hops.values()].sort((a, b) => a.hop - b.hop);
}

export interface Interval {
  start: number;
  end: number;
  bytes?: string;
  rate: string;
  dir?: string;
  retr?: number;
  lost?: string;
}

const ivLine = /^\s*([\d.]+)-([\d.]+)\s+sec\s+(\S+ \S+)\s+(\S+ \S+)(?:\s+(\d+) retr)?(?:\s+(\d+\/\d+) lost)?(?:\s+(\S+))?\s*$/;

/** The bandwidth test's lines as they came: a row each second. */
export function readIntervals(lines: string[]): Interval[] {
  const out: Interval[] = [];
  for (const l of lines) {
    const m = l.match(ivLine);
    if (!m) continue;
    out.push({ start: Number(m[1]), end: Number(m[2]), bytes: m[3], rate: m[4], retr: m[5] ? Number(m[5]) : undefined, lost: m[6], dir: m[7] });
  }
  return out;
}

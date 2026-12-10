// A tool's run as it comes, read once a line (A-4916): the lines kept for "Output as it came", ping's totals counted
// for the whole run, its newest rows, and a traceroute's hops and their names. A continuous run goes on for hours, so
// everything here is bounded: the totals are counters, not a list, and the rows and lines kept are the newest.
// The run panel's state machine and when Enter runs the tool are here too, pure, for the tests (A-4910, A-4915).
import { errorWord, putPingRow, type Hop, type PingRow, type PingSummary } from './toolparse';

/** The newest rows a table keeps, and says so beyond. */
export const MAX_ROWS = 1000;
/** The newest lines "Output as it came" keeps. */
export const MAX_LINES = 5000;
/** How many sequence numbers are remembered, to tell a late or duplicate reply from a new probe. */
const SEQ_MEMORY = 4096;

/** Ping's totals so far, counted line by line. */
export interface PingCount {
  sent: number;
  received: number;
  duplicates: number;
  min?: number;
  max?: number;
  sum: number;
  timed: number;
}

/** A name a traceroute sent for an address, as it came. */
export interface NameMsg {
  hop?: number;
  address: string;
  name: string;
}

export interface Live {
  lines: string[];
  /** Lines let go from the front of `lines`. */
  linesDropped: number;
  /** Ping's rows, the newest MAX_ROWS, and how many were let go. */
  rows: PingRow[];
  rowsDropped: number;
  count: PingCount;
  /** Seq -> answered, for the newest SEQ_MEMORY probes. */
  seqs: Map<number, boolean>;
  /** Ping's own totals, when it printed them. */
  sum: PingSummary;
  other: string[];
  /** A traceroute's hops by number, and the names sent for addresses. */
  hops: Map<number, Hop>;
  names: Map<string, string>;
}

export function newLive(): Live {
  return { lines: [], linesDropped: 0, rows: [], rowsDropped: 0, count: { sent: 0, received: 0, duplicates: 0, sum: 0, timed: 0 }, seqs: new Map(), sum: {}, other: [], hops: new Map(), names: new Map() };
}

// The core's patterns (recon/tool), as toolparse.ts reads them.
const pingReply = /^(\d+) bytes from (\S+?)(?: \(([^)]+)\))?: icmp_seq=(\d+)(?: ttl=(\d+))?(?: time=([\d.]+) ms)?(.*)$/;
const pingError = /^From (\S+?)(?: \(([^)]+)\))?(?: icmp_seq=(\d+))? (.+)$/;
const pingMissing = /^no answer yet for icmp_seq=(\d+)/;
const pingTotalsLine = /^(\d+) packets transmitted, (\d+) (?:packets )?received(?:, \+(\d+) (?:errors|duplicates))*,? ?(?:\+\d+ \w+, )?(\d+(?:\.\d+)?)% packet loss/;
const pingRTT = /^r(?:tt|ound-trip) min\/avg\/max(?:\/mdev)? = ([\d.]+)\/([\d.]+)\/([\d.]+)/;
const arpingReply = /^(?:Unicast|Broadcast) (?:reply|request) from (\S+) \[([0-9A-Fa-f:]+)\]\s+([\d.]+)ms/;
const hopLine = /^\s*(\d+)\s+(.*)$/;
const statsLine = /^\s*(\d+)\s+(\S+)\s+loss\s+([\d.]+)%\s+sent (\d+)(?:\s+last ([\d.]+)\s+avg ([\d.]+)\s+best ([\d.]+)\s+worst ([\d.]+)\s+std-dev ([\d.]+))?/;
/** A name's own text line, which the name message carries: never a hop. */
const nameText = /^ {4}\S+ is \S+$/;

function seen(l: Live, seq: number, answered: boolean): boolean {
  const had = l.seqs.has(seq);
  if (!had) {
    l.count.sent++;
    if (l.seqs.size >= SEQ_MEMORY) l.seqs.delete(l.seqs.keys().next().value as number);
  }
  if (answered) l.seqs.set(seq, true);
  else if (!had) l.seqs.set(seq, false);
  return had;
}

function addRow(l: Live, r: PingRow) {
  putPingRow(l.rows, r);
  if (l.rows.length > MAX_ROWS) {
    const cut = l.rows.length - MAX_ROWS;
    l.rows.splice(0, cut);
    l.rowsDropped += cut;
  }
}

/** One of ping's lines into the totals and the rows. */
function pingLine(l: Live, raw: string) {
  const s = raw.replace(/[\r ]+$/, '');
  if (!s) return;
  let m: RegExpMatchArray | null;
  if ((m = s.match(pingReply))) {
    const seq = Number(m[4]);
    const row: PingRow = { seq, host: m[3] || m[2], size: Number(m[1]), status: 'ok' };
    if (m[3]) row.name = m[2];
    if (m[5]) row.ttl = Number(m[5]);
    if (m[6]) row.time = Number(m[6]);
    const was = l.seqs.get(seq);
    if (m[7].includes('DUP!') || was === true) {
      row.status = 'duplicate';
      l.count.duplicates++;
    } else {
      seen(l, seq, true);
      l.count.received++;
      if (row.time !== undefined) {
        l.count.min = l.count.min === undefined ? row.time : Math.min(l.count.min, row.time);
        l.count.max = l.count.max === undefined ? row.time : Math.max(l.count.max, row.time);
        l.count.sum += row.time;
        l.count.timed++;
      }
    }
    addRow(l, row);
  } else if ((m = s.match(pingMissing))) {
    seen(l, Number(m[1]), false);
    addRow(l, { seq: Number(m[1]), status: 'timeout' });
  } else if ((m = s.match(pingTotalsLine))) {
    l.sum.sent = Number(m[1]);
    l.sum.received = Number(m[2]);
    l.sum.loss = m[4];
  } else if ((m = s.match(pingRTT))) {
    l.sum.min = m[1];
    l.sum.avg = m[2];
    l.sum.max = m[3];
  } else if ((m = s.match(arpingReply))) {
    const seq = l.count.sent + 1;
    seen(l, seq, true);
    l.count.received++;
    addRow(l, { seq, host: m[1], name: m[2], time: Number(m[3]), status: 'ok' });
  } else if ((m = s.match(pingError))) {
    const row: PingRow = { host: m[1], status: errorWord(m[4]), error: m[4] };
    if (m[3]) {
      row.seq = Number(m[3]);
      seen(l, row.seq, false);
    }
    addRow(l, row);
  } else if (!s.startsWith('PING ') && !s.startsWith('---') && l.other.length < 50) {
    l.other.push(s);
  }
}

/** One of a traceroute's lines into its hops: a hop a line, or with repeat a hop's row of the round's table. */
function traceLine(l: Live, s: string) {
  if (nameText.test(s)) return;
  let m = s.match(statsLine);
  if (m) {
    const h: Hop = { hop: Number(m[1]), addresses: m[2] === '???' ? [] : [m[2]], names: [], times: [], status: m[5] ? 'reached' : 'timeout', loss: m[3], sent: Number(m[4]) };
    if (m[5]) Object.assign(h, { last: Number(m[5]), avg: Number(m[6]), best: Number(m[7]), worst: Number(m[8]), stddev: Number(m[9]) });
    l.hops.set(h.hop, h);
    return;
  }
  m = s.match(hopLine);
  if (!m) return;
  const h: Hop = { hop: Number(m[1]), addresses: [], names: [], times: [], status: 'timeout' };
  const rest = m[2];
  const err = rest.indexOf(' error: ') >= 0 || rest.startsWith('error: ');
  if (err) h.error = rest.replace(/^.*?error: /, '');
  for (const tok of rest.replace(/error: .*$/, '').split(/\s+/).filter(Boolean)) {
    if (tok === '*') h.times.push(null);
    else if (tok === 'ms') continue;
    else if (/^\d+(\.\d+)?$/.test(tok)) h.times.push(Number(tok));
    else if (/^![A-Z]?$/.test(tok)) h.status = tok;
    else if (!h.addresses.includes(tok)) h.addresses.push(tok);
  }
  if (h.status === 'timeout' && h.times.some((x) => x !== null)) h.status = 'answered';
  if (err && !h.times.some((x) => x !== null)) h.status = 'error';
  l.hops.set(h.hop, h);
}

/** What a run's stream says, one message: a line of text, a name, or both. */
export interface StreamMsg {
  text?: string;
  name?: NameMsg;
}

/** Feeds one message of a run into what is shown of it, for the tool at path. */
export function feed(l: Live, path: string, msg: StreamMsg) {
  if (typeof msg.text === 'string') {
    l.lines.push(msg.text);
    if (l.lines.length > MAX_LINES * 1.2) {
      const cut = l.lines.length - MAX_LINES;
      l.lines.splice(0, cut);
      l.linesDropped += cut;
    }
    if (path === '/tool/ping') pingLine(l, msg.text);
    else if (path === '/tool/traceroute') traceLine(l, msg.text);
  }
  if (msg.name && typeof msg.name.address === 'string' && typeof msg.name.name === 'string') l.names.set(msg.name.address, msg.name.name);
}

/** The lines kept, newest MAX_LINES. */
export const keptLines = (l: Live) => (l.lines.length > MAX_LINES ? l.lines.slice(-MAX_LINES) : l.lines);

/** A Live read from lines already had, for a result drawn from them. */
export function liveOf(path: string, lines: string[]): Live {
  const l = newLive();
  for (const text of lines) feed(l, path, { text });
  return l;
}

const f3 = (n: number) => n.toFixed(3);

/** Ping's totals now: its own once it printed them, else the counts. */
export function pingTotals(l: Live): PingSummary {
  if (l.sum.sent !== undefined) return l.sum;
  const c = l.count;
  return {
    sent: c.sent,
    received: c.received,
    loss: c.sent ? String(Math.round(((c.sent - c.received) * 1000) / c.sent) / 10) : undefined,
    min: c.min !== undefined ? f3(c.min) : undefined,
    avg: c.timed ? f3(c.sum / c.timed) : undefined,
    max: c.max !== undefined ? f3(c.max) : undefined,
  };
}

/** A traceroute's hops now, in order, each with the names sent for its addresses. */
export function traceHops(l: Live): Hop[] {
  return [...l.hops.values()].sort((a, b) => a.hop - b.hop).map((h) => withNames(h, l.names));
}

/** A hop with the names sent for its addresses added to the ones it had. */
export function withNames(h: Hop, names: Map<string, string>): Hop {
  const add = h.addresses.map((a) => names.get(a)).filter((x): x is string => !!x && !h.names.includes(x));
  return add.length ? { ...h, names: [...h.names, ...add] } : h;
}

// ------------------------------------------------------------------ the run panel's state

/** A run's state: idle (never ran), running, stopping (Stop pressed, waiting for what it has), done. */
export type RunState = 'idle' | 'running' | 'stopping' | 'done';
export type RunEvent = 'run' | 'stop' | 'end';

/** The next state. Run is refused while a run goes; Stop only stops a run that is going. */
export function nextRun(s: RunState, e: RunEvent): RunState {
  switch (e) {
    case 'run':
      return s === 'running' || s === 'stopping' ? s : 'running';
    case 'stop':
      return s === 'running' ? 'stopping' : s;
    case 'end':
      return s === 'running' || s === 'stopping' ? 'done' : s;
  }
}

/** Which control is in the Run button's place: Run, or Stop for a run that can be stopped. */
export function runControl(s: RunState, stoppable: boolean): 'run' | 'again' | 'stop' | 'busy' {
  if (s === 'running' || s === 'stopping') return stoppable ? 'stop' : 'busy';
  return s === 'done' ? 'again' : 'run';
}

/** What a key press in a run form is: enough of a KeyboardEvent to decide on. */
export interface EnterKey {
  key: string;
  shiftKey?: boolean;
  ctrlKey?: boolean;
  altKey?: boolean;
  metaKey?: boolean;
  isComposing?: boolean;
  defaultPrevented?: boolean;
  target: { tagName?: string; type?: string; closest?: (sel: string) => unknown; getAttribute?: (n: string) => string | null } | null;
}

/**
 * Whether Enter here runs the tool (A-4915): Enter alone, in a single-line field, not in a text area, a list field
 * (which takes Enter for its next value), a dropdown that is open, while text is being composed, or when the field
 * already used it; and never while a run goes.
 */
export function enterRuns(e: EnterKey, busy: boolean): boolean {
  if (busy || e.key !== 'Enter' || e.shiftKey || e.ctrlKey || e.altKey || e.metaKey || e.isComposing || e.defaultPrevented) return false;
  const t = e.target;
  if (!t || (t.tagName ?? '').toUpperCase() !== 'INPUT') return false;
  const type = (t.type ?? 'text').toLowerCase();
  if (['button', 'submit', 'reset', 'checkbox', 'radio', 'file'].includes(type)) return false;
  if (t.getAttribute?.('aria-expanded') === 'true') return false;
  if (t.closest?.('.fw-tags, [data-enter="own"], .ant-select, .ant-picker-dropdown')) return false;
  return true;
}

/** A name for a run, the caller's own, for its interrupt (A-4911): 128 random bits as 32 hex digits. */
export function runName(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

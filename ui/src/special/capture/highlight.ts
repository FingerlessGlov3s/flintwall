// Light colouring of tcpdump's own lines (06-webui.md, tcpdump): it picks out SYNs, SYN-ACKs, resets, FINs, ICMP
// errors and retransmits, and never changes the text. A line is cut into pieces whose text, joined, is the line
// exactly; a piece may carry a class. Pure, unit-tested.

export type Mark = 'syn' | 'synack' | 'rst' | 'fin' | 'icmperr' | 'retrans' | 'skipped';

export interface Piece {
  text: string;
  mark?: Mark;
}

/** The tcpdump flag sets, as tcpdump prints them inside "Flags [...]". */
function flagMark(flags: string): Mark | undefined {
  if (flags.includes('R')) return 'rst';
  if (flags.includes('S')) return flags.includes('.') ? 'synack' : 'syn';
  if (flags.includes('F')) return 'fin';
  return undefined;
}

// ICMP and ICMPv6 errors in tcpdump's words: unreachable of every kind, time exceeded, IPv6's packet too big and
// parameter problem, and IPv4's parameter problem; a redirect or an echo is not an error. Case as tcpdump prints them.
const ICMP_ERR = /\b(?:unreachable|time exceeded in-transit|packet too big|parameter problem|frag reassembly time exceeded)\b/;

/** The flow a line is about and its data's sequence range, for retransmits: "a.p > b.q: Flags [..], seq x:y". */
// Every shape tcpdump prints a TCP segment in (A-4348): "IP a.p > b.q: Flags", and with -i any "eth0  In  IP ...";
// with -e the link header comes first ("<mac> > <mac>, ethertype IPv4 (0x0800), length 74: a.p > b.q: Flags"); with
// -v IPv4 the addresses start a line of their own after "IP (tos ...)", and the checksum comes before seq; IPv6 with
// -v puts "(flowlabel ..., hlim ...)" between IP6 and the addresses. So the flow is found by its own shape, an
// address and port each side of ">" before ": Flags", and seq anywhere after the flags. A MAC has no ".port".
const FLOW = /(?:^|[\s(])([0-9A-Fa-f:.]+\.\d+) > ([0-9A-Fa-f:.]+\.\d+): Flags \[([^\]]*)\]/;
const SEQ = /\bseq (\d+)(?::(\d+))?/;

/**
 * Keeps what a stream has shown, so a TCP segment whose sequence range was seen before on the same flow is marked
 * a retransmit; a SYN or a FIN sent again with the same sequence is one too. tcpdump prints relative sequence numbers
 * after a flow's first packet, which are consistent within the flow, so this holds with or without -S.
 */
export class Retransmits {
  private seen = new Map<string, Set<string>>();
  private order: string[] = [];
  constructor(private readonly maxFlows = 4096) {}

  /** True when this line repeats a segment of its flow. */
  check(line: string): boolean {
    const m = FLOW.exec(line);
    if (!m) return false;
    const [, src, dst, flags] = m;
    const sq = SEQ.exec(line.slice(m.index + m[0].length));
    if (!sq) return false;
    const [, a, b] = sq;
    const carriesData = b !== undefined && Number(b) > Number(a);
    // What takes sequence space: data, a SYN and a FIN. A reset or a bare ACK sent twice is not a retransmit.
    const isSyn = flags.includes('S');
    const isFin = flags.includes('F');
    if (!carriesData && !isSyn && !isFin) return false;
    const flow = `${src}>${dst}`;
    const key = `${isSyn || isFin ? flags : ''}${a}:${b ?? ''}`;
    let s = this.seen.get(flow);
    if (!s) {
      s = new Set();
      this.seen.set(flow, s);
      this.order.push(flow);
      if (this.order.length > this.maxFlows) this.seen.delete(this.order.shift()!);
    }
    if (s.has(key)) return true;
    s.add(key);
    return false;
  }
}

/** The pieces of one line. With colour off it is the line, whole. skipped marks the stream's own notice. */
export function pieces(line: string, colour: boolean, retrans: boolean): Piece[] {
  if (!colour) return [{ text: line }];
  if (/^skipped \d+ lines$/.test(line)) return [{ text: line, mark: 'skipped' }];
  const out: Piece[] = [];
  const fm = /Flags \[([^\]]*)\]/.exec(line);
  const im = fm || !line.includes('ICMP') ? null : ICMP_ERR.exec(line);
  const at = fm ? fm.index : im ? im.index : -1;
  const len = fm ? fm[0].length : im ? im[0].length : 0;
  const mark: Mark | undefined = fm ? flagMark(fm[1]) : im ? 'icmperr' : undefined;
  if (mark && at >= 0) {
    if (at > 0) out.push({ text: line.slice(0, at) });
    out.push({ text: line.slice(at, at + len), mark });
    if (at + len < line.length) out.push({ text: line.slice(at + len) });
  } else out.push({ text: line });
  if (retrans) {
    // The whole line is marked: the class adds an underline-free tint, and the pieces inside keep theirs.
    return out.map((p) => ({ ...p, mark: p.mark ?? 'retrans' }));
  }
  return out;
}

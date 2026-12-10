// What the tcpdump window asks /tool/capture run for: the usual options as tcpdump names them, mapped to the
// action's arguments (settings/system.md, /tool/capture), and the pcap's name, chosen here so the window can fetch
// it whether the run ends by itself or by Stop. Pure, unit-tested.

export interface CaptureForm {
  interface: string;
  filter: string;
  /** -nn: no names for addresses or ports. Off asks the box to look names up, which the capture then sees. */
  nn: boolean;
  /** -e: the link-level header. */
  e: boolean;
  /** -v, -vv, -vvv. */
  verbosity: number;
  /** -X: the data in hex and ASCII. */
  x: boolean;
  /** Snap length: full (tcpdump's default), headers (192 bytes, enough for both families' headers), or a number. */
  snap: 'full' | 'headers' | number;
  direction: 'any' | 'rx' | 'tx';
  /** Limits: packets (0 none), seconds, and the pcap's size in MiB. */
  count: number;
  seconds: number;
  sizeMiB: number;
}

export const DEFAULT_FORM: CaptureForm = { interface: 'any', filter: '', nn: true, e: false, verbosity: 0, x: false, snap: 'full', direction: 'any', count: 0, seconds: 300, sizeMiB: 100 };

const pad = (n: number) => String(n).padStart(2, '0');

/** The pcap's name: the interface and the UTC time, in the characters a capture's name may hold (E-CAPTURE-4). */
export function pcapName(iface: string, at: Date): string {
  const ts = `${at.getUTCFullYear()}${pad(at.getUTCMonth() + 1)}${pad(at.getUTCDate())}T${pad(at.getUTCHours())}${pad(at.getUTCMinutes())}${pad(at.getUTCSeconds())}Z`;
  const base = iface.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '') || 'capture';
  return `${base.slice(0, 40)}-${ts}-web`;
}

/** The run's arguments. Only what differs from the action's own defaults is sent, as the CLI would type it. */
export function runArgs(f: CaptureForm, fileName: string): Record<string, unknown> {
  const a: Record<string, unknown> = { interface: f.interface.trim() || 'any', save: true, 'file-name': fileName };
  if (f.filter.trim()) a.filter = f.filter.trim();
  if (!f.nn) a['use-dns'] = true;
  if (f.e) a['link-header'] = true;
  if (f.verbosity > 0) a.verbosity = Math.min(3, Math.floor(f.verbosity));
  if (f.x) a.payload = f.e ? 'hex-with-link' : 'hex';
  if (f.snap === 'headers') a['only-headers'] = true;
  else if (typeof f.snap === 'number') a['max-packet-size'] = Math.max(64, Math.min(262144, Math.floor(f.snap)));
  if (f.direction !== 'any') a.direction = f.direction;
  if (f.count > 0) a.count = Math.floor(f.count);
  if (f.seconds !== 300) a.duration = `${Math.max(1, Math.min(3600, Math.floor(f.seconds)))}s`;
  if (f.sizeMiB !== 100) a['size-limit'] = `${Math.max(1, Math.floor(f.sizeMiB))}M`;
  return a;
}

/** The options as tcpdump's own flags, for the window's line of what runs. The core's command is the exact one. */
export function flagsOf(f: CaptureForm): string {
  const fl: string[] = [];
  if (f.nn) fl.push('-nn');
  if (f.e) fl.push('-e');
  if (f.verbosity > 0) fl.push(`-${'v'.repeat(Math.min(3, f.verbosity))}`);
  if (f.x) fl.push(f.e ? '-XX' : '-X');
  if (f.snap === 'headers') fl.push('-s 192');
  else if (typeof f.snap === 'number') fl.push(`-s ${f.snap}`);
  return fl.join(' ');
}

/** One line of the stream: {"text": ...}, {"result": ...} or {"error": ...}. */
export interface StreamMsg {
  text?: string;
  result?: Record<string, unknown>;
  error?: { message?: string; code?: string; field?: string };
}

/** Cuts a stream's bytes into its lines as they come; what is left is kept for the next chunk. */
export class NDJSON {
  private buf = '';
  private dec = new TextDecoder();
  push(chunk: Uint8Array, done = false): StreamMsg[] {
    this.buf += this.dec.decode(chunk, { stream: !done });
    const out: StreamMsg[] = [];
    let nl: number;
    while ((nl = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, nl);
      this.buf = this.buf.slice(nl + 1);
      if (!line.trim()) continue;
      try {
        out.push(JSON.parse(line) as StreamMsg);
      } catch {
        out.push({ error: { message: `a line of the stream is not JSON: ${line.slice(0, 80)}` } });
      }
    }
    return out;
  }
}

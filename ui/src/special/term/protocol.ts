// The terminal socket's protocol (session-auth.md, The terminal; internal/api/terminal.go), and the rules for what
// the page lets into it. Pure functions, unit-tested; the window uses them.

/** /rest/terminal on the page's own host, so the policy's connect-src 'self' covers it. */
export function terminalURL(loc: { protocol: string; host: string }, o: { rows: number; cols: number; term: string; candidate?: string }): string {
  const q = new URLSearchParams({ rows: String(o.rows), cols: String(o.cols), term: o.term });
  if (o.candidate) q.set('candidate', o.candidate);
  return `${loc.protocol === 'https:' ? 'wss:' : 'ws:'}//${loc.host}/rest/terminal?${q.toString()}`;
}

export type Control = { type: 'ping' } | { type: 'exit'; code: number } | { type: 'other' };

/** A text frame from the core: a ping, which is answered with a pong, or the exit with its code. */
export function parseControl(text: string): Control {
  try {
    const m = JSON.parse(text);
    if (m?.type === 'ping') return { type: 'ping' };
    if (m?.type === 'exit') return { type: 'exit', code: typeof m.code === 'number' ? m.code : -1 };
  } catch {
    /* not ours */
  }
  return { type: 'other' };
}

export const resizeFrame = (rows: number, cols: number) => JSON.stringify({ type: 'resize', rows, cols });
export const PONG = JSON.stringify({ type: 'pong' });

export interface Paste {
  /** What goes to the terminal. */
  text: string;
  /** How many lines it is: more than one runs each line as a command unless the program asked for bracketed paste and holds them. */
  lines: number;
  /** Control characters taken out: an escape or another C0 or C1 control in a paste could drive the terminal. */
  stripped: number;
}

// C0 controls but tab, line feed and carriage return; DEL; the C1 range; and the bidirectional and zero-width
// characters the text component removes from untrusted values (A-4252).
const PASTE_DROP = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;

/**
 * A paste as the terminal gets it: line ends made one (CR LF and LF are a CR, as a typed Enter is), control
 * characters dropped and counted. A trailing line end is kept, so "one command and Enter" is one line.
 */
export function cleanPaste(raw: string): Paste {
  let stripped = 0;
  const text = raw.replace(/\r\n|\n/g, '\r').replace(PASTE_DROP, () => (stripped++, ''));
  const body = text.endsWith('\r') ? text.slice(0, -1) : text;
  return { text, lines: body === '' ? 0 : body.split('\r').length, stripped };
}

/**
 * A paste of more than one line, or one that lost characters, is asked about before it goes in (A-4324). When the
 * program asked for bracketed paste it holds the lines itself and runs nothing until Enter (A-4429), so the question
 * is then for lost characters only; a program without it (a root shell) would run each line as it comes, and is asked.
 */
export const pasteNeedsAsk = (p: Paste, bracketed = false) => p.stripped > 0 || (p.lines > 1 && !bracketed);

export type KeyRoute = 'terminal' | 'copy' | 'paste' | 'webtop';

/**
 * Which keys the terminal takes (A-4324): all of them while it has focus, as a terminal must (Ctrl-C, Ctrl-K,
 * Ctrl-X, Tab, the arrows), except Ctrl+Shift combinations: Ctrl+Shift+C copies the selection, Ctrl+Shift+V
 * pastes, and every other Ctrl+Shift key is left to the webtop and the browser.
 */
export function keyRoute(e: { type: string; key: string; ctrlKey: boolean; shiftKey: boolean; altKey: boolean; metaKey: boolean }): KeyRoute {
  if (e.metaKey) return e.key.toLowerCase() === 'c' ? 'copy' : e.key.toLowerCase() === 'v' ? 'paste' : 'webtop';
  if (e.ctrlKey && e.shiftKey && !e.altKey) {
    const k = e.key.toLowerCase();
    if (k === 'c') return 'copy';
    if (k === 'v') return 'paste';
    return 'webtop';
  }
  return 'terminal';
}

/** The terminal type the CLI is told: what xterm.js emulates. */
export const TERM = 'xterm-256color';

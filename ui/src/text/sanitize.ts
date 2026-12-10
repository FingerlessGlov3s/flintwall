// What a value the box sends may hold that would change how the text around it reads. A value the schema
// marks untrusted (from a neighbour, a DHCP client, a PPP server, a container, a feed) loses these before it
// is shown (06-webui.md, Security). React escapes everything already; this is about what escaping leaves:
// characters that reorder or hide text, so "evil\u202Egnp.exe" can't read as "evilexe.png".

// Bidirectional controls: the embeddings, overrides and isolates, and the marks.
const BIDI = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
// Zero-width and invisible joiners and spaces, the word joiner, the invisible operators and the byte-order mark.
const ZERO_WIDTH = /[\u180E\u200B-\u200D\u2060-\u2064\uFEFF]/g;

export interface Sanitised {
  text: string;
  /** How many characters were taken out. Never silent: the text component marks a value that lost any. */
  removed: number;
}

export function sanitise(value: string): Sanitised {
  let removed = 0;
  const text = value.replace(BIDI, () => (removed++, '')).replace(ZERO_WIDTH, () => (removed++, ''));
  return { text, removed };
}

/** Any value as display text: null and undefined are empty, lists are joined, objects are JSON. */
export function displayText(v: unknown): string {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return wordsOf(v);
}

/**
 * Any value as words, never JSON text (A-4665): a list as its items, a record as its parts' names and values, a
 * part that is itself structured in brackets, and anything deeper counted. The one place a structured value becomes
 * a line of text, for a cell, a hover or a copy.
 */
export function wordsOf(v: unknown, depth = 0): string {
  if (v === undefined || v === null) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'boolean') return v ? 'yes' : 'no';
  if (typeof v === 'number' || typeof v === 'bigint') return String(v);
  if (Array.isArray(v)) return depth > 2 ? `${v.length} items` : v.map((x) => wordsOf(x, depth + 1)).join(', ');
  if (typeof v === 'object') {
    const e = Object.entries(v as Record<string, unknown>).filter(([, x]) => x !== undefined && x !== null && x !== '');
    if (depth > 2) return `${e.length} values`;
    const parts = e.map(([k, x]) => (x && typeof x === 'object' ? `${k} (${wordsOf(x, depth + 1)})` : `${k} ${wordsOf(x, depth + 1)}`));
    return parts.join(depth > 0 ? ', ' : '; ');
  }
  return String(v);
}

/**
 * A CSV cell that a spreadsheet would read as a formula starts with a quote (A-3464): =, +, -, @, a tab or a
 * carriage return.
 */
export function csvCell(v: string): string {
  const safe = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v;
  return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

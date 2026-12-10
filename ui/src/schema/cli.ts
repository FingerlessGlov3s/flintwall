import type { ActionMeta, FieldMeta, ObjectMeta, TypeMeta } from './types';

// Copy as CLI (06-webui.md, Object window): the command a form or a change is, written as the CLI and the text
// export write it (internal/commit/textio.go, internal/cli/objcmds.go), so what is learnt in the UI works in the
// CLI. A secret is never written: "field=" is what the CLI asks for with no echo (A-4266).

/** Go's strconv.Quote, which schema.QuoteWord uses: the escapes the CLI's parser reads back. */
export function goQuote(s: string): string {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    switch (ch) {
      case '"':
        out += '\\"';
        continue;
      case '\\':
        out += '\\\\';
        continue;
      case '\n':
        out += '\\n';
        continue;
      case '\r':
        out += '\\r';
        continue;
      case '\t':
        out += '\\t';
        continue;
      case '\u0007':
        out += '\\a';
        continue;
      case '\b':
        out += '\\b';
        continue;
      case '\f':
        out += '\\f';
        continue;
      case '\v':
        out += '\\v';
        continue;
    }
    if (c < 0x20 || c === 0x7f) out += '\\x' + c.toString(16).padStart(2, '0');
    // unicode.IsPrint: letters, marks, numbers, punctuation, symbols and the ASCII space; the rest is escaped.
    else if (ch !== ' ' && /[\p{C}\p{Z}]/u.test(ch)) out += c > 0xffff ? '\\U' + c.toString(16).padStart(8, '0') : '\\u' + c.toString(16).padStart(4, '0');
    else out += ch;
  }
  return out + '"';
}

/** schema.QuoteWord: a value as one word, quoted if it needs it. A list item is also quoted for a comma. */
export function quoteWord(s: string, item = false): string {
  const special = item ? ' \t"\'\\=#,' : ' \t"\'\\=#';
  const plain = goQuote(s).slice(1, -1) === s;
  if (s !== '' && ![...special].some((c) => s.includes(c)) && !/[\r\n]/.test(s) && plain) return s;
  return goQuote(s);
}

/** Finds a referenced row's name from its id, for a reference written as its target's key. */
export type RefName = (target: string, id: string) => string | undefined;

/** A value as the CLI takes it, unquoted: as commit.textOf writes one. */
export function valueText(t: TypeMeta, v: unknown, ref: RefName = () => undefined): string {
  if (v === undefined || v === null) return '';
  switch (t.kind) {
    case 'bool':
      return v === true ? 'yes' : 'no';
    case 'ref':
      return typeof v === 'string' ? (ref(t.ref ?? '', v) ?? v) : String(v);
    case 'or':
      if (typeof v === 'string' && (t.values ?? []).includes(v)) return v;
      return valueText(t.elem ?? { kind: 'string' }, v, ref);
    case 'list':
      return Array.isArray(v) ? v.map((x) => quoteWord(valueText(t.elem ?? { kind: 'string' }, x, ref), true)).join(',') : String(v);
  }
  return typeof v === 'string' ? v : typeof v === 'object' ? JSON.stringify(v) : String(v);
}

function assignment(f: FieldMeta, v: unknown, ref: RefName): string {
  // A secret's value never leaves the form: the CLI asks for it with no echo. A word such as auto is not a secret.
  if (f.secret || f.type.kind === 'secret' || f['secret-text']) {
    if (typeof v === 'string' && (f.type.values ?? []).includes(v)) return `${f.name}=${v}`;
    return `${f.name}=`;
  }
  return `${f.name}=${quoteWord(valueText(f.type, v, ref))}`;
}

const VERBS = new Set(['add', 'copy', 'set', 'unset', 'remove', 'enable', 'disable', 'comment', 'move', 'print', 'get', 'export', 'find', 'action', 'edit', 'monitor', 'help']);

/**
 * The commands that make a save: an add for a new row, a set for what changed, and an unset for what was
 * cleared. sel is the row's selector (its key, or its id); a singleton has none. changes is what the form sends.
 */
export function cliForSave(o: ObjectMeta, sel: string | undefined, changes: Record<string, unknown>, isNew: boolean, ref: RefName = () => undefined): string[] {
  const fields = o.fields ?? [];
  const set: string[] = [];
  const unset: string[] = [];
  for (const f of fields) {
    if (!(f.name in changes)) continue;
    const v = changes[f.name];
    if (v === null) unset.push(f.name);
    else set.push(assignment(f, v, ref));
  }
  const at = o.kind === 'singleton' || isNew ? '' : ` ${quoteWord(sel ?? '')}`;
  const out: string[] = [];
  if (isNew) out.push(`${o.path} add${set.length ? ' ' + set.join(' ') : ''}`);
  else if (set.length) out.push(`${o.path} set${at} ${set.join(' ')}`);
  if (!isNew && unset.length) out.push(`${o.path} unset${at} ${unset.join(' ')}`);
  return out;
}

/** A row's verb: remove, enable, disable. */
export function cliForVerb(o: ObjectMeta, verb: 'remove' | 'enable' | 'disable', sel: string): string {
  return `${o.path} ${verb} ${quoteWord(sel)}`;
}

export function cliForComment(o: ObjectMeta, sel: string, text: string): string {
  return `${o.path} comment ${quoteWord(sel)} ${goQuote(text)}`;
}

export function cliForMove(o: ObjectMeta, sel: string, where: 'before' | 'after', other: string): string {
  return `${o.path} move ${quoteWord(sel)} ${where}=${quoteWord(other)}`;
}

/**
 * An action, with its arguments in the order the schema declares them. A command that runs one action (the schema's
 * "runs", a tool) is written as the CLI takes it: /tool/ping 192.0.2.1 count=3, its positional argument as a bare
 * word, as /rest/schema serves it, so no tool is named here. The long form (run address=...) is still written where
 * the bare word would not read back: no value, a value that needs quoting, or one the CLI would take for an action
 * of the tool, json or help.
 */
export function cliForAction(o: ObjectMeta, a: ActionMeta, sel: string | undefined, args: Record<string, unknown>, ref: RefName = () => undefined): string {
  const given = (a.args ?? []).filter((f) => args[f.name] !== undefined && args[f.name] !== null && args[f.name] !== '');
  const pos = o.runs === a.name && !sel ? given.find((f) => f.positional) : undefined;
  if (pos) {
    const word = valueText(pos.type, args[pos.name], ref);
    const reserved = new Set(['json', 'help', ...(o.actions ?? []).map((x) => x.name)]);
    if (word !== '' && quoteWord(word) === word && !reserved.has(word) && !pos.secret && pos.type.kind !== 'secret' && !pos['secret-text']) {
      return [o.path, word, ...given.filter((f) => f !== pos).map((f) => assignment(f, args[f.name], ref))].join(' ');
    }
  }
  const name = VERBS.has(a.name) ? `action ${a.name}` : a.name;
  const words = given.map((f) => assignment(f, args[f.name], ref));
  return [o.path, name, ...(sel && o.kind !== 'singleton' ? [quoteWord(sel)] : []), ...words].join(' ');
}

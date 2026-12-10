import type { FieldMeta } from './types';

// Help for an enum's values. Where the schema gives the type its own help for a value (value-help), that is
// the value's help. Where it does not, each value's help is the sentences of the field's help that name it as
// a word (A-4265), and a value no sentence names says so, rather than showing the whole help as if it were
// the value's.

/** The field's help split into sentences: at a full stop, colon or semicolon followed by a space. */
function sentences(help: string): string[] {
  return help
    .split(/(?<=[.;:])\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The sentences of help that name value as a word of its own (not a part of another word or field name). */
export function valueHelp(help: string, value: string): string {
  const re = new RegExp(`(^|[^A-Za-z0-9_-])${escape(value)}($|[^A-Za-z0-9_-])`);
  return sentences(help)
    .filter((s) => re.test(s))
    .join(' ');
}

/**
 * Each value of an enum field, with its help: the type's own for the value, else the sentences of the field's
 * help that name it, and empty where neither does. A list's or an or-type's enum is the element's.
 */
export function enumHelp(f: FieldMeta, values: string[]): { value: string; help: string }[] {
  const own = f.type['value-help'] ?? f.type.elem?.['value-help'] ?? {};
  return values.map((value) => ({ value, help: own[value] || valueHelp(f.help ?? '', value) }));
}

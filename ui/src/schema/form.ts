import type { FieldMeta, ObjectMeta, Row, TypeMeta } from './types';
import { fwHidden } from './fwrule';

// The schema-to-form mapping, as pure functions: which control a field gets, how the object's fields fall into
// the General tab's sections, which apply given the other values, and what a save sends. A new field in the
// schema appears in the form with no UI work (06-webui.md, Generated from the schema).

export type Control =
  | { kind: 'switch' }
  | { kind: 'select'; options: string[] }
  /** A list of words from a fixed set: chosen, not typed. */
  | { kind: 'multi'; options: string[] }
  /** A word or a value of another type (kind "or"): the words are offered, anything else is the other type's. */
  | { kind: 'or'; words: string[]; inner: Control }
  | { kind: 'number'; min?: number; max?: number; unit?: string; scaled?: boolean }
  | { kind: 'text'; maxLen?: number; pattern?: string; mono?: boolean }
  | { kind: 'list'; inner: Control; maxLen?: number }
  /** A reference to a row of target, chosen by its name; words are those an "or" adds beside the rows. */
  | { kind: 'ref'; target: string; words: string[] }
  /** A list of references to rows of target. */
  | { kind: 'refs'; target: string }
  /** A name of something else (an interface, a zone, an alias, a service) or an offered word (a protocol), chosen
   * from the live names with search, and typed where the type takes other text too (A-4501). */
  | { kind: 'pick'; src: PickSource; maxLen?: number }
  /** A list of those. */
  | { kind: 'picks'; src: PickSource; maxLen?: number }
  /** A time zone name, chosen by city, country or abbreviation and stored as the zone's name (A-4680). */
  | { kind: 'timezone'; maxLen?: number }
  /** A stored secret: written, never read back. words are what the type also takes, such as auto and none. */
  | { kind: 'secret'; words: string[] }
  /** A secret typed for one use, such as an action's current password: never stored, never shown. */
  | { kind: 'password' };

/** Where a picker's choices come from: the names in a path's field (and a read-only action's rows), and words. */
export interface PickSource {
  target?: string;
  field?: string;
  action?: string;
  words: string[];
  /** What some of the words are, by word, drawn beside the word and as its title. */
  help: Record<string, string>;
  /** The type takes a leading ! to negate a name: !name is offered when the search starts with !. */
  negate: boolean;
  /** The words of an "or" around the names: one of them alone is the value itself, not a list of it. */
  orWords?: string[];
}

/** A text type's picker source, or null for one that names nothing and offers no words. */
export function pickSource(t: TypeMeta): PickSource | null {
  if (!t.suggest && !(t.offer ?? []).length) return null;
  return { target: t.suggest?.path, field: t.suggest?.field, action: t.suggest?.action, words: t.offer ?? [], help: t['offer-help'] ?? {}, negate: (t.pattern ?? '').startsWith('^!?') };
}

const MONO = new Set(['ip', 'prefix', 'mac', 'host', 'nat-target', 'addr-match', 'gateway', 'range', 'endpoint']);

/** Address-like kinds: a column for one is sized for a full IPv6 address with a port (06-webui.md, Long addresses). */
export function isAddress(t: TypeMeta): boolean {
  if (MONO.has(t.kind) && t.kind !== 'mac') return true;
  return (t.kind === 'list' || t.kind === 'or') && !!t.elem && isAddress(t.elem);
}

/** Fixed-length monospace kinds: addresses and a MAC (17 characters), drawn in the monospace face and sized for it. */
export function isMonoColumn(t: TypeMeta): boolean {
  return isAddress(t) || t.kind === 'mac' || ((t.kind === 'list' || t.kind === 'or') && !!t.elem && isMonoColumn(t.elem));
}

export function controlFor(t: TypeMeta, secret = false, secretText = false): Control {
  if (secretText) return { kind: 'password' };
  if (secret || t.kind === 'secret') return { kind: 'secret', words: t.kind === 'secret' ? (t.values ?? []) : [] };
  switch (t.kind) {
    case 'bool':
      return { kind: 'switch' };
    case 'enum':
      return { kind: 'select', options: t.values ?? [] };
    case 'int':
      return { kind: 'number', min: t.min, max: t.max, unit: t.unit };
    case 'size':
    case 'rate':
      // 64K and 100M are what the core takes as well as the number.
      return { kind: 'number', min: t.min, max: t.max, unit: t.unit, scaled: true };
    case 'ref':
      return { kind: 'ref', target: t.ref ?? '', words: [] };
    case 'list': {
      const e = t.elem ?? { kind: 'string' };
      if (e.kind === 'ref') return { kind: 'refs', target: e.ref ?? '' };
      if (e.kind === 'enum') return { kind: 'multi', options: e.values ?? [] };
      const src = e.kind === 'string' ? pickSource(e) : null;
      if (src) return { kind: 'picks', src, maxLen: t['max-len'] };
      return { kind: 'list', inner: controlFor(e), maxLen: t['max-len'] };
    }
    case 'or': {
      const inner = controlFor(t.elem ?? { kind: 'string' });
      if (inner.kind === 'ref') return { ...inner, words: [...(t.values ?? []), ...inner.words] };
      if (inner.kind === 'pick' || inner.kind === 'picks') return { ...inner, src: { ...inner.src, words: [...(t.values ?? []), ...inner.src.words], orWords: t.values ?? [] } };
      return { kind: 'or', words: t.values ?? [], inner };
    }
    case 'string': {
      if (t.format === 'timezone') return { kind: 'timezone', maxLen: t['max-len'] };
      const src = pickSource(t);
      if (src) return { kind: 'pick', src, maxLen: t['max-len'] };
      return { kind: 'text', maxLen: t['max-len'], pattern: t.pattern, mono: false };
    }
    default:
      // string, label, duration, ip, prefix, mac, host and the rest: text the core checks and normalises.
      return { kind: 'text', maxLen: t['max-len'], pattern: t.pattern, mono: MONO.has(t.kind) };
  }
}

export function fieldControl(f: FieldMeta): Control {
  const c = controlFor(f.type, f.secret, f['secret-text']);
  // The name of a new interface is a name to make, not one to choose from the interfaces there are (A-4989).
  if (f.name === 'name' && c.kind === 'pick' && c.src.target === '/interface') return { kind: 'text', maxLen: c.maxLen, pattern: f.type.pattern, mono: false };
  return c;
}

export interface Section {
  group: string;
  fields: FieldMeta[];
  advanced: FieldMeta[];
}

/**
 * The General tab's sections: the schema's groups in the object's group order, each with its fields, and the
 * advanced ones apart, behind "Show advanced". Groups the order leaves out follow in order of first
 * appearance; a field with no group is in General.
 */
export function sections(o: ObjectMeta): Section[] {
  const order: string[] = [...(o.groups ?? [])];
  const fields = o.fields ?? [];
  for (const f of fields) {
    const g = f.group || 'General';
    if (!order.includes(g)) order.push(g);
  }
  const out = order.map((group) => ({ group, fields: [] as FieldMeta[], advanced: [] as FieldMeta[] }));
  const byGroup = new Map(out.map((s) => [s.group, s]));
  for (const f of fields) {
    const s = byGroup.get(f.group || 'General')!;
    (f.advanced ? s.advanced : s.fields).push(f);
  }
  return out.filter((s) => s.fields.length || s.advanced.length);
}

/** Whether a value is set: not empty, and not an empty list. */
export const isSet = (v: unknown) => v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && v.length === 0);

/**
 * Whether a section starts closed (A-4768): the schema marks its group collapsed, none of its fields holds a value,
 * and none of its open conditions holds on the row (a condition may name a status field, such as a rule's stateless).
 */
export function startsClosed(o: ObjectMeta, s: Section, values: Row): boolean {
  const c = o.collapsed?.find((x) => x.group === s.group);
  if (!c) return false;
  if ([...s.fields, ...s.advanced].some((f) => isSet(values[f.name]))) return false;
  return !(c['open-when'] ?? []).some((w) => (w.is ?? []).some((x) => eq(x, values[w.field])));
}

/** A help text's first sentence: the short line a compact form writes under a field, the rest in its help (A-4854). */
export function firstSentence(help: string): string {
  const s = help.trim();
  // A full stop that ends a sentence: followed by a space and a capital, or the end. Not one inside a number or
  // a name (2.5, e.g.), nor one inside brackets.
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '(') depth++;
    else if (c === ')') depth = Math.max(0, depth - 1);
    else if (c === '.' && depth === 0 && (i === s.length - 1 || (s[i + 1] === ' ' && /[A-Z0-9<]/.test(s[i + 2] ?? '')))) return s.slice(0, i + 1);
  }
  return s;
}

/**
 * The line under an argument (A-4854): its help's first sentence, and where that is long, the words before its first
 * colon or semicolon, as a sentence ("The source address."). The whole help is behind the field's (?) button.
 */
export function shortHelp(help: string): string {
  const first = firstSentence(help);
  if (first.length <= 80) return first;
  const m = /^(.{12,80}?)[:;]\s/.exec(first);
  return m ? `${m[1].replace(/[\s,]+$/, '')}.` : first;
}

/** A closed section's one line: the values it holds, or that all are at their defaults. */
export function sectionSummary(s: Section, values: Row): string | null {
  const parts = [...s.fields, ...s.advanced].filter((f) => isSet(values[f.name])).map((f) => `${f.name}=${Array.isArray(values[f.name]) ? (values[f.name] as unknown[]).join(',') : String(values[f.name])}`);
  return parts.length ? parts.join(', ') : null;
}

/** A field's value as the form shows it: what is stored, or its default when unset. */
export function effective(f: FieldMeta, values: Row): unknown {
  return f.name in values && values[f.name] !== null && values[f.name] !== undefined ? values[f.name] : f.default;
}

const eq = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** Whether a field applies, given the row's values: every one of its conditions must hold. */
export function applies(f: FieldMeta, values: Row, o: ObjectMeta): boolean {
  for (const w of f.when ?? []) {
    const other = (o.fields ?? []).find((x) => x.name === w.field);
    const v = other ? effective(other, values) : values[w.field];
    if (w.is && !w.is.some((x) => eq(x, v))) return false;
    if (w['is-not'] && w['is-not'].some((x) => eq(x, v))) return false;
  }
  return true;
}

/** A condition in words, for a value or a field that needs it: "family is ipv6". */
export function whenWords(w: { field: string; is?: unknown[]; 'is-not'?: unknown[] }): string {
  const v = (x: unknown) => (Array.isArray(x) ? x.join(',') : typeof x === 'boolean' ? (x ? 'yes' : 'no') : String(x));
  const parts: string[] = [];
  if (w.is) parts.push(`${w.field} ${w.is.map(v).join(' or ')}`);
  if (w['is-not']) parts.push(`${w.field} not ${w['is-not'].map(v).join(' or ')}`);
  return parts.join(', ');
}

/**
 * Why a value of an enum field is not offered, given the row's values: the condition it needs, in words, or null
 * when it is allowed (A-4500). A condition on a field that has no value and no default yet (a required field not
 * chosen) does not hold a value back, as nothing is decided.
 */
export function optionWhy(f: FieldMeta, value: string, values: Row, o: ObjectMeta): string | null {
  for (const w of f['value-when']?.[value] ?? []) {
    const other = (o.fields ?? []).find((x) => x.name === w.field);
    const v = other ? effective(other, values) : values[w.field];
    if (v === undefined || v === null) continue;
    if ((w.is && !w.is.some((x) => eq(x, v))) || (w['is-not'] && w['is-not'].some((x) => eq(x, v)))) return whenWords(w);
  }
  return null;
}

/**
 * Whether a field is shown: its schema conditions hold, and the firewall's protocol rule does not hide it. A
 * field that holds a value is always shown, so nothing stored is ever out of sight.
 */
export function shown(f: FieldMeta, values: Row, o: ObjectMeta): boolean {
  const has = values[f.name] !== undefined && values[f.name] !== null && !(Array.isArray(values[f.name]) && (values[f.name] as unknown[]).length === 0);
  if (has) return true;
  return applies(f, values, o) && showHolds(f, values, o) && !fwHidden(o, f, values);
}

/** Whether a field's conditions for showing only (show-when) hold: where they fail the field does nothing (A-4544). */
export function showHolds(f: FieldMeta, values: Row, o: ObjectMeta): boolean {
  return applies({ ...f, when: f['show-when'] }, values, o);
}

/** Whether a list shows a field's value for a row: its conditions, those for showing included, hold (A-4544). */
export function meansSomething(f: FieldMeta, values: Row, o: ObjectMeta): boolean {
  return applies(f, values, o) && showHolds(f, values, o);
}

/** A credential field's value as it is sent: a secret that is no password, with the whitespace around it taken off (A-4582). */
export function credential(f: FieldMeta, v: unknown): unknown {
  if (typeof v !== 'string' || f.password) return v;
  if (f.type.kind === 'secret' && (f.type.values ?? []).includes(v)) return v; // a word the type takes (auto, none)
  return v.trim();
}

/** The credential fields a save trims something from, for the note the user is told. */
export function trimmedCredentials(o: ObjectMeta, edited: Row): string[] {
  const out: string[] = [];
  for (const f of o.fields ?? []) {
    if (!(f.secret || f.type.kind === 'secret')) continue;
    const v = edited[f.name];
    if (typeof v === 'string' && v !== '' && credential(f, v) !== v) out.push(f.name);
  }
  return out;
}

/**
 * What a save sends: only the fields the user changed, so a field left alone stays unset (R-04). A field put
 * back to its stored value is not a change. A field cleared (an empty box or list) is sent as null, which unsets
 * it, unless it was unset already. An immutable field is sent only for a new row; a read-only or computed one never.
 */
export function changes(o: ObjectMeta, stored: Row, edited: Row, isNew: boolean, readOnly: (name: string) => boolean = () => false): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of o.fields ?? []) {
    if (!(f.name in edited)) continue;
    if (f.computed) continue;
    if (f.immutable && !isNew) continue;
    if (readOnly(f.name)) continue;
    const before = stored[f.name];
    const after = edited[f.name];
    if (after === undefined || after === null || after === '' || (Array.isArray(after) && after.length === 0)) {
      if (before !== undefined) out[f.name] = null;
      continue;
    }
    if (f.secret || f.type.kind === 'secret') {
      // A pasted licence key or token carries the space or newline around it; a password is kept as typed.
      const sent = credential(f, after);
      if (sent === '') continue;
      out[f.name] = sent;
      continue;
    }
    if (!eq(before, after)) out[f.name] = after;
  }
  return out;
}

/**
 * What is still edited once a save of `sent` (the edits as they were when Save was pressed) is done: an edit made
 * while the save was going, to another field or to the same one, is kept for the next Save, and only what the save
 * carried is dropped. A save takes as long as the core does, and clearing every edit at its end lost what was
 * typed meanwhile, with the form showing the stored value and nothing staged.
 */
export function afterSave(now: Row, sent: Row): Row {
  const out: Row = {};
  for (const [k, v] of Object.entries(now)) if (!(k in sent) || !eq(sent[k], v)) out[k] = v;
  return out;
}

/**
 * Text typed into a control, as the value to send. Numbers become numbers when they are whole numbers within
 * the type's range, and are otherwise sent as typed for the core to refuse with its own message, so the form
 * never hides a mistake by fixing it. A list is one item a line.
 */
export function parseInput(c: Control, text: string): unknown {
  switch (c.kind) {
    case 'number':
      return /^-?\d+$/.test(text.trim()) ? Number(text.trim()) : text.trim();
    case 'or':
      return c.words.includes(text.trim()) ? text.trim() : parseInput(c.inner, text);
    case 'list':
      return text
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => parseInput(c.inner, s));
    default:
      return text;
  }
}

/** The value as text for a text box: the reverse of parseInput. */
export function formatInput(c: Control, v: unknown): string {
  if (v === undefined || v === null) return '';
  if (c.kind === 'list' && Array.isArray(v)) return v.map((x) => formatInput(c.inner, x)).join('\n');
  if (c.kind === 'or' && Array.isArray(v)) return formatInput(c.inner, v);
  if (typeof v === 'object') return JSON.stringify(v);
  return typeof v === 'string' ? v : String(v);
}

/** A stored secret's description, as a read gives it (commit.SecretInfo): never its value. */
export interface SecretInfo {
  'is-set'?: boolean;
  'secret-name'?: string;
  fingerprint?: string;
}
export const secretInfo = (v: unknown): SecretInfo | null => (v && typeof v === 'object' && 'is-set' in (v as object) ? (v as SecretInfo) : null);

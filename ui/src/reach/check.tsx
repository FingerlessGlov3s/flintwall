import { renderToStaticMarkup } from 'react-dom/server';
import { ActionForm, ActionStrip, actionsFor, Answer } from '../windows/Actions';
import { stripOf } from '../windows/actionlayout';
import { FormView, SHOW_ADVANCED } from '../windows/Form';
import { StatusView, viewShows } from '../windows/StatusView';
import { fieldControl, formatInput, parseInput, shown, type Control } from '../schema/form';
import { fwHidden } from '../schema/fwrule';
import type { ActionMeta, FieldMeta, ObjectMeta, Row, StatusMeta, TypeMeta } from '../schema/types';

// "Every field reachable" (A-4260): the checks, written apart from the form's own mapping so they can fail. The
// policy below says, for each kind the schema has, which control a field must get and what element it must be;
// it is the test's, not form.ts's, and a kind it does not know is a failure, not a text box by default. The form
// is the interface's own FormView, rendered as the object window renders it.

export interface Expect {
  control: Control['kind'];
  /** The element the field's id must be on: an input, a text area, a switch, a choice box or a password box. */
  element: 'input' | 'textarea' | 'switch' | 'combobox' | 'password' | 'tags';
}

/** A text type that names something else or offers words: the policy says it is picked from a list (A-4501). */
const named = (t?: TypeMeta) => !!t && t.kind === 'string' && (!!t.suggest || (t.offer ?? []).length > 0);

const TEXT_KINDS = new Set(['string', 'label', 'duration', 'ip', 'prefix', 'mac', 'host', 'gateway', 'addr-match', 'nat-target', 'range', 'endpoint']);

/** The policy: the control and element a field of this type must get, or null for a kind the policy has none for. */
export function expected(f: FieldMeta): Expect | null {
  const t = f.type;
  if (f['secret-text']) return { control: 'password', element: 'password' };
  if (f.secret || t.kind === 'secret') return { control: 'secret', element: 'password' };
  switch (t.kind) {
    case 'bool':
      return { control: 'switch', element: 'switch' };
    case 'enum':
      return { control: 'select', element: 'combobox' };
    case 'ref':
      return { control: 'ref', element: 'combobox' };
    case 'int':
    case 'size':
    case 'rate':
      return { control: 'number', element: 'input' };
    case 'list':
      if (named(t.elem)) return { control: 'picks', element: 'combobox' };
      if (t.elem?.kind === 'enum') return { control: 'multi', element: 'combobox' };
      if (t.elem?.kind === 'ref') return { control: 'refs', element: 'combobox' };
      // A list is chips with a box for the next value, never a text area (A-4486).
      return t.elem && (TEXT_KINDS.has(t.elem.kind) || ['int', 'size', 'rate', 'or'].includes(t.elem.kind)) ? { control: 'list', element: 'tags' } : null;
    case 'or':
      if (t.elem?.kind === 'ref') return { control: 'ref', element: 'combobox' };
      if (named(t.elem)) return { control: 'pick', element: 'combobox' };
      if (t.elem?.kind === 'list' && named(t.elem.elem)) return { control: 'picks', element: 'combobox' };
      if (t.elem?.kind === 'list') return { control: 'or', element: 'tags' };
      return t.elem && (TEXT_KINDS.has(t.elem.kind) || ['int', 'size', 'rate', 'or'].includes(t.elem.kind)) ? { control: 'or', element: 'input' } : null;
  }
  if (t.kind === 'string' && t.format === 'timezone') return { control: 'timezone', element: 'combobox' };
  if (named(t)) return { control: 'pick', element: 'combobox' };
  return TEXT_KINDS.has(t.kind) ? { control: 'text', element: 'input' } : null;
}

/** The status kinds the policy knows how a value must be shown: the typed vocabulary and the config kinds. */
export const STATUS_POLICY = new Set(['gauge', 'counter', 'id', 'timespan', 'time', 'state', 'json', 'record', 'bool', 'int', 'size', 'rate', 'enum', 'list', ...TEXT_KINDS]);

const WIN = 'reach';
// Every section open, and the form's one Show advanced switch on (A-4853): an advanced field is reached through it.
const allOn = (o: ObjectMeta, adv: boolean) => ({ ...Object.fromEntries((o.fields ?? []).map((f) => ['open:' + (f.group || 'General'), true])), [SHOW_ADVANCED]: adv });

/** The form as the object window draws it for a new row with these values, every section open and Show advanced on (or off). */
export function renderForm(o: ObjectMeta, values: Row, isNew = true, showAdvanced = true): string {
  return renderToStaticMarkup(<FormView o={o} winId={WIN} stored={{}} edited={values} onEdit={() => {}} isNew={isNew} stateOf={() => ({})} advanced={allOn(o, showAdvanced)} onAdvanced={() => {}} />);
}

/** An action's arguments as its panel draws them (A-4854), Show advanced on (or off). */
export function renderArgs(o: ObjectMeta, a: ActionMeta, values: Row, showAdvanced = true): string {
  return renderToStaticMarkup(<ActionForm a={a} path={o.path} edited={values} onEdit={() => {}} showAdv={showAdvanced} stateOf={() => ({})} winId={WIN} />);
}

/** The markup of one field's row in the form, or null when the form has none. */
export function fieldBlock(html: string, name: string): string | null {
  const at = html.indexOf(`data-field="${name}"`);
  if (at < 0) return null;
  const next = html.indexOf('data-testid="field"', at);
  return html.slice(at, next < 0 ? html.length : next);
}

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** What is wrong with how a field is drawn, against the policy: nothing, or the reasons. */
export function checkDrawn(f: FieldMeta, block: string | null): string[] {
  const want = expected(f);
  if (!want) return [`the policy has no control for a ${kindName(f.type)} field`];
  if (!block) return ['the form does not show it'];
  const out: string[] = [];
  const control = /data-control="([a-z]+)"/.exec(block)?.[1];
  if (control !== want.control) out.push(`it is drawn as ${control ?? 'nothing'}, the policy says ${want.control}`);
  const tag = new RegExp(`<(\\w+)\\b[^>]*\\bid="${esc(`fw-${WIN}-${f.name}`)}"[^>]*>`).exec(block);
  if (!tag) return [...out, 'nothing in it has the field\'s id, so its label points at nothing'];
  const [el, name] = [tag[0], tag[1]];
  const ok = {
    input: name === 'input' && !/type="(password|checkbox|radio|hidden)"/.test(el),
    textarea: name === 'textarea',
    // The chips' own box: an input inside the chips control.
    tags: name === 'input' && /data-testid="tags"/.test(block) && !/<textarea/.test(block),
    switch: name === 'button' && /role="switch"/.test(el),
    combobox: name === 'input' && /role="combobox"/.test(el),
    password: name === 'input' && /type="password"/.test(el),
  }[want.element];
  if (!ok) out.push(`its id is on <${name}>, the policy says ${want.element}`);
  const disabled = /\bdisabled=""/.test(el) || /\baria-disabled="true"/.test(el);
  // What the box makes is drawn read-only and marked, on a new row too; any other field is drawn open on a new row.
  if (f.computed) {
    if (!disabled) out.push('it is set by the box (computed) but is drawn as a box to fill in');
    if (!block.includes('data-testid="computed-mark"')) out.push('it is set by the box (computed) but is not marked');
  } else if (disabled) out.push('it is drawn read-only on a new row');
  // A guarded field carries its mark, with the guard's word, so what a change needs is in sight before commit.
  if (f.guard && !block.includes(`data-guard="${f.guard}"`)) out.push(`its guard (${f.guard}) is not marked`);
  return out;
}

export function kindName(t: TypeMeta): string {
  return t.elem ? `${t.kind} of ${kindName(t.elem)}` : t.kind;
}

/**
 * Values of the other fields that make this one shown: each condition's first allowed value, and for the
 * firewall's port and TCP matches a protocol that has them. A string says why there is none.
 */
export function conditionValues(o: ObjectMeta, f: FieldMeta): Row | string {
  const v: Row = {};
  // A condition for showing only (reject-with's action) is met too, so the field is drawn (A-4544).
  const conds = [...(f.when ?? []), ...(f['show-when'] ?? [])];
  for (const w of conds) {
    const other = (o.fields ?? []).find((x) => x.name === w.field);
    let pick: unknown;
    if (w.is) pick = w.is.find((x) => !w['is-not']?.some((y) => JSON.stringify(y) === JSON.stringify(x)));
    else {
      const not = w['is-not'] ?? [];
      // An "or" offers its words first: a rule's from that is not self is any, a word the core takes (A-4760).
      const choices: unknown[] = other?.type.kind === 'bool' ? [true, false] : other?.type.kind === 'enum' ? (other.type.values ?? []) : other?.type.kind === 'or' ? [...(other.type.values ?? []), 'reach-other'] : ['reach-other'];
      pick = choices.find((x) => !not.some((y) => JSON.stringify(y) === JSON.stringify(x)));
    }
    if (pick === undefined) return `no value of ${w.field} meets its condition`;
    if (w.field in v && JSON.stringify(v[w.field]) !== JSON.stringify(pick)) return `its conditions on ${w.field} ask for two values`;
    v[w.field] = pick;
  }
  if (fwHidden(o, f, v)) v.protocol = ['tcp'];
  for (const w of conds) if (!shown(f, v, o)) return `its condition on ${w.field} does not hold with ${JSON.stringify(v[w.field])}`;
  return v;
}

/** A value going through a control as a person would enter it: typed as text and read back, or chosen. */
export function throughControl(c: Control, v: unknown): unknown {
  switch (c.kind) {
    case 'number':
    case 'text':
    case 'list':
    case 'or':
      return parseInput(c, formatInput(c, v));
  }
  return v;
}

export { fieldControl };

/** A status type's example, as the core would send a value of it. */
export function statusExample(t: TypeMeta): unknown {
  const ex = t.example ?? '';
  switch (t.kind) {
    case 'gauge':
    case 'counter':
    case 'id':
    case 'int':
    case 'size':
    case 'rate':
      return /^-?\d+(\.\d+)?$/.test(ex) ? Number(ex) : 1;
    case 'timespan':
      return /^\d+$/.test(ex) ? Number(ex) : 90;
    case 'bool':
      return ex === 'false' ? false : true;
    case 'json':
      // Structured data of every shape a json field holds: a list of records, nested a level, and a list of words.
      return [{ at: '2026-11-29T10:00:00Z', value: 1, family: { ipv4: 3, ipv6: 4 }, addresses: ['192.0.2.1', '2001:db8::1'] }];
    case 'record':
      return Object.fromEntries((t.fields ?? []).map((f) => [f.name, statusExample(f.type)]));
    case 'state':
    case 'enum':
      return ex || t.values?.[0] || 'x';
    case 'list':
      return [statusExample(t.elem ?? { kind: 'string', example: 'x' })];
  }
  return ex || 'x';
}

/** What is wrong with how an object's status fields are drawn: each must show a value, of its declared kind. */
export function checkStatus(o: ObjectMeta): string[] {
  // A view's row shows its fields beside its status, read-only, as the object window draws a view.
  const st: StatusMeta[] = o.view ? viewShows(o.status, o.fields) : (o.status ?? []);
  if (!st.length) return [];
  const values = Object.fromEntries(st.map((s) => [s.name, statusExample(s.type)]));
  const html = renderToStaticMarkup(<StatusView status={st} values={values} />);
  const out: string[] = [];
  for (const s of st) {
    if (!STATUS_POLICY.has(s.type.kind)) out.push(`status ${s.name}: the policy has no way to show a ${kindName(s.type)}`);
    const at = html.indexOf(`data-name="${s.name}"`);
    if (at < 0) {
      out.push(`status ${s.name}: not shown`);
      continue;
    }
    const block = html.slice(at, at + 4000);
    const shown = html.slice(at, html.indexOf('</dd>', at) + 1 || at + 4000);
    if (jsonText(shown)) out.push(`status ${s.name}: shown as JSON text`);
    const kind = /data-kind="([a-z-]+)"/.exec(block)?.[1];
    if (kind !== s.type.kind) out.push(`status ${s.name}: drawn as ${kind ?? 'nothing'}, declared ${s.type.kind}`);
    if (/data-absent="1"/.test(block.slice(0, block.indexOf('</dd>') + 1 || block.length))) out.push(`status ${s.name}: a value given is shown as absent`);
  }
  return out;
}

/** What is wrong with where an object's actions are offered: each where its scope says, its arguments as fields. */
export function checkActions(o: ObjectMeta): string[] {
  const out: string[] = [];
  // What a strip offers: its button and its More menu's items (the menu is drawn only when open).
  const strip = (where: 'row' | 'object') => {
    const html = renderToStaticMarkup(<ActionStrip o={o} where={where} sel="r1" onRun={() => {}} />);
    const { button, menu } = stripOf(actionsFor(o, where));
    if (button && !html.includes(`data-action="${button.name}"`)) out.push(`action ${button.name}: the strip's button is not drawn`);
    return [...(button ? [button.name] : []), ...menu.map((m) => m.name)];
  };
  const row = o.kind === 'singleton' ? [] : strip('row');
  const obj = strip('object');
  for (const a of o.actions ?? []) {
    const at = (h: string[]) => h.includes(a.name);
    const want = a.scope === 'either' ? (o.kind === 'singleton' ? ['object'] : ['row', 'object']) : [a.scope];
    if (a.scope === 'row' && o.kind === 'singleton') out.push(`action ${a.name}: a row action on a singleton, which has no row window to offer it`);
    if (want.includes('row') && o.kind !== 'singleton' && !at(row)) out.push(`action ${a.name}: not offered on a row`);
    if (want.includes('object') && !at(obj)) out.push(`action ${a.name}: not offered for the object`);
    if (!actionsFor(o, a.scope === 'object' ? 'object' : 'row').includes(a) && a.scope !== 'either') out.push(`action ${a.name}: actionsFor leaves it out`);
    // A paging argument is the table's, never a field of the dialog (A-4661): it needs an answer shown as a table.
    for (const f of a.args ?? []) if (f.paging && a.shows !== 'table') out.push(`action ${a.name} argument ${f.name}: a paging argument on an answer that is not a table`);
    for (const p of checkAnswer(a)) out.push(`action ${a.name}: ${p}`);
    const args: ObjectMeta = { path: o.path, title: a.name, help: '', kind: 'singleton', fields: (a.args ?? []).filter((f) => !f.paging && !(a.upload && ['offset', 'data', 'done', 'sha256'].includes(f.name))) };
    for (const f of args.fields!) {
      const cond = conditionValues(args, f);
      if (typeof cond === 'string') {
        out.push(`action ${a.name} argument ${f.name}: ${cond}`);
        continue;
      }
      for (const p of checkDrawn(f, fieldBlock(renderArgs(o, a, cond), f.name))) out.push(`action ${a.name} argument ${f.name}: ${p}`);
      // Behind Show advanced and only there (A-4853): an advanced argument with no value is not drawn while it is off.
      if (f.advanced && !(f.name in cond) && fieldBlock(renderArgs(o, a, cond, false), f.name) !== null) out.push(`action ${a.name} argument ${f.name}: advanced, and drawn with Show advanced off`);
    }
  }
  return out;
}

/**
 * Whether markup shows JSON text (A-4665): an object's quoted key and colon, or a bracket opening onto a quoted word
 * or a brace, in what a person reads (the text between tags, quotes decoded). Never in a status value, an answer or a
 * cell: structured data is cards, tables and chips.
 */
export function jsonText(html: string): boolean {
  const text = html
    .replace(/<[^>]*>/g, ' ')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&amp;/g, '&');
  return /\{\s*"[^"]*"\s*:/.test(text) || /\[\s*["{]/.test(text);
}

/** An answer as an action of this declaration could give it: its declared parts, its table, and a part nobody declared. */
export function answerExample(a: ActionMeta): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const r of a.returns ?? []) out[r.name] = statusExample(r.type);
  const key = a['shows-key'] || (a.shows === 'lines' ? 'lines' : 'rows');
  if (a.shows === 'table' && !(a.returns ?? []).some((r) => r.name === key)) {
    out[key] = a.columns?.length && a.columns.length > 1 ? [Object.fromEntries(a.columns.map((c) => [c, 'x']))] : ['192.0.2.1-192.0.2.9', '2001:db8:1234::/48'];
  }
  if (a.shows === 'lines' && out[key] === undefined) out[key] = ['line one', 'line two'];
  // A part nobody declared, structured: it must still read as named values, never as JSON text.
  out['reach-extra'] = { counts: [{ family: 'ipv4', n: 3 }, { family: 'ipv6', n: 4 }], note: 'planted' };
  return out;
}

/** What is wrong with how an action's answer is drawn: JSON text anywhere, or a word split into a column a character. */
export function checkAnswer(a: ActionMeta, out: Record<string, unknown> = answerExample(a)): string[] {
  if (a.result === 'file' || a.result === 'candidate') return [];
  const html = renderToStaticMarkup(<Answer a={a} out={out} />);
  const problems: string[] = [];
  if (jsonText(html)) problems.push('its answer is shown as JSON text');
  // A table's header is never the numbers 0, 1, 2, ...: that is a word drawn a character a column.
  const heads = [...html.matchAll(/<th(?:\s[^>]*)?>(.*?)<\/th>/g)].map((m) => m[1].replace(/<[^>]*>/g, '').trim());
  if (heads.length > 2 && heads.slice(0, 3).join(',') === '0,1,2') problems.push('a word of its table is drawn one character a column');
  return problems;
}

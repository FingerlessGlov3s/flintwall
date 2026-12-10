// The shapes /rest/schema serves (internal/schema/object.go: ObjectMeta, FieldMeta; types.go: TypeMeta;
// action.go: ActionMeta).

export interface TypeMeta {
  kind: string;
  min?: number;
  max?: number;
  'min-text'?: string;
  'max-text'?: string;
  'min-len'?: number;
  'max-len'?: number;
  pattern?: string;
  values?: string[];
  unit?: string;
  family?: string;
  'allow-zone'?: boolean;
  'allow-host'?: boolean;
  ref?: string;
  elem?: TypeMeta;
  unique?: boolean;
  /** Help for each value of an enum, where the schema has it. */
  'value-help'?: Record<string, string>;
  places?: number;
  states?: { value: string; tone: string }[];
  precision?: string;
  format?: string;
  untrusted?: boolean;
  detail?: boolean;
  rule?: string;
  example?: string;
  /** Where a form offers choices for a name that points at another object's: its path and the field that
   * holds the names, and a read-only action of the path whose rows name more (the built-in services). */
  suggest?: { path: string; field: string; action?: string };
  /** Words a form offers for a text field that also takes others, such as protocols by name (A-4501). */
  offer?: string[];
  /** What some of the offered words are, for the ones that are easy to take for something else (the protocol ipv6 is not the IP family). */
  'offer-help'?: Record<string, string>;
  /** A record's parts, each typed (A-4660): one record reads as named values, a list of them as a table. */
  fields?: StatusMeta[];
}

export interface WhenMeta {
  field: string;
  is?: unknown[];
  'is-not'?: unknown[];
}

export interface FieldMeta {
  name: string;
  type: TypeMeta;
  default?: unknown;
  required?: boolean;
  impact: string;
  group?: string;
  help: string;
  immutable?: boolean;
  /** The box makes the value: it is drawn read-only and never sent. */
  computed?: boolean;
  'node-specific'?: boolean;
  secret?: boolean;
  /** A secret that is a person's password or passphrase: kept exactly as typed, where any other secret is trimmed (A-4582). */
  password?: boolean;
  'secret-text'?: boolean;
  /** The one argument of the action a bare word fills (a tool's target): the CLI takes it without its name. */
  positional?: boolean;
  when?: WhenMeta[];
  /** By value of an enum (or a list of enum), the conditions that must hold for the value to be allowed: the
   * form offers it disabled otherwise, saying why (A-4500). */
  'value-when'?: Record<string, WhenMeta[]>;
  /** Conditions for showing only: the field does nothing where they fail, but is never refused (A-4544). */
  'show-when'?: WhenMeta[];
  advanced?: boolean;
  'keep-default'?: boolean;
  guard?: string;
  /** What an action's argument is to the table that shows the answer: offset, limit, after or filter (A-4661).
   * The table drives it; a form never shows it. */
  paging?: string;
}

export interface StatusMeta {
  name: string;
  type: TypeMeta;
  help?: string;
  watchable?: boolean;
}

export interface NeedMeta {
  perm: string;
  when?: string;
  path?: string;
}

export interface ActionMeta {
  name: string;
  /** The plain name a window shows; empty is the name in words. */
  title?: string;
  /** The action a window offers as its one button, the others going in its More menu (A-5250). */
  primary?: boolean;
  help?: string;
  args?: FieldMeta[];
  needs?: string;
  also?: NeedMeta[];
  'own-row'?: boolean;
  'read-only'?: boolean;
  audited?: boolean;
  /** "" (no disturbance), "disrupts" or "destroys": a client asks before either. */
  impact?: string;
  /** "row", "object" or "either". */
  scope: string;
  /** "" (the answer comes back), "stream" (lines as they come) or "job" (read at /rest/job/<id>). */
  run?: string;
  cancel?: boolean;
  upload?: boolean;
  /** "" (an object), "file" (one file to save) or "candidate" (staged into a candidate, whose id comes back). */
  result?: string;
  guard?: string;
  'own-row-only'?: boolean;
  'no-token'?: boolean;
  'token-not-own'?: boolean;
  /** "lines" or "table": how the answer is shown; empty is an answer of named fields. */
  shows?: string;
  'shows-key'?: string;
  columns?: string[];
  /** The answer's key holding the next page's cursor, for an action paged by an after argument (A-4661). */
  'page-next'?: string;
  /** The answer's parts, typed (A-4662). */
  returns?: StatusMeta[];
}

export interface ObjectMeta {
  path: string;
  title: string;
  help: string;
  /** The action this command's path runs (a tool): its bare word is the action's positional argument. */
  runs?: string;
  kind: 'collection' | 'singleton' | 'ordered';
  key?: string;
  view?: boolean;
  personal?: boolean;
  unaudited?: boolean;
  guard?: string;
  groups?: string[];
  parent?: { path: string; field: string };
  fields: FieldMeta[] | null;
  status?: StatusMeta[];
  actions?: ActionMeta[];
  query?: FieldMeta[];
  'view-key'?: string;
  sort?: string[];
  /** A list's columns made of several fields, each still a column of its own (A-4542). */
  merged?: { name: string; help: string; fields: string[] }[];
  /** The columns a list shows until its user chooses (A-4545). */
  'list-columns'?: string[];
  /** Groups a form shows closed, with a one-line summary, until a field in them holds a value or an open condition holds (A-4768). */
  collapsed?: { group: string; 'open-when'?: { field: string; is?: unknown[] }[] }[];
}

export interface SchemaDoc {
  'schema-version': number;
  objects: ObjectMeta[];
}

export type Row = Record<string, unknown> & { id?: string; pos?: string };

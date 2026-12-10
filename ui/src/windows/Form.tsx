import { madeBy } from './madeby';
import { useId, type ReactNode } from 'react';
import { Input, Select, Switch, Tooltip } from 'antd';
import { QuestionCircleOutlined, RightOutlined } from '@ant-design/icons';
import { useRefRows } from '../api/refs';
import { enumHelp } from '../schema/enumhelp';
import { effective, fieldControl, formatInput, shortHelp, isSet, parseInput, secretInfo, sectionSummary, sections, shown, startsClosed, type Control } from '../schema/form';
import { formatStatus } from '../schema/status';
import type { FieldMeta, ObjectMeta, Row } from '../schema/types';
import { t, type Key } from '../i18n';
import { Text } from '../text/Text';
import { wordsOf } from '../text/sanitize';
import { utf8Len } from '../text/bytes';
import { DocsLink } from '../docs/DocsLink';
import { PickInput, PickTags } from './Pickers';
import { refTargetOf, refText } from './RefCell';
import { optionWhy } from '../schema/form';
import { TagInput } from './TagInput';

import { TimezonePicker } from '../tz/TimezonePicker';

// The generated form: one row's fields in the schema's groups, each with the control its type needs. Pure: it
// draws what it is given and reports edits, so the generated test "every field reachable" renders it as the
// object window does (A-4260).

function RefSelect({ target, words, value, onChange, disabled, id, multiple }: { target: string; words: string[]; value: unknown; onChange: (v: unknown) => void; disabled?: boolean; id: string; multiple?: boolean }) {
  const r = useRefRows(target);
  const opts = [...words.map((w) => ({ value: w, label: w })), ...r.rows.map((x) => ({ value: x.id, label: x.name }))];
  // A stored id the list has not got (yet) is still shown, by id, rather than as nothing.
  const vals = multiple ? (Array.isArray(value) ? value.map(String) : []) : typeof value === 'string' ? [value] : [];
  for (const v of vals) if (!opts.some((o) => o.value === v)) opts.push({ value: v, label: v });
  return (
    <Select
      id={id}
      size="small"
      allowClear
      mode={multiple ? 'multiple' : undefined}
      showSearch={{ optionFilterProp: 'label' }}
      disabled={disabled}
      status={r.error ? 'error' : undefined}
      placeholder={r.error || t('pick.choose')}
      options={opts}
      value={multiple ? vals : vals[0]}
      onChange={(v) => onChange(v ?? null)}
      data-testid="ref-select"
    />
  );
}

function EnumSelect({ f, options, value, onChange, disabled, id, multiple, why }: { f: FieldMeta; options: string[]; value: unknown; onChange: (v: unknown) => void; disabled?: boolean; id: string; multiple?: boolean; why?: (v: string) => string | null }) {
  const help = enumHelp(f, options);
  // A value the row's other fields rule out is offered disabled, with what it needs (A-4500); one already chosen
  // stays as it is, so nothing stored is out of sight.
  const chosen = multiple ? (Array.isArray(value) ? value.map(String) : []) : typeof value === 'string' ? [value] : [];
  const needs = (v: string) => (chosen.includes(v) ? null : (why?.(v) ?? null));
  return (
    <Select
      id={id}
      size="small"
      allowClear={!f.required || multiple}
      mode={multiple ? 'multiple' : undefined}
      disabled={disabled}
      value={multiple ? (Array.isArray(value) ? value : []) : typeof value === 'string' ? value : undefined}
      options={help.map((h) => ({ value: h.value, label: h.value, help: h.help, needs: needs(h.value), disabled: !!needs(h.value) }))}
      optionRender={(o) => (
        <div className="fw-opt" title={o.data.needs ? t('form.option.needs', { cond: o.data.needs }) : String(o.data.help || t('form.value.no-help'))} data-testid="enum-option" data-value={o.data.value} data-needs={o.data.needs ?? ''}>
          <span className="fw-mono">{o.data.value}</span>
          {o.data.needs ? <span className="fw-opt-help">{t('form.option.needs', { cond: o.data.needs })}</span> : o.data.help ? <span className="fw-opt-help">{o.data.help}</span> : null}
        </div>
      )}
      onChange={(v) => onChange(v ?? null)}
    />
  );
}

function SecretControl({ c, value, stored, onChange, disabled, id }: { c: Extract<Control, { kind: 'secret' }>; value: unknown; stored: unknown; onChange: (v: unknown) => void; disabled?: boolean; id: string }) {
  const info = secretInfo(stored);
  const word = typeof value === 'string' && c.words.includes(value) ? value : '';
  const state = info?.['secret-name'] ? t('form.secret.named', { name: info['secret-name'] }) : info?.['is-set'] ? t('form.secret.set') : t('form.secret.unset');
  return (
    <div className="fw-secret">
      <Input.Password
        id={id}
        size="small"
        autoComplete="new-password"
        disabled={disabled || !!word}
        placeholder={info ? state : undefined}
        value={typeof value === 'string' && !word ? value : ''}
        onChange={(e) => onChange(e.target.value || undefined)}
        visibilityToggle={false}
      />
      {c.words.length > 0 && (
        <Select size="small" className="fw-secret-word" allowClear disabled={disabled} placeholder={t('form.secret.word')} value={word || undefined} options={c.words.map((w) => ({ value: w, label: w }))} onChange={(w) => onChange(w ?? undefined)} />
      )}
      {info?.fingerprint && (
        <span className="fw-note" data-testid="secret-fingerprint">
          <Text value={info.fingerprint} mono />
        </span>
      )}
    </div>
  );
}

/** A one-line box: text, a number, or a word of an "or" offered from a list beside whatever the other type takes. */
function TextInput({ f, c, value, onChange, readOnly, id }: { f: FieldMeta; c: Control; value: unknown; onChange: (v: unknown) => void; readOnly: boolean; id: string }) {
  const listId = c.kind === 'or' && c.words.length ? `${id}-words` : undefined;
  const unit = c.kind === 'number' ? c.unit : c.kind === 'or' && c.inner.kind === 'number' ? c.inner.unit : undefined;
  return (
    <>
      <Input
        id={id}
        size="small"
        disabled={readOnly}
        className={(c.kind === 'text' && c.mono) || (c.kind === 'or' && c.inner.kind === 'text' && c.inner.mono) ? 'fw-mono' : undefined}
        inputMode={c.kind === 'number' && !c.scaled ? 'numeric' : undefined}
        maxLength={c.kind === 'text' ? c.maxLen : undefined}
        list={listId}
        value={formatInput(c, value)}
        onChange={(e) => onChange(e.target.value === '' ? null : parseInput(c, e.target.value))}
        suffix={unit ? <span className="fw-unit">{unit}</span> : undefined}
      />
      {listId && c.kind === 'or' && (
        <datalist id={listId}>
          {c.words.map((w) => (
            <option key={w} value={w} />
          ))}
        </datalist>
      )}
    </>
  );
}

/** The one control for a field, by its type. data-control names which it is, for the generated test. */
export function FieldControl({ f, c, value, stored, onChange, readOnly, id, why }: { f: FieldMeta; c: Control; value: unknown; stored: unknown; onChange: (v: unknown) => void; readOnly: boolean; id: string; why?: (v: string) => string | null }) {
  const inner = (() => {
    switch (c.kind) {
      case 'switch':
        return <Switch id={id} size="small" checked={value === true} disabled={readOnly} onChange={(v) => onChange(v)} />;
      case 'select':
        return <EnumSelect f={f} options={c.options} value={value} onChange={onChange} disabled={readOnly} id={id} why={why} />;
      case 'multi':
        return <EnumSelect f={f} options={c.options} value={value} onChange={onChange} disabled={readOnly} id={id} multiple why={why} />;
      case 'pick':
        return <PickInput id={id} src={c.src} value={value} onChange={onChange} disabled={readOnly} maxLen={c.maxLen} />;
      case 'timezone':
        return <TimezonePicker id={id} value={value} onChange={onChange} disabled={readOnly} />;
      case 'picks':
        return <PickTags id={id} src={c.src} value={value} onChange={onChange} disabled={readOnly} why={chosenWhy(why, value)} />;
      case 'ref':
        return <RefSelect id={id} target={c.target} words={c.words} value={value} onChange={onChange} disabled={readOnly} />;
      case 'refs':
        return <RefSelect id={id} target={c.target} words={[]} value={value} onChange={onChange} disabled={readOnly} multiple />;
      case 'secret':
        return <SecretControl c={c} value={value} stored={stored} onChange={onChange} disabled={readOnly} id={id} />;
      case 'password':
        // No eye button: it is smaller than a 24 px target, and a secret typed once is not read back (A-4857).
        return <Input.Password id={id} size="small" autoComplete="current-password" disabled={readOnly} value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(e.target.value || undefined)} visibilityToggle={false} />;
      case 'or':
        if (c.inner.kind === 'list') {
          // A word, or a list: chips, a word being one chip on its own (A-4486).
          const el = f.type.elem?.elem;
          return <TagInput id={id} c={c} elemKind={el?.kind} value={value} onChange={onChange} disabled={readOnly} mono={c.inner.inner.kind === 'text' && c.inner.inner.mono} />;
        }
        return <TextInput f={f} c={c} value={value} onChange={onChange} readOnly={readOnly} id={id} />;
      case 'list':
        // One chip a value, never a bare text area: a text area is only for a value that is itself many lines (A-4486).
        return <TagInput id={id} c={c} elemKind={f.type.elem?.kind} value={value} onChange={onChange} disabled={readOnly} mono={c.inner.kind === 'text' && c.inner.mono} />;
      default:
        return <TextInput f={f} c={c} value={value} onChange={onChange} readOnly={readOnly} id={id} />;
    }
  })();
  return (
    <div className="fw-control" data-control={c.kind}>
      {inner}
    </div>
  );
}

/** A word already chosen stays as it is, so nothing stored is out of sight; one the row rules out is disabled. */
function chosenWhy(why: ((v: string) => string | null) | undefined, value: unknown) {
  if (!why) return undefined;
  const chosen = Array.isArray(value) ? value.map(String) : [];
  return (v: string) => (chosen.includes(v) ? null : why(v));
}

const GUARD: Record<string, Key> = { login: 'form.guard.login', 'backup-secrets': 'form.guard.secrets', addon: 'form.guard.addon' };
/** What a guarded field needs, as a sentence (its help, and the title of its switch in the window's title bar). */
export const guardText = (f: FieldMeta): string => (f.guard ? t(GUARD[f.guard] ?? 'form.guard.other', { guard: f.guard }) : '');

/** What the badge says in a word or three, so a reader sees what to do and need not hover (A-4989). */
const GUARDED: Record<string, Key> = { login: 'form.guarded.login', 'backup-secrets': 'form.guarded.secrets', addon: 'form.guarded.addon' };

/** A value as text for a hover: the running value of a pending field, a default. */
export function valueWords(f: FieldMeta, v: unknown): string {
  if (v === undefined || v === null) return t('form.unset');
  if (secretInfo(v)) return secretInfo(v)!['is-set'] ? t('form.secret.set') : t('form.secret.unset');
  if (refTargetOf(f.type)) return refText(f.type, v);
  return formatStatus(f.type, v)?.text ?? wordsOf(v);
}

/**
 * What an unset field's mark says: the default written out, so a reader sees what an unset field does without
 * opening its help (an unset NAT family is "default: ipv4", A-4426). A long default stays the word, and its help has it.
 */
export function defaultMark(f: FieldMeta): string {
  const words = f.default === undefined ? '' : valueWords(f, f.default);
  return words && words.length <= 20 && !words.includes('\n') ? t('form.unset-is', { v: words }) : t('form.unset');
}

export interface FieldState {
  /** The field cannot be changed here, and why. */
  readOnly?: string;
  /** The owner that manages its value, through the managed layer. */
  managedBy?: string;
  /** The running value, when the candidate's differs from it. */
  running?: { value: unknown };
  problem?: string;
}

export function FieldRow({ f, stored, edited, onEdit, isNew, state, winId, docsPath, why, hint }: { f: FieldMeta; stored: Row; edited: Row; onEdit: (name: string, v: unknown) => void; isNew: boolean; state: FieldState; winId: string | number; docsPath?: string; why?: (v: string) => string | null; hint?: boolean }) {
  const c = fieldControl(f);
  const has = f.name in edited;
  const value = has ? edited[f.name] : c.kind === 'secret' ? undefined : stored[f.name];
  const unset = !has && !(f.name in stored);
  const immutable = !!f.immutable && !isNew;
  const computed = !!f.computed;
  const readOnly = computed || immutable || !!state.readOnly || !!state.managedBy;
  const id = `fw-${winId}-${f.name}`;
  const help = [
    f.help,
    f.default !== undefined ? t('form.default', { v: valueWords(f, f.default) }) : '',
    f.impact && f.impact !== 'live' ? t('form.impact', { impact: f.impact }) : '',
    f.guard ? t(GUARD[f.guard] ?? 'form.guard.other', { guard: f.guard }) : '',
    f['node-specific'] ? t('form.node-specific') : '',
    f['keep-default'] ? t('form.keep-default') : '',
    f.type.rule ? t('form.rule', { rule: f.type.rule }) : '',
    computed ? t('form.computed') : immutable ? t('form.immutable') : '',
    state.readOnly ?? '',
  ]
    .filter(Boolean)
    .join('\n');
  const badges: ReactNode[] = [];
  if (f.guard) badges.push(<span key="g" className="fw-chip fw-chip-warn" data-testid="guard-mark" data-guard={f.guard} title={t(GUARD[f.guard] ?? 'form.guard.other', { guard: f.guard })}>{t(GUARDED[f.guard] ?? 'form.guarded')}</span>);
  if (state.managedBy) badges.push(<span key="m" className="fw-chip" data-testid="managed-badge" title={t('form.managed.help', { owner: madeBy(state.managedBy) })}>{t('form.managed', { owner: madeBy(state.managedBy) })}</span>);
  if (computed) badges.push(<span key="c" className="fw-chip" data-testid="computed-mark" title={t('form.computed')}>{t('form.computed.mark')}</span>);
  if (f['node-specific']) badges.push(<span key="n" className="fw-chip" title={t('form.node-specific')}>{t('form.node')}</span>);
  const shownValue = value === undefined && c.kind === 'switch' ? effective(f, stored) : value;
  return (
    <div className={`fw-field${has ? ' fw-field-edited' : ''}${state.problem ? ' fw-field-bad' : ''}${state.running ? ' fw-field-pending' : ''}`} data-testid="field" data-field={f.name} data-advanced={f.advanced ? 'yes' : undefined}>
      <span className="fw-field-head">
        <Tooltip title={<span className="fw-help">{help}</span>} placement="topLeft">
          <label htmlFor={id} className="fw-field-label">
            {f.name}
            {f.required && <span className="fw-req" aria-label={t('form.required')}> *</span>}
          </label>
        </Tooltip>
        {docsPath && <DocsLink path={docsPath} field={f.name} className="fw-field-docs" />}
        {hint && !docsPath && f.help && shortHelp(f.help) !== f.help && (
          // The whole help, one press or hover away: the line under the box is its first sentence only (A-4854).
          <Tooltip title={<span className="fw-help">{help}</span>} placement="topLeft" trigger={['hover', 'focus', 'click']}>
            <button type="button" className="fw-help-btn" aria-label={t('form.help.for', { field: f.name })} data-testid="field-help-more">
              <QuestionCircleOutlined aria-hidden="true" />
            </button>
          </Tooltip>
        )}
      </span>
      <div className="fw-field-control">
        <FieldControl f={f} c={c} value={shownValue} stored={stored[f.name]} onChange={(v) => onEdit(f.name, v)} readOnly={readOnly} id={id} why={why} />
        {(badges.length > 0 || (unset && f.default !== undefined) || state.running) && (
          <div className="fw-field-marks">
            {unset && f.default !== undefined && (
              <span className="fw-default" data-testid="field-default" title={t('form.default', { v: valueWords(f, f.default) })}>
                {defaultMark(f)}
              </span>
            )}
            {state.running && (
              <span className="fw-was" data-testid="field-was" title={t('form.was.help')}>
                {t('form.was', { v: valueWords(f, state.running.value) })}
              </span>
            )}
            {badges}
          </div>
        )}
        {c.kind === 'text' && c.maxLen && typeof value === 'string' && utf8Len(value) > c.maxLen && (
          <div className="fw-field-problem" role="alert" data-testid="field-too-long">
            {t('form.too-long', { n: utf8Len(value), max: c.maxLen })}
          </div>
        )}
        {hint && f.help && (
          // An action's argument says what it is under its box in one short line, not only on a hover (A-4666), and
          // the rest of its help is behind the (?) beside its name, so a form is not a mile long (A-4854).
          <div className="fw-field-help" id={`${id}-help`} data-testid="field-help">
            {shortHelp(f.help)}
          </div>
        )}
        {state.problem && (
          <div className="fw-field-problem" role="alert" data-testid="field-problem">
            {state.problem}
          </div>
        )}
      </div>
    </div>
  );
}

export interface FormProps {
  o: ObjectMeta;
  winId: string | number;
  stored: Row;
  edited: Row;
  onEdit: (name: string, v: unknown) => void;
  isNew: boolean;
  stateOf: (f: FieldMeta) => FieldState;
  /** The form's choices: SHOW_ADVANCED for its one Show advanced switch, 'open:<group>' for a section opened or closed. */
  advanced: Record<string, boolean>;
  onAdvanced: (key: string, on: boolean) => void;
  /** Status values a collapsed section's open condition reads, such as a rule's stateless (A-4768). */
  context?: Row;
  /** Fields the window draws itself, in its title bar (`disabled`, A-4980): the form leaves them out. */
  headerFields?: string[];
}

/** The key of a form's one Show advanced switch in its choices (A-4853). */
export const SHOW_ADVANCED = 'show-advanced';

/**
 * The General tab (A-4853): one Show advanced switch for the whole form, at its top right where it never moves, and
 * the schema's groups as sections, each with the same chevron left of its name to fold it. A field is drawn when its
 * conditions hold and it is common, Show advanced is on, or it holds a value, so nothing stored is out of sight; a
 * section with nothing drawn is not shown. A group the schema marks collapsed starts folded, with a one-line
 * summary, unless something in it is set or its open condition holds (A-4768); the user's choice is kept as
 * advanced['open:<group>'].
 */
export function FormView({ o, winId, stored, edited, onEdit, isNew, stateOf, advanced, onAdvanced, context, headerFields = [] }: FormProps) {
  const values = { ...stored, ...edited };
  const switchId = useId();
  const showAdv = !!advanced[SHOW_ADVANCED];
  const secs = sections(o)
    .map((s) => ({ ...s, fields: s.fields.filter((f) => !headerFields.includes(f.name)), advanced: s.advanced.filter((f) => !headerFields.includes(f.name)) }))
    .filter((s) => s.fields.length || s.advanced.length)
    .map((s) => {
      const vis = s.fields.filter((f) => shown(f, values, o));
      const adv = s.advanced.filter((f) => shown(f, values, o));
      return { s, vis, adv, held: adv.filter((f) => isSet(values[f.name])) };
    });
  // A form of one section is that section's fields, with no header over them: the tab already says what it is (A-4988).
  const bare = secs.length === 1;
  const nAdv = secs.reduce((n, x) => n + x.adv.length - x.held.length, 0);
  return (
    <div className="fw-form" data-testid="form">
      <div className="fw-form-bar" data-testid="form-bar">
        <AdvancedToggle n={nAdv} on={showAdv} onChange={(v) => onAdvanced(SHOW_ADVANCED, v)} id={switchId} />
      </div>
      <div className="fw-form-sections">
        {(() => {
          const drawn = secs.map(({ s, vis, adv, held }) => {
            const rows = [...vis, ...(showAdv ? adv : held)];
            if (!rows.length) return null;
            const chosen = advanced['open:' + s.group];
            const open = bare || (chosen ?? !startsClosed(o, s, { ...context, ...values }));
            const bodyId = `${switchId}-${s.group.replace(/\W+/g, '-')}`;
            return {
              group: s.group,
              node: (
                <section key={s.group} className={`fw-section${open ? '' : ' fw-section-closed'}${bare ? ' fw-section-bare' : ''}`} data-testid="section" data-group={s.group} data-open={open ? 'yes' : 'no'}>
                  {!bare && (
                  <header className="fw-section-head">
                    <h3>
                      <button type="button" className="fw-section-toggle" data-testid="section-toggle" aria-expanded={open} aria-controls={bodyId} onClick={() => onAdvanced('open:' + s.group, !open)}>
                        <RightOutlined className="fw-chevron" rotate={open ? 90 : 0} aria-hidden="true" />
                        <span>{s.group}</span>
                      </button>
                    </h3>
                    {!open && (
                      <span className="fw-section-summary" data-testid="section-summary">
                        {sectionSummary(s, values) ?? t('form.section.defaults')}
                      </span>
                    )}
                  </header>
                  )}
                  <div className="fw-section-body" id={bodyId}>
                    {(open ? rows : []).map((f) => (
                      <FieldRow key={f.name} f={f} stored={stored} edited={edited} onEdit={onEdit} isNew={isNew} state={stateOf(f)} winId={winId} docsPath={o.path} why={f['value-when'] ? (v) => optionWhy(f, v, values, o) : undefined} />
                    ))}
                  </div>
                </section>
              ),
            };
          });
          // Source then Destination, one after the other, are drawn side by side in a wide window (stacked in a
          // narrow one), so a person fills in both ends together; the same rows are in the same order on each side.
          const out: ReactNode[] = [];
          for (let i = 0; i < drawn.length; i++) {
            const d = drawn[i];
            if (!d) continue;
            const next = drawn[i + 1];
            if (d.group === 'Source' && next?.group === 'Destination') {
              out.push(
                <div key="source-destination" className="fw-section-pair" data-testid="section-pair">
                  {d.node}
                  {next.node}
                </div>,
              );
              i++;
            } else out.push(d.node);
          }
          return out;
        })()}
      </div>
    </div>
  );
}

/** The one Show advanced switch, drawn the same in a form and an action's panel. */
export function AdvancedToggle({ n, on, onChange, id }: { n: number; on: boolean; onChange: (on: boolean) => void; id: string }) {
  if (n === 0 && !on) return null;
  return (
    <label className="fw-adv" htmlFor={id} data-testid="show-advanced-label">
      {t('form.advanced', { n })}
      <Switch id={id} size="small" checked={on} onChange={onChange} data-testid="show-advanced" />
    </label>
  );
}

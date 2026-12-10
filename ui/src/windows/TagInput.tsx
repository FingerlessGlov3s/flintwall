import { useState, type ClipboardEvent, type KeyboardEvent } from 'react';
import { CloseOutlined } from '@ant-design/icons';
import { formatInput, parseInput, type Control } from '../schema/form';
import { t } from '../i18n';

// The control for a list (A-4486): one chip a value, with a box to type the next one, never a bare text area. A
// value is added by Enter, by leaving the box, or by typing or pasting a separator; a paste of many values (one a
// line, or separated as below) adds them all; Backspace in an empty box takes the last chip back into the box to
// edit; each chip has its own remove button. The values are sent as typed, for the core to refuse with its own
// message: the control never drops or fixes one.
//
// What separates values: a line break always. A comma or a space as well, where no value of the element's type can
// hold one (addresses, prefixes, numbers, names of the kinds below); a free-text list (a comment-like string) takes
// a line break or Enter only, so a value may hold a comma or a space.

/** The element kinds whose values never hold a comma or a space, so either separates two values. */
const COMPACT = new Set(['ip', 'prefix', 'mac', 'host', 'addr-match', 'nat-target', 'range', 'endpoint', 'gateway', 'label', 'duration', 'int', 'size', 'rate']);

/** The pattern that separates values typed or pasted into a list of this element kind. */
export function separatorFor(elemKind: string | undefined): RegExp {
  return elemKind && COMPACT.has(elemKind) ? /[\s,]+/ : /\r?\n+/;
}

/** Text typed or pasted, split into the values it holds; what is after the last separator is the unfinished one. */
export function splitTyped(text: string, sep: RegExp): { done: string[]; rest: string } {
  const parts = text.split(sep);
  const rest = parts.pop() ?? '';
  return { done: parts.map((s) => s.trim()).filter(Boolean), rest };
}

/**
 * The list's value after adding these typed values. For a word-or-list field (kind "or" over a list), a word alone
 * is the value, and any other value replaces a word with a list (the word and a list never mix, as the type says).
 */
export function addValues(c: Control, current: unknown, typed: string[]): unknown {
  const inner = c.kind === 'list' ? c.inner : c.kind === 'or' && c.inner.kind === 'list' ? c.inner.inner : c;
  const words = c.kind === 'or' ? c.words : [];
  let out: unknown = current;
  for (const raw of typed) {
    const v = raw.trim();
    if (!v) continue;
    if (words.includes(v)) {
      out = v;
      continue;
    }
    const list = Array.isArray(out) ? out : [];
    out = [...list, parseInput(inner, v)];
  }
  return out;
}

/** The value as the chips it shows: a word is one chip, a list one chip a value. */
export function chipsOf(c: Control, v: unknown): { text: string; word: boolean }[] {
  if (v === undefined || v === null || v === '') return [];
  const inner = c.kind === 'list' ? c.inner : c.kind === 'or' && c.inner.kind === 'list' ? c.inner.inner : c;
  if (typeof v === 'string' && c.kind === 'or' && c.words.includes(v)) return [{ text: v, word: true }];
  if (Array.isArray(v)) return v.map((x) => ({ text: formatInput(inner, x), word: false }));
  return [{ text: formatInput(inner, v), word: false }];
}

/** The value with chip i taken away; an empty list is null, which unsets the field. */
export function removeAt(v: unknown, i: number): unknown {
  if (!Array.isArray(v)) return null;
  const out = v.filter((_, j) => j !== i);
  return out.length ? out : null;
}

export function TagInput({
  id,
  c,
  elemKind,
  value,
  onChange,
  disabled,
  placeholder,
  mono,
}: {
  id: string;
  c: Control;
  elemKind?: string;
  value: unknown;
  onChange: (v: unknown) => void;
  disabled?: boolean;
  placeholder?: string;
  mono?: boolean;
}) {
  const [draft, setDraft] = useState('');
  const sep = separatorFor(elemKind);
  const chips = chipsOf(c, value);
  const commit = (typed: string[], rest = '') => {
    if (typed.length) onChange(addValues(c, value, typed));
    setDraft(rest);
  };
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      // Enter adds the value typed, and never submits anything else.
      e.preventDefault();
      if (draft.trim()) commit([draft]);
    } else if (e.key === 'Backspace' && draft === '' && chips.length) {
      // The last chip back into the box, to edit.
      e.preventDefault();
      onChange(removeAt(value, chips.length - 1));
      setDraft(chips[chips.length - 1].text);
    }
  };
  const onPaste = (e: ClipboardEvent<HTMLInputElement>) => {
    const text = e.clipboardData.getData('text');
    if (!sep.test(text) && !/\r?\n/.test(text)) return;
    e.preventDefault();
    const { done, rest } = splitTyped(`${draft}${text}`, new RegExp(`${sep.source}|\\r?\\n+`));
    commit(rest.trim() ? [...done, rest] : done);
  };
  return (
    <div className={`fw-tags${disabled ? ' fw-tags-disabled' : ''}`} data-testid="tags" onClick={(e) => (e.currentTarget.querySelector('input') as HTMLInputElement | null)?.focus()}>
      {chips.map((x, i) => (
        <span key={`${i}:${x.text}`} className="fw-tag" data-testid="tag" data-value={x.text}>
          <span className={`fw-tag-text${mono ? ' fw-mono' : ''}${x.word ? ' fw-tags-word' : ''}`}>{x.text}</span>
          {!disabled && (
            <button type="button" className="fw-tag-x" aria-label={t('tags.remove', { v: x.text })} title={t('tags.remove', { v: x.text })} onClick={() => onChange(x.word ? null : removeAt(value, i))} data-testid="tag-remove">
              <CloseOutlined aria-hidden="true" />
            </button>
          )}
        </span>
      ))}
      <input
        id={id}
        className={`fw-tags-input${mono ? ' fw-mono' : ''}`}
        disabled={disabled}
        value={draft}
        placeholder={chips.length ? t('tags.more') : (placeholder ?? t('tags.first'))}
        autoComplete="off"
        spellCheck={false}
        onChange={(e) => {
          const { done, rest } = splitTyped(e.target.value, sep);
          if (done.length) commit(done, rest);
          else setDraft(e.target.value);
        }}
        onKeyDown={onKey}
        onPaste={onPaste}
        onBlur={() => draft.trim() && commit([draft])}
      />
    </div>
  );
}

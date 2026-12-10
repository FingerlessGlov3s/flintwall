import { useMemo, useState } from 'react';
import { AutoComplete, Select } from 'antd';
import { useNames } from '../api/names';
import type { PickSource } from '../schema/form';
import { t } from '../i18n';
import { ZoneChip } from '../fw/bits';

// Pickers for a field that names something else (an interface, a zone, an alias, a service, a user) or takes an
// offered word (a protocol): the live names, searchable, shown as they are (a zone as its chip), and what else the
// type takes typed in where it takes it, such as a protocol number or a PPP interface that comes and goes (A-4501).
// One file of its own, so the form's other controls stay as they are.

interface Opt {
  value: string;
  disabled?: boolean;
  label: React.ReactNode;
  search: string;
}

/** The choices for a source and what is typed: names and words, and the same with ! when the type negates. */
export function pickOptions(names: string[], builtin: Set<string>, src: PickSource, query: string, zone: boolean, why?: (word: string) => string | null): Opt[] {
  const neg = src.negate && query.startsWith('!');
  const q = (neg ? query.slice(1) : query).toLowerCase();
  // What is typed exactly first, then names that start with it, then the rest that hold it.
  const rank = (n: string) => (!q ? 0 : n.toLowerCase() === q ? 0 : n.toLowerCase().startsWith(q) ? 1 : 2);
  const all = [...src.words.filter((w) => !names.includes(w)), ...names].filter((n) => !q || n.toLowerCase().includes(q));
  const ordered = all.map((n, i) => ({ n, i })).sort((a, b) => rank(a.n) - rank(b.n) || a.i - b.i).map((x) => x.n);
  const out: Opt[] = [];
  for (const n of ordered) {
    const v = neg ? `!${n}` : n;
    // A word the row's other fields rule out is offered disabled, with what it needs (A-4500); a name is never held back.
    const needs = src.words.includes(n) ? (why?.(n) ?? null) : null;
    out.push({
      value: v,
      search: v,
      disabled: !!needs,
      label: (
        <span className="fw-pick-opt" data-testid="pick-option" data-value={v} data-needs={needs ?? ''} title={needs ? t('form.option.needs', { cond: needs }) : src.help[n]}>
          {neg && <span className="fw-pick-not">{t('pick.not')}</span>}
          {zone && !src.words.includes(n) ? <ZoneChip name={n} /> : <span className="fw-mono">{n}</span>}
          {builtin.has(n) && <span className="fw-note"> {t('pick.builtin')}</span>}
          {needs ? <span className="fw-note"> {t('form.option.needs', { cond: needs })}</span> : src.help[n] ? <span className="fw-note fw-pick-help" data-testid="pick-help"> {src.help[n]}</span> : null}
        </span>
      ),
    });
  }
  return out;
}

const isZone = (src: PickSource) => src.target === '/firewall/zone';

function placeholder(src: PickSource, loaded: boolean, error: string): string {
  if (error) return error;
  if (src.target && !loaded) return t('app.loading');
  return src.negate ? t('pick.placeholder.not') : t('pick.placeholder');
}

/** One name: chosen from the list with search, or typed. */
export function PickInput({ src, value, onChange, disabled, id, maxLen }: { src: PickSource; value: unknown; onChange: (v: unknown) => void; disabled?: boolean; id: string; maxLen?: number }) {
  const n = useNames(src.target, src.field, src.action);
  const text = typeof value === 'string' ? value : value === undefined || value === null ? '' : String(value);
  const [q, setQ] = useState<string | null>(null);
  const options = useMemo(() => pickOptions(n.names, n.builtin, src, q ?? '', isZone(src)), [n, src, q]);
  return (
    <AutoComplete
      id={id}
      size="small"
      allowClear
      disabled={disabled}
      value={text}
      options={options}
      status={n.error ? 'error' : undefined}
      placeholder={placeholder(src, n.loaded, n.error)}
      maxLength={maxLen}
      onSearch={(s) => setQ(s)}
      onChange={(v) => onChange(typeof v === 'string' && v.trim() !== '' ? v.trim() : null)}
      onBlur={() => setQ(null)}
      popupMatchSelectWidth={false}
      data-testid="pick-input"
    />
  );
}

/** A list of names: each chosen from the list with search, or typed and kept with Enter or a comma. */
export function PickTags({ src, value, onChange, disabled, id, why }: { src: PickSource; value: unknown; onChange: (v: unknown) => void; disabled?: boolean; id: string; why?: (word: string) => string | null }) {
  const n = useNames(src.target, src.field, src.action);
  const vals = Array.isArray(value) ? value.map(String) : typeof value === 'string' && value ? [value] : [];
  const [q, setQ] = useState('');
  const options = useMemo(() => pickOptions(n.names, n.builtin, src, q, isZone(src), why), [n, src, q, why]);
  return (
    <Select
      id={id}
      size="small"
      mode="tags"
      className="fw-pick-tags"
      allowClear
      disabled={disabled}
      value={vals}
      options={options}
      filterOption={false}
      searchValue={q}
      onSearch={setQ}
      tokenSeparators={[',', ' ', '\n']}
      status={n.error ? 'error' : undefined}
      placeholder={placeholder(src, n.loaded, n.error)}
      tagRender={(p) => (
        <span className={`fw-pick-tag${isZone(src) ? ' fw-pick-tag-zone' : ''}`} data-testid="pick-tag" data-value={String(p.value)}>
          {isZone(src) && !String(p.value).startsWith('!') && !src.words.includes(String(p.value)) ? <ZoneChip name={String(p.value)} /> : <span className="fw-mono">{String(p.value)}</span>}
          {p.closable && !disabled && (
            <button type="button" className="fw-pick-x" aria-label={t('pick.remove', { v: String(p.value) })} onMouseDown={(e) => e.preventDefault()} onClick={p.onClose}>
              {'×'}
            </button>
          )}
        </span>
      )}
      onChange={(v: string[]) => {
        setQ('');
        const out = v.map((x) => x.trim()).filter(Boolean);
        // A word of an "or" chosen is the value alone (auto), never a list of it; a name added after it is a list
        // of names again.
        const last = out[out.length - 1];
        if (last && src.orWords?.includes(last)) onChange(last);
        else {
          const names = out.filter((x) => !src.orWords?.includes(x));
          onChange(names.length ? [...new Set(names)] : null);
        }
      }}
      data-testid="pick-tags"
    />
  );
}

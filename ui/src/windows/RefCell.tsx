import { refName } from '../api/refs';
import { ZoneChip } from '../fw/bits';
import type { TypeMeta } from '../schema/types';
import { Text } from '../text/Text';

// A list's or a detail's value that points at another object, shown by that object's name: a zone as its chip in
// its colour, anything else as its name, and the stored id only in the hover (and in Copy as CLI, which writes the
// name too). It covers a reference by id (ref, or a word or a ref, a list of refs) and a name that points at
// another object's (a type the schema says suggests a path's names), which is the name already (A-4502).

/** The path a type's values point at by id: a ref, an or of words and a ref, or a list of refs. */
export function refTargetOf(t: TypeMeta): string | undefined {
  if (t.kind === 'ref') return t.ref;
  if ((t.kind === 'or' || t.kind === 'list') && t.elem) return refTargetOf(t.elem);
  return undefined;
}

/** The path a type's values name rows of, by name: a string that suggests a path's names, or a list of them. */
export function namedTargetOf(t: TypeMeta): string | undefined {
  if (t.kind === 'string') return t.suggest?.path;
  if ((t.kind === 'or' || t.kind === 'list') && t.elem) return namedTargetOf(t.elem);
  return undefined;
}

const items = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v === undefined || v === null || v === '' ? [] : [String(v)]);

/** Each item of a value as its name, and the stored id where it was one. */
export function refItems(t: TypeMeta, v: unknown): { name: string; id?: string }[] {
  const target = refTargetOf(t);
  return items(v).map((x) => {
    if (!target) return { name: x };
    const n = refName(target, x);
    return n === undefined ? { name: x } : { name: n, id: x };
  });
}

/** The value as text: names, comma separated, for a filter and a sort. */
export function refText(t: TypeMeta, v: unknown): string {
  return refItems(t, v)
    .map((i) => i.name)
    .join(', ');
}

/** Whether a column of this type is drawn by RefCell. */
export const isRefLike = (t: TypeMeta) => !!refTargetOf(t) || !!namedTargetOf(t);

export function RefCell({ type, value }: { type: TypeMeta; value: unknown }) {
  const its = refItems(type, value);
  const zone = (refTargetOf(type) ?? namedTargetOf(type)) === '/firewall/zone';
  const ids = its.filter((i) => i.id).map((i) => `${i.name}: ${i.id}`);
  return (
    <span className="fw-refcell" data-testid="ref-cell" title={ids.length ? ids.join('\n') : undefined} data-ids={its.map((i) => i.id ?? '').join(',')}>
      {its.map((i, k) => (
        <span key={k} className="fw-refcell-item">
          {k > 0 && <span className="fw-refcell-sep">{', '}</span>}
          {zone && !i.name.startsWith('!') ? <ZoneChip name={i.name} /> : <Text value={i.name} />}
        </span>
      ))}
    </span>
  );
}

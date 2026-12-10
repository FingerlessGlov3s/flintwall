import { refRow, useRefVersion } from '../api/refs';
import { schemaStore } from '../api/stores';
import { isRowId } from '../wm/titles';
import { Text } from '../text/Text';
import { rowSummary } from './rowsummary';

// A value that names a row of another object as "<path>/<row id>", such as the object a trigger action holds: shown
// as the object's path and a name a person can read (a route as its destination and gateway), never the 26
// characters of the id, which stay in the hover. A row that is not there any more says so by its path alone.

/** The path and row id of a value that is an object path followed by a row id, or undefined for any other text. */
export function splitObjectRef(v: unknown): { path: string; id: string } | undefined {
  if (typeof v !== 'string') return undefined;
  const i = v.lastIndexOf('/');
  if (i <= 0 || !isRowId(v.slice(i + 1))) return undefined;
  return { path: v.slice(0, i), id: v.slice(i + 1) };
}

/** What a row of an object is called, or undefined while the rows are being read or it has none. */
export function objectRefName(path: string, id: string): string | undefined {
  const row = refRow(path, id);
  const o = schemaStore.get().byPath.get(path);
  if (!row || !o) return undefined;
  return rowSummary(o, row) || undefined;
}

export function ObjectRefCell({ value }: { value: string }) {
  useRefVersion();
  const ref = splitObjectRef(value);
  if (!ref) return <Text value={value} />;
  const name = objectRefName(ref.path, ref.id);
  return (
    <span className="fw-objref" data-testid="object-ref-cell" data-id={ref.id} title={`${ref.path}${name ? ` ${name}` : ''}\n${ref.id}`}>
      <span className="fw-objref-path">
        <Text value={ref.path} />
      </span>
      {name && <span className="fw-objref-name"> <Text value={name} /></span>}
    </span>
  );
}

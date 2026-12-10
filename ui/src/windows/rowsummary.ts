import { formatStatus } from '../schema/status';
import type { ObjectMeta, Row } from '../schema/types';
import { isRowId } from '../wm/titles';
import { refTargetOf, refText } from './RefCell';

// What a row with no name of its own is called in a window's title, the taskbar and the recent windows (A-4981):
// its key fields in words, such as "MGMT > SERVERS" for a zone policy, the address and its interface, the
// destination and its gateway. Never the row's id.

/** The fields that say what an unnamed row is, in order, and how they are joined. */
const KEYS: Record<string, { fields: string[]; join: string; max?: number }> = {
  '/firewall/policy': { fields: ['from', 'to'], join: ' > ' },
  '/firewall/nat': { fields: ['in-zone', 'out-zone', 'src-address', 'dst-address'], join: ' ', max: 3 },
  '/firewall/mangle': { fields: ['src-address', 'dst-address', 'protocol', 'dst-port'], join: ' ', max: 3 },
  '/ip/route': { fields: ['dst-address', 'gateway'], join: ' via ' },
  '/ipv6/route': { fields: ['dst-address', 'gateway'], join: ' via ' },
  '/routing/rule': { fields: ['src-address', 'dst-address', 'table'], join: ' ', max: 3 },
  '/ip/address': { fields: ['address', 'interface'], join: ' on ' },
  '/ip/neighbor': { fields: ['address', 'interface'], join: ' on ' },
  '/ipv6/address': { fields: ['address', 'interface'], join: ' on ' },
  '/ipv6/neighbor': { fields: ['address', 'interface'], join: ' on ' },
  '/firewall/alias-list/entry': { fields: ['address', 'hostname'], join: ' ', max: 1 },
  '/interface/wireguard/peer': { fields: ['public-key'], join: ' ' },
};

const isEmpty = (v: unknown) => v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);

/** A field's value as a word or two, or nothing: never an id. */
function wordOf(o: ObjectMeta, name: string, row: Row): string {
  const f = (o.fields ?? []).find((x) => x.name === name);
  const v = row[name];
  if (!f || isEmpty(v)) return '';
  const s = refTargetOf(f.type) ? refText(f.type, v) : (formatStatus(f.type, v, true)?.text ?? (typeof v === 'object' ? '' : String(v)));
  if (!s || isRowId(s)) return '';
  // A key is long; its first characters tell it apart.
  return f.type.kind === 'string' && name.endsWith('key') && s.length > 12 ? `${s.slice(0, 8)}...` : s;
}

/** A row's summary for its window's title, or '' when it has none: the caller then shows the object's name alone. */
export function rowSummary(o: ObjectMeta, row: Row): string {
  if (o.view) return '';
  const named = o.key && typeof row[o.key] === 'string' ? String(row[o.key]) : '';
  if (named && !isRowId(named)) return named;
  // A name leads, and stands alone; the key fields say what a row is that has none.
  const name = wordOf(o, 'name', row);
  if (name) return name;
  const key = KEYS[o.path];
  const parts = (key?.fields ?? []).map((n) => wordOf(o, n, row)).filter(Boolean);
  if (key && parts.length) return parts.slice(0, key.max ?? 2).join(key.join);
  // Any other object: the first two columns the list leads with that the row sets.
  return (o['list-columns'] ?? [])
    .filter((c) => !c.includes(':'))
    .map((c) => wordOf(o, c, row))
    .filter(Boolean)
    .slice(0, 2)
    .join(' ');
}

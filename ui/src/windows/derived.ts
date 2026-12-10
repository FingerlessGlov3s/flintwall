import { formatAddr, parseAddr, parsePrefix } from '../ip/ip';
import type { ObjectMeta, Row } from '../schema/types';

// Status a list can work out from the row itself while the box has not said it (a box with no kernel state for
// the row yet, or a status read that has not come back), so a column is never empty where the value is plain from
// the config. Each is the core's own rule, written again here, and is shown marked as worked out here (A-4503).

type Derive = (row: Row) => string | undefined;

// internal/recon/netdev: the far end's address in point-to-point form, otherwise the prefix's network.
const effectiveNetwork: Derive = (row) => {
  if (typeof row.network === 'string' && parseAddr(row.network)) return row.network;
  if (typeof row.address !== 'string') return undefined;
  const p = parsePrefix(row.address);
  return p ? `${formatAddr(p)}/${p.bits}` : undefined;
};

const DERIVED: Record<string, Derive> = {
  '/ip/address effective-network': effectiveNetwork,
  '/ipv6/address effective-network': effectiveNetwork,
};

/**
 * A status value worked out from the row, or undefined where there is no rule for it or nothing to work from. An
 * effective-<field> the box has not said is, until it does, the field as configured (or its default): the list
 * shows it in the field's place (columns.ts), so the column says what the config says rather than nothing.
 */
export function derivedStatus(o: ObjectMeta, name: string, row: Row): string | undefined {
  const own = DERIVED[`${o.path} ${name}`];
  if (own) return own(row);
  if (!name.startsWith('effective-')) return undefined;
  const f = (o.fields ?? []).find((x) => x.name === name.slice('effective-'.length));
  const v = f ? (row[f.name] ?? f.default) : undefined;
  return typeof v === 'string' || typeof v === 'number' ? String(v) : undefined;
}

/**
 * The default columns to leave out of sight: a field column no row has a value in (and the field has no default),
 * once there are rows. The user's own choice of columns is never changed, and the chooser still lists every one.
 */
export function emptyColumns(o: ObjectMeta, cols: string[], rows: Row[]): Set<string> {
  const out = new Set<string>();
  if (!rows.length) return out;
  for (const c of cols) {
    if (c.startsWith('status:') || c === o.key) continue;
    const f = (o.fields ?? []).find((x) => x.name === c);
    if (!f || f.default !== undefined) continue;
    if (rows.every((r) => r[c] === undefined || r[c] === null || r[c] === '' || (Array.isArray(r[c]) && (r[c] as unknown[]).length === 0))) out.add(c);
  }
  return out;
}

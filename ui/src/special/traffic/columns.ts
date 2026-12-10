import type { ObjectMeta } from '../../schema/types';

/** The columns a list of something with rates shows by default: both rates and the small graph (06-webui.md). */
export function trafficColumns(o: ObjectMeta): string[] | null {
  const names = new Set((o.status ?? []).map((s) => s.name));
  if (!names.has('rx-rate') || !names.has('tx-rate') || !names.has('rate-history')) return null;
  return ['status:rx-rate', 'status:tx-rate', 'status:rate-history'];
}

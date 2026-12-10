import { wm } from '../../wm/store';
import { loadZones, zoneByName } from '../../fw/stores';
import { get } from '../../api/client';
import { candidateStore } from '../../api/stores';
import { ruleFill, zoneName } from './rules';

// Adding a rule from where you are (A-4505): from a pair, its from and to; from a zone, its from; from the global
// list, nothing. The new rule's window opens with those filled in for review, staged only when the user adds it.

export async function addRule(from?: string, to?: string) {
  // A zone is referred to by its id: the zones are read first where no window has read them yet.
  if ((from && !zoneByName(from)) || (to && !zoneByName(to))) await loadZones(true);
  const fill = ruleFill(from, to, (z) => zoneByName(z)?.id);
  wm.open({ kind: 'object', path: '/firewall/rule', ...(Object.keys(fill).length ? { arg: JSON.stringify(fill) } : {}) });
}

/** The Firewall rules window on one from zone's pairs. */
export const openZoneRules = (zone: string) => wm.open({ kind: 'rules', path: '/firewall/rule', arg: JSON.stringify({ zone }) });

/**
 * A pair's zone policy window: the policy row the pair has, opened to edit; or, where it has none, the new-policy
 * form with the from and to zones filled in for review, staged only when the user adds it (matrix menu). The zones
 * are read as this session's candidate has them, so a zone added and not yet committed is found.
 */
export async function openPairPolicy(from: string, to: string, existing: boolean) {
  const cid = candidateStore.get().id;
  const opt = { background: true, ...(cid ? { candidate: cid } : {}) };
  const zs = await get<{ rows?: Record<string, unknown>[] }>('/rest/firewall/zone', opt);
  const ids = new Map<string, string>();
  const byId = new Map<string, string>();
  for (const z of zs.rows ?? []) {
    ids.set(String(z.name ?? ''), String(z.id ?? ''));
    byId.set(String(z.id ?? ''), String(z.name ?? ''));
  }
  if (existing) {
    const out = await get<{ rows?: Record<string, unknown>[] }>('/rest/firewall/policy', opt);
    const row = (out.rows ?? []).find((r) => zoneName(r.from, byId) === from && zoneName(r.to, byId) === to);
    if (row && typeof row.id === 'string') {
      wm.open({ kind: 'object', path: '/firewall/policy', row: row.id });
      return;
    }
  }
  const fill = ruleFill(from, to, (z) => ids.get(z));
  wm.open({ kind: 'object', path: '/firewall/policy', arg: JSON.stringify(fill) });
}

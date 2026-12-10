import { useEffect, useSyncExternalStore } from 'react';
import { ApiError, get, post } from './client';
import { candidateStore, schemaStore } from './stores';
import { events } from './events';
import { onDataChanged } from '../windows/bus';
import type { Row } from '../schema/types';

// The names a picker offers for a field that names something else by its name (an interface, a zone, an alias, a
// service): the values of one field of a path's rows, read from this session's candidate when there is one, and the
// rows of a read-only action of the path where the schema names one (the built-in services). Read once per source,
// again when the path, the candidate or the running config changes, as references are (A-4501, A-4269).

export interface Names {
  names: string[];
  /** Names the action gave (built in), apart, so the picker can say so. */
  builtin: Set<string>;
  error: string;
  loaded: boolean;
}

const EMPTY: Names = { names: [], builtin: new Set(), error: '', loaded: false };
const cache = new Map<string, Names>();
const loading = new Set<string>();
const ls = new Set<() => void>();
let version = 0;
const notify = () => {
  version++;
  ls.forEach((l) => l());
};

export const namesKey = (path: string, field: string, action?: string) => `${path}|${field}|${action ?? ''}`;

async function rowsOf(path: string): Promise<Row[]> {
  const cid = candidateStore.get().id;
  try {
    return (await get<{ rows: Row[] }>(`/rest${path}`, { background: true, ...(cid ? { candidate: cid } : {}) })).rows ?? [];
  } catch (e) {
    if (!(cid && e instanceof ApiError && e.status === 404)) throw e;
    return (await get<{ rows: Row[] }>(`/rest${path}`, { background: true })).rows ?? [];
  }
}

async function load(path: string, field: string, action?: string) {
  const k = namesKey(path, field, action);
  if (loading.has(k)) return;
  loading.add(k);
  try {
    const o = schemaStore.get().byPath.get(path);
    // A box without the object has no names to offer: the field is typed, as before.
    if (!o) {
      cache.set(k, { ...EMPTY, loaded: true });
      return;
    }
    let own: string[] = [];
    try {
      own = o.kind === 'singleton' ? [] : (await rowsOf(path)).map((r) => r[field]).filter((v): v is string => typeof v === 'string' && v !== '');
    } catch (e) {
      // A view the box cannot read now still has its kinds' names, below.
      if (!o.view) throw e;
    }
    // A view (every interface the kernel has) is joined by the names its kinds' config rows give, so a name that
    // does not exist yet (a VLAN not committed, a PPP link that is down) is offered too.
    if (o.view) {
      const kinds = schemaStore.get().doc?.objects.filter((x) => !x.view && x.kind === 'collection' && x.path.startsWith(`${path}/`) && x.path.split('/').length === path.split('/').length + 1 && (x.fields ?? []).some((f) => f.name === field)) ?? [];
      const more = await Promise.all(kinds.map((k) => rowsOf(k.path).catch(() => [] as Row[])));
      for (const rows of more)
        for (const r of rows) {
          const n = r[field] ?? r[`default-${field}`];
          if (typeof n === 'string' && n && !own.includes(n)) own.push(n);
        }
    }
    const builtin = new Set<string>();
    const a = action ? o.actions?.find((x) => x.name === action && x['read-only']) : undefined;
    if (a) {
      const out = await post<Record<string, unknown>>(`/rest${path}/action/${action}`, {}, { background: true }).catch(() => ({}) as Record<string, unknown>);
      const rows = out[a['shows-key'] ?? 'rows'];
      for (const r of Array.isArray(rows) ? rows : []) {
        const n = (r as Row)?.[field];
        if (typeof n === 'string' && n && !own.includes(n)) builtin.add(n);
      }
    }
    const names = [...new Set([...own, ...builtin])].sort((x, y) => x.localeCompare(y));
    cache.set(k, { names, builtin, error: '', loaded: true });
  } catch (e) {
    cache.set(k, { ...EMPTY, loaded: true, error: e instanceof Error ? e.message : String(e) });
  } finally {
    loading.delete(k);
    notify();
  }
}

function invalidate(path?: string) {
  if (path === undefined) cache.clear();
  else for (const k of [...cache.keys()]) if (k.startsWith(`${path}|`)) cache.delete(k);
  notify();
}

onDataChanged((p) => invalidate(p));
events.on((m) => (m.type === 'candidate' || m.type === 'commit') && invalidate());
let lastCand = '';
candidateStore.subscribe(() => {
  const id = candidateStore.get().id;
  if (id !== lastCand) {
    lastCand = id;
    invalidate();
  }
});

/** A path's names in one field, loaded when first asked for; none for no path. */
export function useNames(path: string | undefined, field: string | undefined, action?: string): Names {
  useSyncExternalStore(
    (l) => {
      ls.add(l);
      return () => void ls.delete(l);
    },
    () => version,
    () => version,
  );
  const k = path && field ? namesKey(path, field, action) : '';
  useEffect(() => {
    if (k && !cache.has(k)) void load(path!, field!, action);
  });
  return (k && cache.get(k)) || EMPTY;
}

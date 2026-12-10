import { useEffect, useSyncExternalStore } from 'react';
import { ApiError, get } from './client';
import { candidateStore, schemaStore } from './stores';
import { events } from './events';
import { onDataChanged } from '../windows/bus';
import type { Row } from '../schema/types';

// References by name: a reference is stored as the target row's id and shown as its key (A-3472), in forms,
// lists and Copy as CLI. Each target path's rows are read once, from this session's candidate when there is
// one, and read again when that path, the candidate or the running config changes (A-4269).

export interface RefRows {
  rows: { id: string; name: string }[];
  byId: Map<string, string>;
  /** The rows themselves, by id, for a label made of more than the key. */
  raw: Map<string, Row>;
  error: string;
  loaded: boolean;
}

const EMPTY: RefRows = { rows: [], byId: new Map(), raw: new Map(), error: '', loaded: false };
const cache = new Map<string, RefRows>();
const loading = new Set<string>();
const ls = new Set<() => void>();
let version = 0;
const notify = () => {
  version++;
  ls.forEach((l) => l());
};

function keyOf(target: string): string | undefined {
  return schemaStore.get().byPath.get(target)?.key;
}

async function load(target: string) {
  if (loading.has(target)) return;
  loading.add(target);
  try {
    const cid = candidateStore.get().id;
    let rows: Row[];
    try {
      rows = (await get<{ rows: Row[] }>(`/rest${target}`, { background: true, ...(cid ? { candidate: cid } : {}) })).rows ?? [];
    } catch (e) {
      if (!(cid && e instanceof ApiError && e.status === 404)) throw e;
      rows = (await get<{ rows: Row[] }>(`/rest${target}`, { background: true })).rows ?? [];
    }
    const key = keyOf(target);
    const list = rows.map((r) => ({ id: String(r.id), name: String((key && r[key]) ?? r.name ?? r.id) }));
    cache.set(target, { rows: list, byId: new Map(list.map((r) => [r.id, r.name])), raw: new Map(rows.map((r) => [String(r.id), r])), error: '', loaded: true });
  } catch (e) {
    cache.set(target, { ...EMPTY, loaded: true, error: e instanceof Error ? e.message : String(e) });
  } finally {
    loading.delete(target);
    notify();
  }
}

function invalidate(path?: string) {
  if (path === undefined) cache.clear();
  else cache.delete(path);
  notify();
}

onDataChanged((p) => invalidate(p));
events.on((m) => (m.type === 'candidate' || m.type === 'commit') && invalidate());
candidateStore.subscribe(() => {
  // A new or ended candidate changes what the names are read from.
  const id = candidateStore.get().id;
  if (id !== lastCand) {
    lastCand = id;
    invalidate();
  }
});
let lastCand = '';

/** A target's rows, by name, loaded when first asked for. */
export function useRefRows(target: string): RefRows {
  useSyncExternalStore(
    (l) => {
      ls.add(l);
      return () => void ls.delete(l);
    },
    () => version,
    () => version,
  );
  useEffect(() => {
    if (target && !cache.has(target)) void load(target);
  });
  return cache.get(target) ?? EMPTY;
}

/** A reference's name, or undefined while it is not known: for code outside a component (Copy as CLI). */
export function refName(target: string, id: string): string | undefined {
  const c = cache.get(target);
  if (!c && target) void load(target);
  return c?.byId.get(id);
}

/** A target's row by id, or undefined while it is not known: the whole row, for a label such as a route's. */
export function refRow(target: string, id: string): Row | undefined {
  const c = cache.get(target);
  if (!c && target) void load(target);
  return c?.raw.get(id);
}

/** Re-renders a component when any name is learnt. */
export function useRefVersion(): number {
  return useSyncExternalStore(
    (l) => {
      ls.add(l);
      return () => void ls.delete(l);
    },
    () => version,
    () => version,
  );
}

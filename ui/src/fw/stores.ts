import { useEffect, useState, useSyncExternalStore } from 'react';
import { get, patch, post } from '../api/client';
import { schemaStore } from '../api/stores';
import { localKind, parseAddr, parseRange } from '../ip/ip';
import { serviceKey, type ServiceIndex } from './model';

// What the firewall's windows share and read once: the zones with their colours, the services by port, the
// aliases' contents for alias:, the country and network of addresses on screen, and the user's saved searches.

function store<T>(initial: T) {
  let v = initial;
  const ls = new Set<() => void>();
  return {
    get: () => v,
    set(next: T) {
      v = next;
      ls.forEach((l) => l());
    },
    subscribe(l: () => void) {
      ls.add(l);
      return () => void ls.delete(l);
    },
  };
}

// Zones: name, id and colour (the zone's own color setting, display only). Read when a window needs them, again
// after a commit.

export interface ZoneInfo {
  id: string;
  name: string;
  color: string;
  interfaces: string[];
}
const zones = store<{ byName: Map<string, ZoneInfo>; loaded: boolean }>({ byName: new Map(), loaded: false });
let zonesLoading: Promise<void> | null = null;

export function loadZones(force = false) {
  if (!schemaStore.get().byPath.has('/firewall/zone')) return Promise.resolve();
  if (zonesLoading && !force) return zonesLoading;
  zonesLoading = get<{ rows: Record<string, unknown>[] }>('/rest/firewall/zone', { background: true })
    .then((out) => {
      const m = new Map<string, ZoneInfo>();
      for (const r of out.rows ?? []) m.set(String(r.name ?? ''), { id: String(r.id ?? ''), name: String(r.name ?? ''), color: typeof r.color === 'string' ? r.color : '', interfaces: Array.isArray(r.interfaces) ? r.interfaces.map(String) : [] });
      zones.set({ byName: m, loaded: true });
    })
    .catch(() => zones.set({ ...zones.get(), loaded: true }));
  return zonesLoading;
}
export function useZones() {
  const z = useSyncExternalStore(zones.subscribe, zones.get);
  useEffect(() => void loadZones(), []);
  return z;
}
export const zoneByName = (n: string) => zones.get().byName.get(n);

/** The colours the zone's color setting takes, from the schema, so a value added there is known here. */
export function zoneColours(): string[] {
  const f = schemaStore.get().byPath.get('/firewall/zone')?.fields?.find((x) => x.name === 'color');
  return f?.type.values ?? [];
}

// Services: the built-ins (the service list's builtins action) and the box's own rows, by protocol and port, for
// the log and the history, which record only the port. A port two services share is named by the first.

let services: ServiceIndex | null = null;
let servicesLoading: Promise<ServiceIndex> | null = null;

export function loadServices(): Promise<ServiceIndex> {
  if (services) return Promise.resolve(services);
  if (servicesLoading) return servicesLoading;
  const idx: ServiceIndex = new Map();
  const add = (name: string, protos: unknown, ports: unknown) => {
    const ps = Array.isArray(protos) ? protos.map(String) : [];
    for (const port of Array.isArray(ports) ? ports.map(String) : []) {
      if (!/^\d+$/.test(port)) continue;
      for (const p of ps) if (!idx.has(serviceKey(p, Number(port)))) idx.set(serviceKey(p, Number(port)), name);
    }
  };
  const has = schemaStore.get().byPath.has('/firewall/service-list');
  servicesLoading = (async () => {
    if (has) {
      const own = await get<{ rows: Record<string, unknown>[] }>('/rest/firewall/service-list', { background: true }).catch(() => ({ rows: [] }));
      for (const r of own.rows ?? []) add(String(r.name), r.protocol, r['dst-port']);
      const b = await post<{ services?: Record<string, unknown>[] }>('/rest/firewall/service-list/action/builtins', {}, { background: true }).catch(() => ({ services: [] }));
      for (const s of b.services ?? []) add(String(s.name), s.protocol, s['dst-port']);
    }
    services = idx;
    return idx;
  })();
  return servicesLoading;
}

// Aliases' contents for alias:, read with the alias's show-entries, a thousand at a time, up to a bound: an alias
// larger than that is too large to match here, and the search says so rather than match some of it.

export const ALIAS_MAX = 50000;
type Ranges = { v6: boolean; lo: bigint; hi: bigint }[];
const aliasStore = store<{ ranges: Map<string, Ranges | 'loading' | 'too-large' | 'missing'>; v: number }>({ ranges: new Map(), v: 0 });
let aliasNames: string[] = [];

export function useAliasVersion() {
  return useSyncExternalStore(aliasStore.subscribe, () => aliasStore.get().v);
}

export async function loadAliasNames(): Promise<string[]> {
  if (aliasNames.length || !schemaStore.get().byPath.has('/firewall/alias-list')) return aliasNames;
  const out = await get<{ rows: Record<string, unknown>[] }>('/rest/firewall/alias-list', { background: true }).catch(() => ({ rows: [] }));
  aliasNames = (out.rows ?? []).map((r) => String(r.name ?? '')).filter(Boolean);
  return aliasNames;
}

/** An alias's ranges if read, starting the read if not; 'loading', 'too-large' or 'missing' otherwise. */
export function aliasRanges(name: string): Ranges | 'loading' | 'too-large' | 'missing' {
  const have = aliasStore.get().ranges.get(name);
  if (have) return have;
  const put = (v: Ranges | 'loading' | 'too-large' | 'missing') => {
    const m = new Map(aliasStore.get().ranges);
    m.set(name, v);
    aliasStore.set({ ranges: m, v: aliasStore.get().v + 1 });
  };
  put('loading');
  void (async () => {
    const out: Ranges = [];
    try {
      for (let offset = 0; ; offset += 1000) {
        const page = await post<{ total?: number; entries?: string[] }>(`/rest/firewall/alias-list/${encodeURIComponent(name)}/action/show-entries`, { offset, limit: 1000 }, { background: true });
        if ((page.total ?? 0) > ALIAS_MAX) return put('too-large');
        for (const s of page.entries ?? []) {
          const r = parseRange(s);
          if (r) out.push(r);
        }
        if (!page.entries?.length || offset + 1000 >= (page.total ?? 0)) break;
      }
      put(out);
    } catch {
      put('missing');
    }
  })();
  return 'loading';
}

// Country and network of addresses, from the box's own database (/firewall/ip-database info), in batches of up to
// 500 and only for addresses on screen. Nothing goes outside the box, and a private address is never asked about.

export interface GeoInfo {
  country?: string;
  countryName?: string;
  as?: number;
  org?: string;
  network?: string;
}
const geo = store<{ map: Map<string, GeoInfo | null>; v: number; error: string; attribution: string }>({ map: new Map(), v: 0, error: '', attribution: '' });

/**
 * An info answer read: each address's country and network, and the database's attribution line, which its licence
 * asks to be shown wherever its data is (shown as text, never as a link built from what the box sent).
 */
export function readInfo(out: { addresses?: Record<string, unknown>[]; attribution?: unknown }): { found: Map<string, GeoInfo>; attribution: string } {
  const found = new Map<string, GeoInfo>();
  for (const r of out.addresses ?? []) {
    found.set(String(r.address ?? ''), {
      country: typeof r.country === 'string' ? r.country : undefined,
      countryName: typeof r['country-name'] === 'string' ? r['country-name'] : undefined,
      as: typeof r['as-number'] === 'number' ? r['as-number'] : undefined,
      org: typeof r.organisation === 'string' ? r.organisation : undefined,
      network: typeof r.network === 'string' ? r.network : typeof r['country-network'] === 'string' ? r['country-network'] : undefined,
    });
  }
  return { found, attribution: typeof out.attribution === 'string' ? out.attribution : '' };
}
const queued = new Set<string>();
let timer: ReturnType<typeof setTimeout> | undefined;
export const GEO_BATCH = 500;
/** For tests: how many lookups were sent, and how many addresses each held. */
export const geoSent: number[] = [];

export function useGeo() {
  return useSyncExternalStore(geo.subscribe, geo.get);
}

/** Whether an address is one to look up: global, not private, loopback, link-local or multicast. */
export function lookable(addr: string): boolean {
  const a = parseAddr(addr);
  return !!a && localKind(a) === '';
}

/** Asks for the addresses' country soon, once each, in batches. Addresses already known or asked for are skipped. */
export function wantGeo(addrs: string[]) {
  if (!schemaStore.get().byPath.has('/firewall/ip-database')) return;
  const m = geo.get().map;
  let added = false;
  for (const a of addrs) {
    if (!a || m.has(a) || queued.has(a) || !lookable(a)) continue;
    queued.add(a);
    added = true;
  }
  if (!added) return;
  clearTimeout(timer);
  timer = setTimeout(flushGeo, 120);
}

async function flushGeo() {
  const all = [...queued];
  queued.clear();
  for (let i = 0; i < all.length; i += GEO_BATCH) {
    const batch = all.slice(i, i + GEO_BATCH);
    geoSent.push(batch.length);
    try {
      const out = await post<{ addresses?: Record<string, unknown>[]; attribution?: unknown }>('/rest/firewall/ip-database/action/info', { addresses: batch }, { background: true });
      const m = new Map(geo.get().map);
      batch.forEach((a) => m.set(a, null));
      const { found, attribution } = readInfo(out);
      for (const [a, g] of found) m.set(a, g);
      geo.set({ map: m, v: geo.get().v + 1, error: '', attribution: attribution || geo.get().attribution });
    } catch (e) {
      const m = new Map(geo.get().map);
      batch.forEach((a) => m.set(a, null));
      geo.set({ ...geo.get(), map: m, v: geo.get().v + 1, error: e instanceof Error ? e.message : String(e) });
    }
  }
}

// Saved searches: named searches of the Firewall and Log windows, per user, in ui-state's searches. An entry is
// "<window>:<name>=<query>", the window being firewall or log; the range rides in the query as range:<span>.

export interface SavedSearch {
  window: string;
  name: string;
  query: string;
}
const saved = store<{ list: SavedSearch[]; loaded: boolean; error: string }>({ list: [], loaded: false, error: '' });

export function decodeSearch(s: string): SavedSearch | null {
  const colon = s.indexOf(':');
  const eq = s.indexOf('=', colon + 1);
  if (colon <= 0 || eq <= colon + 1) return null;
  return { window: s.slice(0, colon), name: s.slice(colon + 1, eq), query: s.slice(eq + 1) };
}
export const encodeSearch = (x: SavedSearch) => `${x.window}:${x.name.replace(/[=:]/g, ' ')}=${x.query}`;

export function useSavedSearches() {
  const s = useSyncExternalStore(saved.subscribe, saved.get);
  useEffect(() => {
    if (saved.get().loaded) return;
    get<{ searches?: string[] }>('/rest/system/user/ui-state', { background: true })
      .then((u) => saved.set({ list: (u.searches ?? []).map(decodeSearch).filter((x): x is SavedSearch => !!x), loaded: true, error: '' }))
      .catch((e) => saved.set({ ...saved.get(), loaded: true, error: e instanceof Error ? e.message : String(e) }));
  }, []);
  return s;
}

export async function putSavedSearch(x: SavedSearch | null, remove?: SavedSearch) {
  const rest = saved.get().list.filter((s) => !(s.window === (x ?? remove)!.window && s.name === (x ?? remove)!.name));
  const list = x ? [...rest, x] : rest;
  saved.set({ ...saved.get(), list });
  try {
    await patch('/rest/system/user/ui-state', { searches: list.map(encodeSearch) }, { background: true });
    saved.set({ ...saved.get(), error: '' });
  } catch (e) {
    saved.set({ ...saved.get(), error: e instanceof Error ? e.message : String(e) });
  }
}

/** A value that changes once a second while on, for windows that show ages. */
export function useTick(on: boolean, ms = 1000) {
  const [n, setN] = useState(0);
  useEffect(() => {
    if (!on) return;
    const id = setInterval(() => setN((x) => x + 1), ms);
    return () => clearInterval(id);
  }, [on, ms]);
  return n;
}

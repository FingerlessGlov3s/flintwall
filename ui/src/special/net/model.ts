import { useEffect, useMemo, useState } from 'react';
import { readRecent } from '../../api/recent';
import { useLive } from '../../api/useLive';

/** The interface view as the dashboard, the network map and the top bar read it: only the columns they show, so a
 * pushed change is a few bytes a row, not each row's rate history (A-4739). One URL, so they share one read. */
export const IFACE_LIVE = '/rest/interface?limit=1000&fields=name,type,running,disabled,owner,rx-rate,tx-rate';
import { events } from '../../api/events';
import { get } from '../../api/client';

// What the network map and the dashboard's WAN widget draw (06-webui.md, Special windows: "a live diagram of
// zones, interfaces, tunnels and WANs, with status and traffic"): every interface the kernel has (the /interface
// view), placed in the zone that names it, WAN zones first. A WAN is an interface of a zone whose role is wan.
// The layout is a pure function, unit-tested.

export interface Iface {
  name: string;
  type: string;
  running: boolean;
  disabled: boolean;
  rx: number;
  tx: number;
  owner?: string;
}

export interface Zone {
  id?: string;
  name: string;
  color?: string;
  role?: string;
  interfaces: string[];
}

/** Interface types that are tunnels or sessions over something else, drawn dashed. */
export const TUNNEL_TYPES = new Set(['wireguard', 'gre', 'gretap', 'ip6gre', 'ip6gretap', 'ipip', 'ip6tnl', 'sit', 'vxlan', 'ppp', 'pppoe', 'l2tp', 'geneve', 'tun']);
export const isTunnel = (i: Pick<Iface, 'type' | 'name'>) => TUNNEL_TYPES.has(i.type) || /^ppp\d|^wg\d/.test(i.name);

const str = (v: unknown) => (typeof v === 'string' ? v : '');
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
const yes = (v: unknown) => v === true || v === 'yes';

/** A row of the /interface view, whose values are its status, at the top or under status. */
export function ifaceOf(row: Record<string, unknown>): Iface {
  const s = (row.status && typeof row.status === 'object' ? (row.status as Record<string, unknown>) : row) as Record<string, unknown>;
  return { name: str(s.name) || str(row.name), type: str(s.type), running: yes(s.running), disabled: yes(s.disabled), rx: num(s['rx-rate']), tx: num(s['tx-rate']), owner: str(s.owner) || undefined };
}

export function zoneOf(row: Record<string, unknown>): Zone {
  const ifs = Array.isArray(row.interfaces) ? row.interfaces.map(String) : [];
  return { id: str(row.id) || undefined, name: str(row.name), color: str(row.color) || undefined, role: str(row.role) || undefined, interfaces: ifs };
}

export interface Column {
  zone: Zone | null;
  wan: boolean;
  nodes: Iface[];
}

/**
 * The map's columns: one per zone, WAN zones first then by name, each with its interfaces by name, and one more
 * for interfaces no zone names (the loopback and a container's host end among them) when there are any. An
 * interface a zone names that the kernel does not have is drawn as not running, so a missing one is seen.
 */
export function layoutMap(zones: Zone[], ifaces: Iface[]): Column[] {
  const byName = new Map(ifaces.map((i) => [i.name, i]));
  const placed = new Set<string>();
  const zs = [...zones].sort((a, b) => Number(b.role === 'wan') - Number(a.role === 'wan') || a.name.localeCompare(b.name));
  const cols: Column[] = zs.map((z) => ({
    zone: z,
    wan: z.role === 'wan',
    nodes: [...new Set(z.interfaces)].sort().map((n) => {
      placed.add(n);
      return byName.get(n) ?? { name: n, type: '', running: false, disabled: false, rx: 0, tx: 0 };
    }),
  }));
  const rest = ifaces.filter((i) => !placed.has(i.name)).sort((a, b) => a.name.localeCompare(b.name));
  if (rest.length) cols.push({ zone: null, wan: false, nodes: rest });
  return cols;
}

/** The WAN interfaces: those of a zone whose role is wan, with what the kernel says of each. */
export function wans(zones: Zone[], ifaces: Iface[]): Iface[] {
  return layoutMap(zones, ifaces)
    .filter((c) => c.wan)
    .flatMap((c) => c.nodes);
}

// The zones change only with a commit: read again after one, or after ZONES_TTL, not with every rate poll (A-4376).
const ZONES_TTL = 30_000;
let zonesAt = 0;
let zonesRead: Promise<{ rows: Record<string, unknown>[]; err: string }> | null = null;
events.on((m) => {
  if (m.type === 'commit' || m.type === 'hello' || m.type === 'gap') zonesAt = 0;
});
function readZones() {
  if (zonesRead && Date.now() - zonesAt < ZONES_TTL) return zonesRead;
  zonesAt = Date.now();
  zonesRead = get<{ rows?: Record<string, unknown>[] }>('/rest/firewall/zone', { background: true }).then(
    (o) => ({ rows: o.rows ?? [], err: '' }),
    (e: unknown) => {
      zonesAt = 0; // a failed read is tried again at the next poll
      return { rows: [] as Record<string, unknown>[], err: e instanceof Error ? e.message : String(e) };
    },
  );
  return zonesRead;
}

export async function loadNet(): Promise<{ zones: Zone[]; ifaces: Iface[]; zoneErr: string }> {
  const [ifs, zs] = await Promise.all([readRecent<{ rows?: Record<string, unknown>[] }>(IFACE_LIVE, 0), readZones()]);
  return { ifaces: (ifs.rows ?? []).map(ifaceOf).filter((i) => i.name), zones: zs.rows.map(zoneOf).filter((z) => z.name), zoneErr: zs.err };
}

/** The window an interface opens: its type's own object when the schema has one, else the view's row. */
export function windowPathOf(i: Pick<Iface, 'type' | 'owner'>, has: (p: string) => boolean): string {
  // One no config row names (the kernel's own, or another's) has no row under its type: the view's row is its window.
  if (i.owner && i.owner !== 'static') return '/interface';
  for (const p of [`/interface/${i.type}`, `/interface/${i.type}-client`]) if (i.type && has(p)) return p;
  return '/interface';
}

/** The interfaces' view as a live read: pushed over the event socket while it is open, polled every ms while not
 * (A-4737); the zones read as loadNet reads them, again after a commit. */
export function useLiveNet(on: boolean, ms: number): { v: { zones: Zone[]; ifaces: Iface[]; zoneErr: string } | null; err: string } {
  const live = useLive<{ rows?: Record<string, unknown>[] }>(on ? IFACE_LIVE : null, on, ms);
  const [zs, setZs] = useState<{ rows: Record<string, unknown>[]; err: string } | null>(null);
  useEffect(() => {
    if (!on) return;
    let stop = false;
    const rd = () => void readZones().then((z) => !stop && setZs(z));
    rd();
    const id = setInterval(rd, ZONES_TTL);
    const off = events.on((m) => {
      if (m.type === 'commit' || m.type === 'hello') setTimeout(rd, 0);
    });
    return () => {
      stop = true;
      clearInterval(id);
      off();
    };
  }, [on]);
  const v = useMemo(
    () => (live.v && zs ? { ifaces: (live.v.rows ?? []).map(ifaceOf).filter((i) => i.name), zones: zs.rows.map(zoneOf).filter((z) => z.name), zoneErr: zs.err } : null),
    [live.v, zs],
  );
  return { v, err: live.err };
}

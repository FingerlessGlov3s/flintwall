import type { ObjectMeta } from './types';
import { labelOfSegment } from './words';

// The Interfaces window's scopes and its New menu, made from the schema's paths under /interface. The window lists
// every interface the kernel has (the /interface view) and filters it by type; the tables that hang off an interface
// (a WireGuard tunnel's peers, a bridge's ports, a client's sessions) and the PPP clients, whose rows are settings
// before they are ever interfaces, are scopes of the same window. The CLI keeps its per-type paths: nothing here
// renames a path. Pure: the schema is given, the answer is data.

export const IFACE = '/interface';
const PEER = '/interface/wireguard/peer';
export const PEERS_PATH = PEER;

/** The groups of the New menu, in the order they are drawn. */
export const NEW_GROUPS = [
  { id: 'link', label: 'Ethernet level' },
  { id: 'tunnel', label: 'Tunnels' },
  { id: 'vpn', label: 'VPN' },
  { id: 'ppp', label: 'PPP' },
  { id: 'other', label: 'Other' },
] as const;
export type NewGroup = (typeof NEW_GROUPS)[number]['id'];

/** Where each path of the schema stands in the New menu; one the table does not know stands under Other. */
const GROUP_OF: Record<string, NewGroup> = {
  '/interface/ethernet': 'link',
  '/interface/vlan': 'link',
  '/interface/bridge': 'link',
  '/interface/bridge/port': 'link',
  '/interface/bridge/vlan': 'link',
  '/interface/bond': 'link',
  '/interface/veth': 'link',
  '/interface/loopback': 'link',
  '/interface/gre': 'tunnel',
  '/interface/ipip': 'tunnel',
  '/interface/sit': 'tunnel',
  '/interface/vxlan': 'tunnel',
  '/interface/wireguard': 'vpn',
  '/interface/wireguard/peer': 'vpn',
  '/interface/l2tp-client': 'ppp',
  '/interface/pppoe-client': 'ppp',
};

/** What the New menu calls an object: a collection's title is plural for the child tables ("WireGuard peers"). */
const NEW_LABEL: Record<string, string> = {
  '/interface/bridge/port': 'Bridge port',
  '/interface/bridge/vlan': 'Bridge VLAN',
  '/interface/wireguard/peer': 'WireGuard peer',
  '/interface/l2tp-client': 'L2TP client',
  '/interface/pppoe-client': 'PPPoE client',
};

const under = (objects: ObjectMeta[]) => objects.filter((o) => o.path.startsWith(IFACE + '/'));
const depth = (p: string) => p.split('/').length - 2;

export interface NewEntry {
  path: string;
  label: string;
  group: NewGroup;
}

/** What the user can create: every stored object under /interface, in its group, by label. */
export function newEntries(objects: ObjectMeta[]): NewEntry[] {
  return under(objects)
    .filter((o) => !o.view && o.kind !== 'singleton')
    .map((o) => ({ path: o.path, label: NEW_LABEL[o.path] ?? o.title, group: GROUP_OF[o.path] ?? 'other' }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/** The New menu's groups with their entries, empty groups left out. */
export function newMenu(objects: ObjectMeta[]): { id: NewGroup; label: string; entries: NewEntry[] }[] {
  const all = newEntries(objects);
  return NEW_GROUPS.map((g) => ({ ...g, entries: all.filter((e) => e.group === g.id) })).filter((g) => g.entries.length);
}

/** The scopes that are another table: a child table, and a PPP client (a setting before it is an interface). */
export function tableScopes(objects: ObjectMeta[]): { path: string; label: string }[] {
  return under(objects)
    .filter((o) => depth(o.path) >= 2 || o.path.endsWith('-client'))
    .map((o) => ({ path: o.path, label: o.title }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/** The type a row of the view has for an object at depth one: its last segment, without -client. */
export const typeOfPath = (p: string) => p.slice(IFACE.length + 1).replace(/-client$/, '');

/** The types to filter the view by: the schema's own, and any a row has that the schema has no object for. */
export function typeScopes(objects: ObjectMeta[], seen: string[]): { type: string; label: string }[] {
  const out = new Map<string, string>();
  for (const o of under(objects)) if (depth(o.path) === 1 && !o.view && !o.path.endsWith('-client')) out.set(typeOfPath(o.path), o.title);
  for (const s of seen) if (s && !out.has(s)) out.set(s, labelOfSegment(s));
  return [...out].map(([type, label]) => ({ type, label })).sort((a, b) => a.label.localeCompare(b.label));
}

/** A window's scope as it is kept in its argument: a type of the view, or a path of another table. */
export type Scope = { kind: 'all' } | { kind: 'type'; type: string } | { kind: 'table'; path: string };

export const scopeKey = (s: Scope): string => (s.kind === 'all' ? '' : s.kind === 'type' ? `type:${s.type}` : `table:${s.path}`);
export function scopeOf(key: string): Scope {
  if (key.startsWith('type:')) return { kind: 'type', type: key.slice(5) };
  if (key.startsWith('table:')) return { kind: 'table', path: key.slice(6) };
  return { kind: 'all' };
}

/** Every path under /interface that the window reaches (a New entry, a table scope, or a row's own window by its type). */
export function reached(objects: ObjectMeta[]): Set<string> {
  const s = new Set<string>([IFACE]);
  for (const e of newEntries(objects)) s.add(e.path);
  for (const t of tableScopes(objects)) s.add(t.path);
  for (const o of under(objects)) if (depth(o.path) === 1) s.add(o.path);
  return s;
}

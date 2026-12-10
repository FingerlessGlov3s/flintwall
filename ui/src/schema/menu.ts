import type { ObjectMeta } from './types';
import { buildTree, type MenuNode } from './tree';
import { lowerFirst, upperFirst } from './words';
import { IFACE } from './ifaces';

// The Settings tree of the left menu: the schema's path tree (tree.ts), the same groups and paths as the CLI (A-5320).
// Every object stands at its own path: /ip/dhcp-server under /ip, /system/ntp under /system, with no group the menu
// invents. Three things leave the tree because the Tools block holds them (the /tool objects, the System log and the
// interface's own remembered settings, which Preferences opens), the interfaces are one entry (the Interfaces window
// holds every type, its tables and its New menu: schema/ifaces.ts), and the Firewall's long alphabetical list is cut
// into four headed parts (headings only: the paths under them are still /firewall/...).

/** The objects the Tools block opens: every /tool object one level deep that is not a view (the page's own rule). */
export function toolObjects(objects: ObjectMeta[]): ObjectMeta[] {
  return objects.filter((o) => o.path.startsWith('/tool/') && o.path.indexOf('/', 6) < 0 && !o.view);
}

/** The path that is the System log's, which Tools opens; the web UI's remembered settings, which Preferences opens. */
export const LOG_PATH = '/log';
export const UI_STATE_PATH = '/system/user/ui-state';

/** Paths the Settings tree does not hold, because another place in the menu opens them. */
export function leftOut(objects: ObjectMeta[]): Set<string> {
  return new Set([...toolObjects(objects).map((o) => o.path), LOG_PATH, UI_STATE_PATH]);
}

/** The groups, in the tree: id, label key and the paths (with all their children) each holds. */
export interface Part {
  id: string;
  label: string;
  paths: string[];
}

/** The Firewall's headed parts, each with the paths under /firewall it holds. */
export const FIREWALL_PARTS: Part[] = [
  { id: 'live', label: 'Live views', paths: ['/firewall/connection', '/firewall/connection-log', '/firewall/history', '/firewall/listener'] },
  { id: 'rules', label: 'Rule tables', paths: ['/firewall/rule', '/firewall/nat', '/firewall/mangle', '/firewall/policy', '/firewall/simulate'] },
  { id: 'objects', label: 'Objects', paths: ['/firewall/alias-list', '/firewall/zone', '/firewall/service-list', '/firewall/port-map', '/firewall/ip-database'] },
  { id: 'engine', label: 'Engine settings', paths: ['/firewall/settings', '/firewall/conntrack', '/firewall/ct-timeout-policy', '/firewall/helper'] },
];

/** A branch with no object of its own is named from its path; these say it better. */
const BRANCH_LABEL: Record<string, string> = { '/ip': 'IPv4', '/queue': 'Queues', '/system/addresses': 'Stale addresses' };

function prune(n: MenuNode) {
  n.children.forEach(prune);
  n.children = n.children.filter((c) => c.object || c.children.length);
}

function sort(n: MenuNode) {
  n.children.sort((a, b) => a.label.localeCompare(b.label));
  n.children.forEach(sort);
}

const stem = (w: string) => w.toLowerCase().replace(/s$/, '');

/**
 * A child's label without the words its parent already says: "BGP peers" under BGP is "Peers", "DHCP classes" under
 * "DHCP servers" is "Classes". Only whole leading words are taken, and never all of them.
 */
export function shortLabel(label: string, parent: string): string {
  const a = label.split(' ');
  const b = parent.split(' ');
  let i = 0;
  while (i < a.length - 1 && i < b.length && stem(a[i]) === stem(b[i])) i++;
  if (!i) return label;
  const rest = a.slice(i).join(' ');
  return upperFirst(rest);
}

function shorten(n: MenuNode, under: string) {
  for (const c of n.children) {
    const own = c.label;
    // System's own children keep their names: "System settings" is not a bare "Settings" in a block called Settings.
    if (under && n.path !== '/system' && c.group !== 'header') c.label = shortLabel(own, under);
    shorten(c, c.group === 'header' ? under : own);
  }
}

/** The Settings tree of a schema: every object path in it once, except the ones leftOut names. */
export function composeMenu(objects: ObjectMeta[]): MenuNode[] {
  const out = leftOut(objects);
  const root: MenuNode = { path: '', label: '', children: buildTree(objects.filter((o) => !out.has(o.path))) };
  const relabel = (n: MenuNode) => {
    if (!n.object && BRANCH_LABEL[n.path]) n.label = BRANCH_LABEL[n.path];
    n.children.forEach(relabel);
  };
  relabel(root);
  // One entry for every interface: the types and the tables under /interface are the Interfaces window's (ifaces.ts).
  const ifc = root.children.find((n) => n.path === IFACE);
  if (ifc) ifc.children = [];
  const fw = root.children.find((n) => n.path === '/firewall');
  if (fw) {
    const parts = FIREWALL_PARTS.map((p) => {
      const g = { path: `grp:firewall:${p.id}`, label: p.label, group: 'header' as const, children: [] as MenuNode[] };
      for (const path of p.paths) {
        const at = fw.children.findIndex((c) => c.path === path);
        if (at >= 0) g.children.push(...fw.children.splice(at, 1));
      }
      return g;
    }).filter((g) => g.children.length);
    fw.children = [...parts, ...fw.children];
  }
  prune(root);
  sort(root);
  shorten(root, '');
  // The short labels ("Addresses" for "IPv4 addresses") change the order, so the tree is sorted again by what is shown.
  sort(root);
  // Sorting must not undo the Firewall's order of parts: they are headed groups, in the order above.
  if (fw) fw.children.sort((a, b) => (a.group === 'header' ? FIREWALL_PARTS.findIndex((p) => `grp:firewall:${p.id}` === a.path) : 99) - (b.group === 'header' ? FIREWALL_PARTS.findIndex((p) => `grp:firewall:${p.id}` === b.path) : 99) || a.label.localeCompare(b.label));
  return root.children;
}

/** Every object path the tree opens: the nodes that stand for an object, and those a branch opens from its first entry. */
export function treePaths(nodes: MenuNode[]): string[] {
  const out: string[] = [];
  const walk = (n: MenuNode) => {
    if (n.object) out.push(n.path);
    n.children.forEach(walk);
  };
  nodes.forEach(walk);
  return out;
}

/** The first entry of a branch that is also an object: "Interfaces" opens from "All interfaces". */
export function allOf(title: string): string {
  return `All ${lowerFirst(title)}`;
}

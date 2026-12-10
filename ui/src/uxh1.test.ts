import { describe, expect, it } from 'vitest';
import menuPaths from './fixtures/menu-paths.json';
import { allOf, composeMenu, FIREWALL_PARTS, leftOut, shortLabel, toolObjects, treePaths } from './schema/menu';
import { segmentLabel, type MenuNode } from './schema/tree';
import type { ObjectMeta } from './schema/types';
import { reached } from './schema/ifaces';

// The left menu's Settings tree on the product's own paths and titles (the fixture is kept true by
// go test ./internal/web -run TestMenuPathsFixtureIsTrue).
const objects = (menuPaths as { path: string; title: string }[]).map((r) => ({ path: r.path, title: r.title, help: '', kind: 'collection', fields: [] }) as unknown as ObjectMeta);

const walk = (nodes: MenuNode[], f: (n: MenuNode, parent?: MenuNode) => void, parent?: MenuNode) => nodes.forEach((n) => (f(n, parent), walk(n.children, f, n)));

// Every path the menu opens: the tree, the Interfaces window's types, tables and New entries, the Tools block's /tool
// objects and System log, and Preferences' link.
function reachable(objs: ObjectMeta[], tree: MenuNode[]): Set<string> {
  const s = new Set([...treePaths(tree), ...reached(objs)]);
  toolObjects(objs).forEach((o) => s.add(o.path));
  if (objs.some((o) => o.path === '/log')) s.add('/log');
  if (objs.some((o) => o.path === '/system/user/ui-state')) s.add('/system/user/ui-state');
  return s;
}

describe('the left menu keeps every path reachable', () => {
  it('the fixture is the whole product schema', () => {
    expect(objects.length).toBeGreaterThan(150);
    expect(objects.some((o) => o.path === '/system/user/ui-state')).toBe(true);
  });
  it('every schema path is reachable from the menu, once in the tree', () => {
    const tree = composeMenu(objects);
    const got = reachable(objects, tree);
    const missing = objects.map((o) => o.path).filter((p) => !got.has(p));
    expect(missing).toEqual([]);
    const inTree = treePaths(tree);
    expect(new Set(inTree).size).toBe(inTree.length);
  });
  it('control: a path dropped from the tree is found missing', () => {
    const tree = composeMenu(objects);
    // Drop the node of /firewall/zone wherever it stands.
    walk(tree, (n) => {
      n.children = n.children.filter((c) => c.path !== '/firewall/zone');
    });
    const missing = objects.map((o) => o.path).filter((p) => !reachable(objects, tree).has(p));
    expect(missing).toEqual(['/firewall/zone']);
  });
  it('control: the tools, System log and remembered settings are not in the tree, so they depend on their own entries', () => {
    const paths = new Set(treePaths(composeMenu(objects)));
    for (const p of leftOut(objects)) expect(paths.has(p)).toBe(false);
    expect(leftOut(objects).has('/tool/ping')).toBe(true);
    expect(leftOut(objects).has('/log')).toBe(true);
    expect(paths.has('/system/user/ui-state')).toBe(false);
  });
  it('a tool that is a view stays in the tree, because the Tools block does not list it', () => {
    const odd = [...objects, { path: '/tool/viewed', title: 'Viewed', help: '', kind: 'view', view: true, fields: [] } as unknown as ObjectMeta];
    expect(treePaths(composeMenu(odd))).toContain('/tool/viewed');
  });
});

describe('the tree has the groups the owner asked for', () => {
  const tree = composeMenu(objects);
  const top = (label: string) => tree.find((n) => n.label === label);
  it('has one Interfaces entry, no group of tunnels and no submenu of types', () => {
    expect(top('VPN and tunnels')).toBeUndefined();
    const ifc = tree.find((n) => n.path === '/interface')!;
    expect(ifc.label).toBe('Interfaces');
    expect(ifc.children).toEqual([]);
    expect(treePaths(tree).filter((p) => p.startsWith('/interface/'))).toEqual([]);
  });
  it('has no group of services: each service stands at the path the CLI has for it', () => {
    expect(top('Services')).toBeUndefined();
    const at = (p: string) => {
      let found: string | undefined;
      walk(tree, (n, parent) => {
        if (n.path === p) found = parent?.path ?? '';
      });
      return found;
    };
    const want: Record<string, string> = { '/ip/dhcp-server': '/ip', '/ip/dns': '/ip', '/ip/mdns-relay': '/ip', '/ipv6/dhcp-server': '/ipv6', '/ipv6/nd': '/ipv6', '/system/ntp': '/system', '/system/snmp': '/system', '/system/lldp': '/system', '/system/service': '/system', '/system/service/api': '/system/service', '/system/service/ssh': '/system/service', '/system/service/web': '/system/service' };
    for (const [p, parent] of Object.entries(want)) expect(at(p), p).toBe(parent);
    // Control: the check can fail (a path the menu does not have is undefined, not its parent).
    expect(at('/nowhere')).toBeUndefined();
  });
  it('mirrors the CLI: every entry stands under the node of its parent path (the Firewall headings aside)', () => {
    const bad: string[] = [];
    const visit = (nodes: MenuNode[], parent: string) => {
      for (const n of nodes) {
        if (n.group === 'header') {
          visit(n.children, parent);
          continue;
        }
        expect(n.group).toBeUndefined();
        if (n.path.slice(0, n.path.lastIndexOf('/')) !== parent) bad.push(`${n.path} under ${parent || '(top)'}`);
        visit(n.children, n.path);
      }
    };
    visit(tree, '');
    expect(bad).toEqual([]);
    // Control: a node put under the wrong parent is found.
    const wrong: MenuNode[] = [{ path: '/ip', label: 'IPv4', children: [{ path: '/system/ntp', label: 'NTP', children: [] }] }];
    const w: string[] = [];
    for (const c of wrong[0].children) if (c.path.slice(0, c.path.lastIndexOf('/')) !== wrong[0].path) w.push(c.path);
    expect(w).toEqual(['/system/ntp']);
  });
  it('lists each level in the order of the labels shown (control: a planted pair out of order is found)', () => {
    const out: string[] = [];
    const check = (nodes: MenuNode[], where: string) => {
      const names = nodes.filter((n) => n.group !== 'header').map((n) => n.label);
      const sorted = [...names].sort((a, b) => a.localeCompare(b));
      if (JSON.stringify(names) !== JSON.stringify(sorted)) out.push(where);
    };
    check(tree, '(top)');
    walk(tree, (n) => check(n.children, n.path));
    expect(out).toEqual([]);
    const planted: MenuNode[] = ['Routes', 'Addresses'].map((label) => ({ path: '/x/' + label, label, children: [] }));
    const before = out.length;
    check(planted, 'planted');
    expect(out.length).toBe(before + 1);
  });
  it('cuts the Firewall into four headed parts, none holding more than eight', () => {
    const fw = top('Firewall')!;
    const heads = fw.children.filter((c) => c.group === 'header');
    expect(heads.map((h) => h.label)).toEqual(FIREWALL_PARTS.map((p) => p.label));
    for (const h of heads) expect(h.children.length).toBeLessThanOrEqual(8);
    expect(fw.children.filter((c) => c.group !== 'header')).toEqual([]);
  });
  it('writes IPv6 the product way and has no group called Tool', () => {
    expect(tree.map((n) => n.label)).toContain('IPv6');
    expect(tree.map((n) => n.label)).not.toContain('IPV6');
    expect(tree.map((n) => n.label)).not.toContain('Tool');
    expect(segmentLabel('ipv6')).toBe('IPv6');
  });
  it('no two siblings read alike, and no entry is called All', () => {
    const seen: string[] = [];
    walk(tree, (n, parent) => {
      const same = (parent?.children ?? tree).filter((c) => c.label === n.label && c.group !== 'header');
      if (same.length > 1) seen.push(`${parent?.label}: ${n.label}`);
      expect(n.label).not.toBe('All');
    });
    expect(seen).toEqual([]);
  });
  it('a child does not repeat its parent', () => {
    expect(shortLabel('BGP peers', 'BGP')).toBe('Peers');
    expect(shortLabel('Container images', 'Containers')).toBe('Images');
    expect(shortLabel('DHCP server lease history', 'DHCP servers')).toBe('Lease history');
    expect(shortLabel('Disks', 'Disk')).toBe('Disks'); // never all of it
    expect(shortLabel('Zone policy', 'Firewall')).toBe('Zone policy');
    const bgp = tree.find((n) => n.path === '/routing')!.children.find((c) => c.path === '/routing/bgp')!;
    expect(bgp.children.map((c) => c.label)).toContain('Peers');
  });
  it('the branch that is also an object opens from an entry named for what it lists', () => {
    expect(allOf('Interfaces')).toBe('All interfaces');
    expect(allOf('DHCP servers')).toBe('All DHCP servers');
    expect(allOf('IPv6 pools')).toBe('All IPv6 pools');
  });
  it('System has no second Addresses and no Settings of its own name', () => {
    const sys = top('System')!;
    expect(sys.children.filter((c) => c.label === 'Addresses').length).toBe(0);
    // Each family has its own table and window (A-5212): IPv4's under /ip, IPv6's under /ipv6.
    // Each family has its own table and window (A-5212): IPv4's under the IPv4 branch, IPv6's under IPv6, each named
    // Addresses there as the branch says the family.
    const ip = tree.find((n) => n.path === '/ip')!;
    const ip6 = tree.find((n) => n.path === '/ipv6')!;
    expect(ip.label).toBe('IPv4');
    expect(ip.children.find((c) => c.label === 'Addresses')?.path).toBe('/ip/address');
    expect(ip6.children.find((c) => c.label === 'Addresses')?.path).toBe('/ipv6/address');
    expect(sys.children.map((c) => c.label)).toContain('System settings');
  });
});

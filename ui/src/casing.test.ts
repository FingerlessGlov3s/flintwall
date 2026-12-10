import { describe, expect, it } from 'vitest';
import menuPaths from './fixtures/menu-paths.json';
import { en } from './strings/en';
import { allOf, composeMenu } from './schema/menu';
import { segmentLabel, type MenuNode } from './schema/tree';
import { canonical, wrongCase } from './schema/words';
import { pathName } from './special/uistate/model';
import { kindWords } from './special/dash/Dashboard';
import { shortLabel } from './schema/menu';
import type { ObjectMeta } from './schema/types';

// Brand, protocol and acronym casing (T-UI-32): the words we write are cased as people write them, whether typed in the
// catalogue or built from a path or a title. CLI names and paths stay lowercase and are not read as text.

const objects = (menuPaths as { path: string; title: string }[]).map((r) => ({ path: r.path, title: r.title, help: '', kind: 'collection', fields: [] }) as unknown as ObjectMeta);
const labels = (nodes: MenuNode[]): string[] => nodes.flatMap((n) => [n.label, ...(n.object ? [allOf(n.object.title)] : []), ...labels(n.children)]);

describe('the check itself can fail', () => {
  it('catches planted wrong forms', () => {
    for (const bad of ['All wireGuard', 'Wireguard peers', 'Ipsec policies', 'Vlan list', 'Dhcp servers', 'Dns cache', 'Ntp', 'Pppoe client', 'Bgp peers', 'Ospf areas', 'Ssh keys', 'Tls certificates', 'Arp table', 'Nat rules', 'Vpn', 'Lldp neighbours', 'Vrrp groups', 'Openvpn', 'Qos', 'Ipv6 pools', 'ipsec policies']) {
      expect(wrongCase(bad).length, bad).toBeGreaterThan(0);
    }
  });
  it('lets the right forms and CLI names through (controls)', () => {
    for (const ok of ['All WireGuard', 'IPsec policies', 'VLAN', 'DHCP servers', 'PPPoE client', 'IPv4 and IPv6', 'Set /ip/dhcp-server to wireguard', 'the field dhcp-server', '/interface/wireguard']) {
      expect(wrongCase(ok), ok).toEqual([]);
    }
  });
  it('the label builder gives the right spelling and the old bug is gone', () => {
    expect(allOf('WireGuard')).toBe('All WireGuard');
    expect(allOf('OpenVPN tunnels')).toBe('All OpenVPN tunnels');
    expect(allOf('IPsec policies')).toBe('All IPsec policies');
    expect(allOf('Interfaces')).toBe('All interfaces');
    expect(allOf('VLANs')).toBe('All VLANs');
    expect(segmentLabel('wireguard')).toBe('WireGuard');
    expect(segmentLabel('ipsec')).toBe('IPsec');
    expect(segmentLabel('pppoe-client')).toBe('PPPoE client');
    expect(segmentLabel('ospf-area')).toBe('OSPF area');
    expect(canonical('nope')).toBeUndefined();
    expect(pathName('/interface/wireguard', new Map())).toBe('WireGuard');
    expect(pathName('/ip/dhcp-server', new Map())).toBe('DHCP server');
    expect(kindWords('ospf-neighbor-down:eth0')).toBe('OSPF neighbor down');
    expect(kindWords('wireguard-peer-stale:wg0')).toBe('WireGuard peer stale');
    expect(shortLabel('WireGuard peers', 'Tunnels')).toBe('WireGuard peers');
    expect(shortLabel('Tunnels WireGuard peers', 'Tunnels')).toBe('WireGuard peers');
  });
});

describe('every string the page writes is cased right', () => {
  it('the catalogue (control: it names these words in their right form, so the scan has something to read)', () => {
    const text = Object.values(en).join(' ');
    for (const w of ['SSH', 'IPv6', 'VLAN']) expect(text, w).toContain(w);
    const bad = Object.entries(en).flatMap(([k, v]) => wrongCase(v).map((w) => `${k}: ${w} in "${v}"`));
    expect(bad).toEqual([]);
  });
  it('the schema titles', () => {
    const bad = objects.flatMap((o) => wrongCase(o.title).map((w) => `${o.path}: ${w}`));
    expect(bad).toEqual([]);
  });
  it('every label of the composed left menu, with the All items', () => {
    const bad = labels(composeMenu(objects)).flatMap((l) => wrongCase(l).map((w) => `${l}: ${w}`));
    expect(bad).toEqual([]);
  });
  it('every segment of every path as a label', () => {
    const segs = new Set(objects.flatMap((o) => o.path.split('/').filter(Boolean)));
    const bad = [...segs].flatMap((s) => wrongCase(segmentLabel(s)).map((w) => `${s}: ${w}`));
    expect(bad).toEqual([]);
  });
});

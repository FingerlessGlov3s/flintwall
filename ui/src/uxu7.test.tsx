// T-UI-38's offline part: one Interfaces entry in the left menu, its New menu and its scopes, a tunnel's peers (the
// columns, the handshake in words and tone, the summary), the status fixes, every top-level entry with an icon, and a
// search hit for an interface row opening its type's window. Each check has its control.
import { afterEach, describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import menuPaths from './fixtures/menu-paths.json';
import { schemaStore } from './api/stores';
import { composeMenu } from './schema/menu';
import { newEntries, newMenu, reached, scopeKey, scopeOf, tableScopes, typeScopes } from './schema/ifaces';
import { items } from './shell/LeftMenu';
import { GROUP_ICONS, pathIconName } from './shell/pathicons';
import { StatusValue, StatusView } from './windows/StatusView';
import { belongsTo, endpointOf, handshakeOf, peerColumns, peerExtras, shortKey, statsOf, tunnelPeerIds } from './windows/peers';
import { runAct } from './search/Palette';
import { wm } from './wm/store';
import type { MenuNode } from './schema/tree';
import type { ObjectMeta, StatusMeta } from './schema/types';

const objects = (menuPaths as { path: string; title: string }[]).map((r) => ({ path: r.path, title: r.title, help: '', kind: 'collection', fields: [] }) as unknown as ObjectMeta);
// The views of the product: the interface view and the session views are read-only.
const withViews = objects.map((o) => (o.path === '/interface' || o.path.endsWith('/session') ? ({ ...o, view: true } as ObjectMeta) : o));

describe('the New menu', () => {
  const menu = newMenu(withViews);
  const group = (id: string) => menu.find((g) => g.id === id)?.entries.map((e) => e.path) ?? [];
  it('groups every type that can be created, as the owner asked', () => {
    expect(group('link')).toEqual(expect.arrayContaining(['/interface/vlan', '/interface/bridge', '/interface/bond']));
    expect(group('tunnel').sort()).toEqual(['/interface/gre', '/interface/ipip', '/interface/sit', '/interface/vxlan']);
    expect(group('vpn').sort()).toEqual(['/interface/wireguard', '/interface/wireguard/peer']);
    expect(group('ppp').sort()).toEqual(['/interface/l2tp-client', '/interface/pppoe-client']);
    expect(menu.find((g) => g.id === 'vpn')!.entries.map((e) => e.label)).toContain('WireGuard peer');
  });
  it('offers nothing that is read-only (control: the session views are in the scopes, not here)', () => {
    const all = newEntries(withViews).map((e) => e.path);
    expect(all).not.toContain('/interface');
    expect(all.some((p) => p.endsWith('/session'))).toBe(false);
    expect(tableScopes(withViews).map((x) => x.path)).toEqual(expect.arrayContaining(['/interface/l2tp-client/session', '/interface/pppoe-client/session']));
  });
  it('puts a type the table does not know under Other (control: it is not lost)', () => {
    const odd = [...withViews, { path: '/interface/newkind', title: 'New kind', help: '', kind: 'collection', fields: [] } as unknown as ObjectMeta];
    expect(newMenu(odd).find((g) => g.id === 'other')!.entries.map((e) => e.path)).toContain('/interface/newkind');
    expect(group('other')).not.toContain('/interface/newkind');
  });
});

describe('the scopes of the window', () => {
  it('keep every path under /interface reachable (control: one left out is found)', () => {
    const under = withViews.map((o) => o.path).filter((p) => p.startsWith('/interface'));
    expect(under.filter((p) => !reached(withViews).has(p))).toEqual([]);
    const cut = withViews.filter((o) => o.path !== '/interface/bridge/port');
    const r = reached(cut);
    expect(r.has('/interface/bridge/port')).toBe(false);
  });
  it('hold the peers, the ports, the VLANs, the PPP clients and the sessions as tables', () => {
    const t = tableScopes(withViews).map((x) => x.path);
    for (const p of ['/interface/wireguard/peer', '/interface/bridge/port', '/interface/bridge/vlan', '/interface/l2tp-client', '/interface/pppoe-client', '/interface/l2tp-client/session']) expect(t).toContain(p);
    // Control: a tunnel itself is a type of the view, not a table.
    expect(t).not.toContain('/interface/wireguard');
  });
  it('filter by the types of the schema and the types the rows have, labelled', () => {
    const types = typeScopes(withViews, ['ppp', 'loopback', 'wireguard']);
    const by = Object.fromEntries(types.map((x) => [x.type, x.label]));
    expect(by.wireguard).toBe('WireGuard');
    expect(by.vlan).toBe('VLAN');
    expect(by.ppp).toBeTruthy();
    expect(types.filter((x) => x.type === 'wireguard')).toHaveLength(1);
    // Control: a client's config object is a table, never a type of the view.
    expect(by['pppoe']).toBeUndefined();
  });
  it('are kept in the window argument and read back', () => {
    for (const s of [{ kind: 'all' as const }, { kind: 'type' as const, type: 'vlan' }, { kind: 'table' as const, path: '/interface/wireguard/peer' }]) expect(scopeOf(scopeKey(s))).toEqual(s);
    expect(scopeKey({ kind: 'table', path: '/interface/wireguard/peer' })).toBe('table:/interface/wireguard/peer');
  });
});

describe('the left menu', () => {
  const tree = composeMenu(withViews);
  it('has one Interfaces entry that opens the view and no submenu under it', () => {
    const ifc = tree.find((n) => n.path === '/interface')!;
    expect(ifc.children).toEqual([]);
    const it0 = items(tree).find((i) => i && 'key' in i && i.key === 'open:/interface');
    expect(it0).toBeTruthy();
    // Control: the groups of the CLI's tree are still branches with entries.
    expect(tree.find((n) => n.path === '/system')!.children.length).toBeGreaterThan(5);
  });
  // A top-level entry without an icon fails here: the owner saw a group bare beside entries that had one.
  const bare = (nodes: MenuNode[]) => nodes.filter((n) => (n.group ? !GROUP_ICONS[n.path.replace(/^grp:/, '')] : !pathIconName(n.path))).map((n) => n.label);
  it('gives every top-level entry an icon (control: an entry with none is found)', () => {
    expect(bare(tree)).toEqual([]);
    const rendered = items(tree) as { icon?: unknown; key: string }[];
    expect(rendered.filter((i) => !i.icon).map((i) => i.key)).toEqual([]);
    expect(bare([...tree, { path: '/nothing/here', label: 'Planted', children: [] }])).toEqual(['Planted']);
    expect(bare([...tree, { path: 'grp:planted', label: 'Planted group', group: 'branch', children: [] }])).toEqual(['Planted group']);
  });
});

describe('a tunnel peer', () => {
  it('reads a public key short, the whole key kept in the hover (control: a short value is kept whole)', () => {
    const k = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFG=';
    expect(shortKey(k)).toBe('AbCdEfGh\u2026EFG=');
    expect(shortKey(k).length).toBeLessThan(k.length);
    expect(shortKey('short')).toBe('short');
  });
  it('says how long ago the handshake was, with a tone and the word, and never for none', () => {
    expect(handshakeOf({ 'last-handshake': '2026-12-06T10:00:00Z', 'last-handshake-age': 42 })).toMatchObject({ text: '42s ago', tone: 'ok' });
    expect(handshakeOf({ 'last-handshake': 'x', 'last-handshake-age': 2 })).toMatchObject({ text: 'just now', tone: 'ok' });
    expect(handshakeOf({ 'last-handshake': 'x', 'last-handshake-age': 181 })).toMatchObject({ tone: 'warning' });
    expect(handshakeOf({ 'last-handshake': 'x', 'last-handshake-age': 180 })?.tone).toBe('ok');
    // The age of a peer that never shook hands is how long it has been watched, not a handshake.
    expect(handshakeOf({ 'last-handshake-age': 900 })).toMatchObject({ text: 'never', tone: 'warning' });
    expect(handshakeOf({ 'last-handshake': 'x', 'last-handshake-age': 7200 })?.text).toBe('2h ago');
    expect(handshakeOf(undefined)).toBeUndefined();
  });
  it('writes the endpoint with its port, an IPv6 address in brackets (control: the IPv4 one is not)', () => {
    expect(endpointOf({ 'endpoint-address': '192.0.2.7', 'endpoint-port': 51820 })).toBe('192.0.2.7:51820');
    expect(endpointOf({ 'endpoint-address': '2001:db8::7', 'endpoint-port': 51820 })).toBe('[2001:db8::7]:51820');
    expect(endpointOf({ 'endpoint-address': 'peer.example.net' })).toBe('peer.example.net');
    expect(endpointOf({})).toBe('');
  });
  it('belongs to a tunnel by its id or its name, and to no other', () => {
    expect(belongsTo({ interface: 'ID1' }, 'ID1', 'wg0')).toBe(true);
    expect(belongsTo({ interface: 'wg0' }, 'ID1', 'wg0')).toBe(true);
    expect(belongsTo({ interface: 'ID2' }, 'ID1', 'wg0')).toBe(false);
    expect(belongsTo({ interface: '' }, 'ID1', '')).toBe(false);
  });
  it('counts the peers, the recent handshakes and the traffic of one tunnel only', () => {
    const rows = [
      { id: 'a', status: { 'last-handshake': 'x', 'last-handshake-age': 30, rx: 100, tx: 10 } },
      { id: 'b', status: { 'last-handshake': 'x', 'last-handshake-age': 4000, rx: 5, tx: 1 } },
      { id: 'c', status: { 'last-handshake-age': 4000, rx: 1, tx: 1 } },
      { id: 'other', status: { 'last-handshake': 'x', 'last-handshake-age': 1, rx: 999, tx: 999 } },
    ];
    expect(statsOf(rows, new Set(['a', 'b', 'c']))).toEqual({ n: 3, recent: 1, rx: 106, tx: 12 });
    expect(statsOf(rows, new Set())).toEqual({ n: 0, recent: 0, rx: 0, tx: 0 });
  });
  it('counts an addon’s managed peer, as the table lists it, once (real-box finding: the tab said Peers (0) over one row)', () => {
    const tunnel = { id: 'ID1', name: 'vpn0' };
    const eff = [
      { id: 'dyn1', owner: 'addon:vpn', fields: { interface: { value: 'vpn0' } } },
      { id: 'dyn2', owner: 'addon:vpn', fields: { interface: { value: 'wg9' } } },
      { id: 'cfg1', fields: { interface: { value: 'ID1' } } },
    ];
    expect([...tunnelPeerIds([{ id: 'cfg1', interface: 'ID1' }], eff, tunnel)].sort()).toEqual(['cfg1', 'dyn1']);
    // Control: the config's rows alone, as before, miss the managed peer.
    expect([...tunnelPeerIds([], [], tunnel)]).toEqual([]);
    expect([...tunnelPeerIds([], eff, tunnel)]).toEqual(['dyn1']);
  });
  it('opens with the columns the owner listed, the tunnel first only in the global table', () => {
    expect(peerColumns(false)).toEqual(['name', 'public-key', 'endpoint-address', 'allowed-address', 'status:last-handshake', 'status:rx', 'status:tx', 'disabled']);
    expect(peerColumns(true)[0]).toBe('interface');
    const own = peerExtras({}, { id: 'ID1', name: 'wg0' });
    expect(own.rowFilter!({ interface: 'ID1' })).toBe(true);
    expect(own.rowFilter!({ interface: 'ID2' })).toBe(false);
    expect(own.addFill).toEqual({ interface: 'ID1' });
    // The global table has no filter and no tunnel to start a new peer from.
    const all = peerExtras({});
    expect(all.rowFilter).toBeUndefined();
    expect(all.addFill).toBeUndefined();
  });
});

describe('the status fixes', () => {
  const st = (name: string, kind: string, unit?: string): StatusMeta => ({ name, type: { kind, ...(unit ? { unit } : {}) }, help: name }) as StatusMeta;
  it('lists a byte total once: rx-bytes beside rx-byte is dropped (control: rx-bytes alone is kept)', () => {
    const both = renderToStaticMarkup(<StatusView status={[st('rx-byte', 'counter', 'bytes'), st('rx-bytes', 'counter', 'bytes'), st('tx-bytes', 'counter', 'bytes'), st('tx-byte', 'counter', 'bytes')]} values={{ 'rx-byte': 1, 'rx-bytes': 1, 'tx-byte': 2, 'tx-bytes': 2 }} />);
    expect(both).toContain('data-name="rx-byte"');
    expect(both).not.toContain('data-name="rx-bytes"');
    expect(both).not.toContain('data-name="tx-bytes"');
    const alone = renderToStaticMarkup(<StatusView status={[st('rx-bytes', 'counter', 'bytes')]} values={{ 'rx-bytes': 1 }} />);
    expect(alone).toContain('data-name="rx-bytes"');
  });
  it('writes a port without a separator, and a count with one (control)', () => {
    const type = { kind: 'gauge', unit: 'count' } as never;
    expect(renderToStaticMarkup(<StatusValue type={type} value={51820} name="listen-port" />)).toContain('>51820<');
    expect(renderToStaticMarkup(<StatusValue type={type} value={51820} name="current-endpoint-port" />)).toContain('>51820<');
    expect(renderToStaticMarkup(<StatusValue type={type} value={51820} name="peer-count" />)).toContain('51,820');
    expect(renderToStaticMarkup(<StatusValue type={type} value={51820} name="support" />)).toContain('51,820');
  });
});

describe('a search hit for an interface row', () => {
  const o = (path: string): ObjectMeta => ({ path, title: path, help: '', kind: 'collection', fields: [] }) as ObjectMeta;
  const opened: { kind: string; path: string; row?: string }[] = [];
  const real = wm.open.bind(wm);
  afterEach(() => {
    wm.open = real;
    schemaStore.set({ byPath: new Map() });
  });
  const run = (act: Parameters<typeof runAct>[0]) => {
    schemaStore.set({ byPath: new Map(['/interface', '/interface/wireguard', '/interface/vlan'].map((p) => [p, o(p)])) });
    wm.open = ((s: { kind: string; path: string; row?: string }) => (opened.push({ kind: s.kind, path: s.path, row: s.row }), 1)) as never;
    opened.length = 0;
    runAct(act);
    return opened[0];
  };
  it('opens the type window, the generic one only for a type with none (control: a row of another list is unchanged)', () => {
    expect(run({ t: 'row', path: '/interface', sel: 'wg0', iface: { type: 'wireguard', owner: 'static' } })).toEqual({ kind: 'object', path: '/interface/wireguard', row: 'wg0' });
    expect(run({ t: 'row', path: '/interface', sel: 'lo', iface: { type: 'loopback', owner: 'kernel' } })).toEqual({ kind: 'object', path: '/interface', row: 'lo' });
    expect(run({ t: 'row', path: '/firewall/zone', sel: 'lan' })).toEqual({ kind: 'object', path: '/firewall/zone', row: 'lan' });
  });
  it('opens a table of the interfaces as a scope of the Interfaces window', () => {
    schemaStore.set({ byPath: new Map(withViews.map((x) => [x.path, x])) });
    const seen: { kind: string; path: string; arg?: string }[] = [];
    wm.open = ((s: { kind: string; path: string; arg?: string }) => (seen.push(s), 1)) as never;
    runAct({ t: 'object', path: '/interface/wireguard/peer' });
    expect(seen[0]).toEqual({ kind: 'list', path: '/interface', arg: JSON.stringify({ scope: 'table:/interface/wireguard/peer' }) });
    seen.length = 0;
    runAct({ t: 'object', path: '/interface/vlan' });
    expect(seen[0].path).toBe('/interface/vlan');
  });
});

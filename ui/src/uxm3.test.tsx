import { beforeEach, describe, expect, it } from 'vitest';
import { madeBy } from './windows/madeby';
import { hasSelector } from './windows/selector';
import { peerLayout, peerExtras } from './windows/peers';
import { singularOf, setMenuNames, setRowTitle } from './wm/titles';
import { titleOf, wm } from './wm/store';
import { t } from './i18n';

// T-UI-40 (A-5260 to A-5269): the owners the core really writes as words, the singleton guard, the
// singular title of a new row, and the peers table's columns by width. The pages are checked in the browser tour.

describe('who made a row, by the owners the core writes (A-5260)', () => {
  it('words the DHCP clients by their paths, IPv4 and IPv6', () => {
    expect(madeBy('/ip/dhcp-client eth1')).toBe('the DHCP client on eth1');
    expect(madeBy('/ipv6/dhcp-client eth1')).toBe('the DHCPv6 client on eth1');
    expect(madeBy('/ip/settings/interface eth1 router advertisements')).toBe('router advertisements on eth1');
  });
  it('words the PPP clients, the installer and the older forms', () => {
    expect(madeBy('pppoe-client:ppp0')).toBe('the PPPoE client ppp0');
    expect(madeBy('l2tp-client:wan2')).toBe('the L2TP client wan2');
    expect(madeBy('boot')).toBe('the installer');
    expect(madeBy('addon:x')).toBe('the x addon');
    expect(madeBy('dhcp-client:wan0')).toBe('the DHCP client on wan0');
  });
  it('leaves what it has no words for as it is (controls: a path with no name, another path, an unknown kind)', () => {
    expect(madeBy('/ip/dhcp-client')).toBe('/ip/dhcp-client');
    expect(madeBy('/ip/dhcp-server lan')).toBe('/ip/dhcp-server lan');
    expect(madeBy('something-new:x')).toBe('something-new:x');
    expect(madeBy('static')).toBe('static');
  });
  it('never puts a path in the sentence a window shows', () => {
    expect(t('form.published.long', { owner: madeBy('/ip/dhcp-client eth1') })).toBe('Made by the DHCP client on eth1, not stored in the configuration. It cannot be changed here: change it where it comes from.');
  });
});

describe('a singleton is read at its own path (A-5260)', () => {
  it('reads a singleton with no selector, and a collection row by its selector', () => {
    expect(hasSelector({ kind: 'singleton' }, '')).toBe(true);
    expect(hasSelector({ kind: 'collection' }, '01JABC')).toBe(true);
  });
  it('control: a collection with no selector (a new row) reads nothing', () => {
    expect(hasSelector({ kind: 'collection' }, '')).toBe(false);
    expect(hasSelector({}, '')).toBe(false);
  });
});

describe('the title of a new row is a singular (A-5268)', () => {
  it('says the last word of the menu name in the singular', () => {
    for (const [plural, one] of [
      ['WireGuard peers', 'WireGuard peer'],
      ['Addresses', 'Address'],
      ['Policies', 'Policy'],
      ['Aliases', 'Alias'],
      ['Health checks', 'Health check'],
      ['VLANs', 'VLAN'],
      ['Routes', 'Route'],
      ['Classes', 'Class'],
    ]) expect(singularOf(plural)).toBe(one);
  });
  it('control: what is not a plural stays (an acronym, a word in ss, us or is)', () => {
    for (const w of ['DNS', 'VLAN', 'Access', 'Status', 'Analysis', 'Clock']) expect(singularOf(w)).toBe(w);
  });
  const peers = { path: '/interface/wireguard/peer', title: 'WireGuard peers' };
  beforeEach(() => setMenuNames([peers as never]));
  it('is the title of the new row window, and an existing row keeps the plural', () => {
    expect(titleOf({ kind: 'object', path: peers.path, row: undefined })).toBe('New WireGuard peer');
    setRowTitle(peers.path, 'ID1', 'alpha');
    expect(titleOf({ kind: 'object', path: peers.path, row: 'ID1' })).toBe('WireGuard peers: alpha');
    expect(titleOf({ kind: 'list', path: peers.path })).toBe('WireGuard peers');
  });
});

describe('the peers table by the width it has (A-5266)', () => {
  const all = ['name', 'public-key', 'endpoint-address', 'allowed-address', 'status:last-handshake', 'status:rx', 'status:tx', 'disabled'];
  it('shows every column to a window with no width or a wide one, and folds nothing', () => {
    expect(peerLayout(undefined, false, true).folded).toEqual([]);
    expect(peerLayout(640, true, true).folded).toEqual([]);
    expect(peerLayout(639, true, true).folded.length).toBeGreaterThan(0);
    const wide = peerLayout(1400, false, true);
    expect(wide.folded).toEqual([]);
    expect(wide.columns).toContain('public-key');
  });
  it('gives a window on the desktop every column at any width, the identifying ones first (A-5266)', () => {
    for (const w of [300, 380, 420, 480, 560, 585, 639]) {
      const mid = peerLayout(w, false, false);
      expect(mid.folded).toEqual([]);
      expect(mid.columns).toEqual(all);
    }
    expect(peerLayout(420, true, false).columns.slice(0, 5)).toEqual(['interface', 'name', 'public-key', 'endpoint-address', 'allowed-address']);
    wm.setWorkspace({ width: 1600, height: 900 });
    expect(peerExtras({}, { id: 'ID1', name: 'wg0' }, 420).tall).toBeUndefined();
  });
  it('control: on a phone it keeps the name, the state and as much as fits, and folds the rest under the name', () => {
    const mid = peerLayout(560, false, true);
    expect(mid.columns[0]).toBe('name');
    expect(mid.columns).toContain('status:last-handshake');
    expect(mid.columns).toContain('disabled');
    expect(mid.columns).not.toContain('public-key');
    const narrow = peerLayout(420, false, true);
    expect(narrow.columns).toEqual(['name', 'status:last-handshake', 'disabled']);
    expect(narrow.folded).toEqual(['endpoint-address', 'traffic', 'allowed-address']);
    // The name takes what the others leave, so what is said under it is read.
    expect(narrow.nameW).toBe(420 - 110 - 80 - 28);
    expect(peerLayout(1400, false, true).nameW).toBe(90);
  });
  it('never splits the traffic: received and sent are both columns or both folded', () => {
    for (let w = 300; w < 1200; w += 10) {
      const l = peerLayout(w, true, true);
      expect(l.columns.includes('status:rx')).toBe(l.columns.includes('status:tx'));
    }
  });
  it('control: the tunnel is a column of the all-peers table and not of a tunnel\'s own', () => {
    expect(peerLayout(1400, true, true).columns[0]).toBe('interface');
    expect(peerLayout(1400, false, true).columns).not.toContain('interface');
  });
  it('gives the extras of a folded table taller rows and the status it needs, and a wide one neither', () => {
    wm.setWorkspace({ width: 420, height: 900 });
    const n = peerExtras({}, { id: 'ID1', name: 'wg0' }, 420);
    expect(n.tall).toBe(true);
    expect(n.statusWith).toEqual(['rx', 'tx']);
    expect(peerExtras({}, { id: 'ID1', name: 'wg0' }, 1400).tall).toBeUndefined();
  });
});

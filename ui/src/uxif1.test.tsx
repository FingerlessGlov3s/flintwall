// T-UI-45's offline part: a row of the Interfaces window opens where its settings are, never a window with nothing to
// edit. The expected answers are the rule as the decision states it (a config row: its type's window under the row's
// key; a port with no row: its type's add form filled in; a client's link: the client; the kernel's loopback, a
// container's host end, an addon's or a foreign link: no edit, with the reason), written here on their own, not read
// from the code. Each check has a control.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { schemaStore } from './api/stores';

// The rows the box has, for the check that a create whose key a row already has opens that row (A-5482).
const there = new Set<string>();
vi.mock('./api/client', async (orig) => {
  const real = await orig<typeof import('./api/client')>();
  return { ...real, get: (p: string) => (there.has(p) ? Promise.resolve({}) : Promise.reject(new Error('404'))) };
});
import { rowPath } from './api/client';
import { ifaceEdit, fromIface, FROM_IFACE } from './windows/ifaceedit';
import { IfaceEditButton, IfaceSettingsNote } from './windows/IfaceSettings';
import { openRowWindow } from './windows/open';
import { ifaceRowItems } from './ctx/providers';
import { rowTargets } from './windows/ListWindow';
import { wm } from './wm/store';
import type { ObjectMeta } from './schema/types';

const obj = (path: string, key?: string, disabled = true): ObjectMeta =>
  ({ path, title: path, help: '', kind: 'collection', ...(key ? { key } : {}), fields: disabled ? [{ name: 'disabled', type: { kind: 'bool' }, impact: 'live', help: '' }] : [] }) as unknown as ObjectMeta;
const PATHS: [string, string?][] = [
  ['/interface/ethernet', 'default-name'],
  ['/interface/vlan', 'name'],
  ['/interface/gre', 'name'],
  ['/interface/wireguard', 'name'],
  ['/interface/loopback', 'name'],
  ['/interface/usb-tether', 'name'],
  ['/interface/pppoe-client', 'name'],
  ['/interface/l2tp-client', 'name'],
];
const schema = new Map<string, ObjectMeta>([['/interface', { ...obj('/interface'), view: true } as ObjectMeta], ...PATHS.map(([p, k]) => [p, obj(p, k)] as [string, ObjectMeta])]);
const at = (p: string) => schema.get(p);

// The policy: each row, and where its settings are, written out by hand.
const CASES: { row: Record<string, unknown>; want: Record<string, unknown> }[] = [
  { row: { name: 'eth1', 'default-name': 'eth1', type: 'ethernet', owner: 'static' }, want: { kind: 'row', path: '/interface/ethernet', sel: 'eth1' } },
  // A renamed port: its row's key is the name it was first seen with.
  { row: { name: 'wan', 'default-name': 'eth2', type: 'ethernet', owner: 'static' }, want: { kind: 'row', path: '/interface/ethernet', sel: 'eth2' } },
  { row: { name: 'eth0', 'default-name': 'eth0', type: 'ethernet', owner: 'kernel' }, want: { kind: 'create', path: '/interface/ethernet', fill: { 'default-name': 'eth0' } } },
  { row: { name: 'usb0', type: 'usb-tether', owner: 'external' }, want: { kind: 'create', path: '/interface/usb-tether', fill: { name: 'usb0' } } },
  { row: { name: 'vlan12', type: 'vlan', owner: 'static' }, want: { kind: 'row', path: '/interface/vlan', sel: 'vlan12' } },
  { row: { name: 'vpn0', type: 'wireguard', owner: 'static' }, want: { kind: 'row', path: '/interface/wireguard', sel: 'vpn0' } },
  { row: { name: 'tun6', type: 'ip6gre', owner: 'static' }, want: { kind: 'row', path: '/interface/gre', sel: 'tun6' } },
  { row: { name: 'ppp0', type: 'ppp', owner: 'pppoe-client:isp' }, want: { kind: 'row', path: '/interface/pppoe-client', sel: 'isp' } },
  { row: { name: 'ppp1', type: 'ppp', owner: 'kernel' }, want: { kind: 'lookup', paths: ['/interface/pppoe-client', '/interface/l2tp-client'] } },
  { row: { name: 'lo', type: 'loopback', owner: 'kernel' }, want: { kind: 'none' } },
  { row: { name: 'lo1', type: 'loopback', owner: 'static' }, want: { kind: 'row', path: '/interface/loopback', sel: 'lo1' } },
  { row: { name: 'veth-web', type: 'veth', owner: 'container/web' }, want: { kind: 'none' } },
  { row: { name: 'wg9', type: 'wireguard', owner: 'addon:vpn' }, want: { kind: 'none' } },
  { row: { name: 'vlan99', type: 'vlan', owner: 'external' }, want: { kind: 'none' } },
  { row: { name: 'tap0', type: 'tun', owner: 'external' }, want: { kind: 'none' } },
];

describe('where an interface is edited', () => {
  it.each(CASES)('$row.name ($row.type, $row.owner)', ({ row, want }) => {
    expect(ifaceEdit(row, at)).toMatchObject(want);
  });
  it('a row nothing edits says why in words, naming the interface and never an internal id (control: a row that is edited has no reason)', () => {
    for (const c of CASES.filter((x) => x.want.kind === 'none')) {
      const e = ifaceEdit(c.row, at);
      expect(e.kind === 'none' && e.why).toContain(String(c.row.name));
      expect(e.kind === 'none' && e.why).not.toMatch(/\b[ADRTN]-\d+/);
    }
    expect('why' in ifaceEdit(CASES[0].row, at)).toBe(false);
  });
  it('the reasons differ by what the interface is (the loopback, a container, an addon, a foreign link)', () => {
    const why = (r: Record<string, unknown>) => {
      const e = ifaceEdit(r, at);
      return e.kind === 'none' ? e.why : '';
    };
    expect(why({ name: 'lo', type: 'loopback', owner: 'kernel' })).toMatch(/loopback/);
    expect(why({ name: 'v', type: 'veth', owner: 'container/web' })).toMatch(/container web/);
    expect(why({ name: 'w', type: 'wireguard', owner: 'addon:vpn' })).toMatch(/the vpn addon/);
    expect(why({ name: 'x', type: 'vlan', owner: 'external' })).toMatch(/outside Flintwall/);
  });
  it('a box with no type path for a port has no create (control: with the path, it has)', () => {
    const noEth = (p: string) => (p === '/interface/ethernet' ? undefined : at(p));
    expect(ifaceEdit({ name: 'eth0', type: 'ethernet', owner: 'kernel' }, noEth).kind).toBe('none');
    expect(ifaceEdit({ name: 'eth0', type: 'ethernet', owner: 'kernel' }, at).kind).toBe('create');
  });
  it('reads a row whose values are under status, as the list holds them', () => {
    expect(ifaceEdit({ id: 'eth0', status: { name: 'eth0', type: 'ethernet', owner: 'kernel', 'default-name': 'eth0' } }, at)).toMatchObject({ kind: 'create', fill: { 'default-name': 'eth0' } });
  });
});

describe('the list opens it', () => {
  const opened: { path: string; row?: string; arg?: string }[] = [];
  const real = wm.open.bind(wm);
  afterEach(() => {
    wm.open = real;
    schemaStore.set({ byPath: new Map() });
  });
  const run = async (row: Record<string, unknown>, sel: string) => {
    schemaStore.set({ byPath: schema });
    wm.open = ((s: { path: string; row?: string; arg?: string }) => (opened.push(s), 1)) as never;
    opened.length = 0;
    openRowWindow('/interface', sel, row);
    for (let i = 0; i < 10 && !opened.length; i++) await new Promise((r) => setTimeout(r, 0));
    return opened[0];
  };
  afterEach(() => there.clear());
  it('a port with no settings row opens the Ethernet add form filled in, marked as from the Interfaces window (control: a port with a row opens the row)', async () => {
    const o = await run({ name: 'eth0', 'default-name': 'eth0', type: 'ethernet', owner: 'kernel' }, 'eth0');
    expect(o.path).toBe('/interface/ethernet');
    expect(o.row).toBeUndefined();
    expect(JSON.parse(o.arg!)).toEqual({ 'default-name': 'eth0', [FROM_IFACE]: 'eth0' });
    expect(fromIface(o.arg)).toBe('eth0');
    expect(await run({ name: 'eth1', 'default-name': 'eth1', type: 'ethernet', owner: 'static' }, 'eth1')).toEqual({ kind: 'object', path: '/interface/ethernet', row: 'eth1' });
  });
  it('a port the view calls a kernel port, with its row there, opens that row, never the add form (control: no row, the add form)', async () => {
    there.add(rowPath('/interface/ethernet', 'eth0'));
    expect(await run({ name: 'eth0', 'default-name': 'eth0', type: 'ethernet', owner: 'kernel' }, 'eth0')).toEqual({ kind: 'object', path: '/interface/ethernet', row: 'eth0' });
    there.clear();
    there.add(rowPath('/interface/ethernet', 'eth3'));
    expect((await run({ name: 'eth0', 'default-name': 'eth0', type: 'ethernet', owner: 'kernel' }, 'eth0')).row).toBeUndefined();
  });
  it('the kernel loopback opens the status window, which says why (control: a VLAN opens its own)', async () => {
    expect(await run({ name: 'lo', type: 'loopback', owner: 'kernel' }, 'lo')).toEqual({ kind: 'object', path: '/interface', row: 'lo' });
    expect(await run({ name: 'vlan12', type: 'vlan', owner: 'static' }, 'vlan12')).toEqual({ kind: 'object', path: '/interface/vlan', row: 'vlan12' });
  });
  it('an add form not from the Interfaces window carries no mark (control: one from it does)', () => {
    expect(fromIface(JSON.stringify({ 'default-name': 'eth0' }))).toBe('');
    expect(fromIface('not json')).toBe('');
    expect(fromIface(JSON.stringify({ [FROM_IFACE]: 'eth3' }))).toBe('eth3');
  });
});

describe('the right-click menu of a row', () => {
  afterEach(() => schemaStore.set({ byPath: new Map() }));
  const keys = (sel: string, row: Record<string, unknown>) => {
    schemaStore.set({ byPath: schema });
    return ifaceRowItems(sel, row).map((i) => `${i.key}:${i.label}`);
  };
  it('a port with no row: Create settings, Status and Copy name, and no Enable or Disable (no row to set it in)', () => {
    expect(keys('eth0', { name: 'eth0', type: 'ethernet', owner: 'kernel' })).toEqual(['iface-edit:Create settings', 'iface-status:Status', 'iface-copy:Copy name']);
  });
  it('a VLAN with a row: Edit, Status, Disable, Copy name; Enable when it is down (control)', () => {
    expect(keys('vlan12', { name: 'vlan12', type: 'vlan', owner: 'static', disabled: 'no' })).toEqual(['iface-edit:Edit', 'iface-status:Status', 'iface-toggle:Disable', 'iface-copy:Copy name']);
    expect(keys('vlan12', { name: 'vlan12', type: 'vlan', owner: 'static', disabled: 'yes' })).toContain('iface-toggle:Enable');
  });
  it('the kernel loopback: no Edit, the Status that says why (control: its own loopback row has Edit)', () => {
    expect(keys('lo', { name: 'lo', type: 'loopback', owner: 'kernel' })).toEqual(['iface-status:Status', 'iface-copy:Copy name']);
    expect(keys('lo1', { name: 'lo1', type: 'loopback', owner: 'static' })[0]).toBe('iface-edit:Edit');
  });
  it('Copy name with no clipboard says so, with the name (control: a clipboard that takes it says copied)', async () => {
    schemaStore.set({ byPath: schema });
    const said: [boolean, string][] = [];
    const nav = globalThis.navigator as unknown as { clipboard?: unknown };
    const had = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    const setNav = (v: unknown) => Object.defineProperty(globalThis, 'navigator', { value: v, configurable: true });
    try {
      setNav({});
      ifaceRowItems('eth0', { name: 'eth0', type: 'ethernet', owner: 'kernel' }, { notify: (ok, text) => said.push([ok, text]) }).find((i) => i.key === 'iface-copy')!.onClick();
      await Promise.resolve();
      expect(said).toEqual([[false, expect.stringContaining('eth0')]]);
      said.length = 0;
      let got = '';
      setNav({ clipboard: { writeText: (s: string) => ((got = s), Promise.resolve()) } });
      ifaceRowItems('eth0', { name: 'eth0', type: 'ethernet', owner: 'kernel' }, { notify: (ok, text) => said.push([ok, text]) }).find((i) => i.key === 'iface-copy')!.onClick();
      await new Promise((r) => setTimeout(r, 0));
      expect(got).toBe('eth0');
      expect(said).toEqual([[true, 'Copied eth0']]);
    } finally {
      if (had) Object.defineProperty(globalThis, 'navigator', had);
      else setNav(nav);
    }
  });
  it('a type with no disabled setting offers no toggle', () => {
    const noDis = new Map(schema);
    noDis.set('/interface/vlan', obj('/interface/vlan', 'name', false));
    schemaStore.set({ byPath: noDis });
    expect(ifaceRowItems('vlan12', { name: 'vlan12', type: 'vlan', owner: 'static' }).map((i) => i.key)).not.toContain('iface-toggle');
  });
  it('the row target comes first in the Interfaces window, so Edit heads the menu (control: another list keeps its order)', () => {
    const targets = rowTargets(schema.get('/interface')!, { id: 'eth0', name: 'eth0' }, 'eth0');
    expect(targets[0].type).toBe('row');
    expect(targets.some((x) => x.type === 'interface')).toBe(true);
    const vlan = rowTargets(schema.get('/interface/vlan')!, { id: 'x', name: 'vlan12' }, 'vlan12');
    expect(vlan[vlan.length - 1].type).toBe('row');
  });
});

describe('the status window says where the settings are', () => {
  const note = (e: Parameters<typeof IfaceSettingsNote>[0]['e']) => renderToStaticMarkup(<IfaceSettingsNote e={e} />);
  const btn = (e: Parameters<typeof IfaceEditButton>[0]['e']) => renderToStaticMarkup(<IfaceEditButton e={e} />);
  it('a port with no row: the note says so and the button is Create settings', () => {
    const e = ifaceEdit({ name: 'eth0', type: 'ethernet', owner: 'kernel' }, at);
    expect(note(e)).toContain('eth0 has no settings row yet');
    expect(btn(e)).toContain('Create settings');
    expect(btn(e)).toContain('data-kind="create"');
  });
  it('a row: Edit, naming the type path (control: nothing to edit has no button, only the reason)', () => {
    const e = ifaceEdit({ name: 'vlan12', type: 'vlan', owner: 'static' }, at);
    expect(note(e)).toContain('/interface/vlan');
    expect(btn(e)).toContain('>Edit<');
    const lo = ifaceEdit({ name: 'lo', type: 'loopback', owner: 'kernel' }, at);
    expect(btn(lo)).toBe('');
    expect(note(lo)).toContain('loopback');
  });
  it('a client link names its client', () => {
    expect(note(ifaceEdit({ name: 'ppp0', type: 'ppp', owner: 'pppoe-client:isp' }, at))).toContain('client row isp');
  });
});

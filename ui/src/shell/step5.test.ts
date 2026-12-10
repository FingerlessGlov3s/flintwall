import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { decodeSpec, encodeSpec, ENTRY_MAX, FAV_MAX, isPinned, menuFrom, menuTo, pushRecent, RECENT_MAX, togglePin } from './favs';
import { chipSeverity, countOf, sevOf, toastFor, type HealthRow } from './alarms';
import { keyBox, KEY_STEP } from './winkeys';
import { BACKGROUND_FACTOR, cadenceFactor } from '../windows/live';
import { match, searchAll, type Sources } from '../search/find';
import { DOCS_BASE, DOCS_LOCAL, docsURL, isPlaceholder, parseDocsPath } from '../docs/docs';
import { isMsg, popFeatures, popUidOf, popURL } from '../pop/protocol';
import type { ObjectMeta } from '../schema/types';

const repo = join(import.meta.dirname, '..', '..', '..');

describe('favourites and recent windows', () => {
  it('match the core\'s limits (platform.go: favourites 64, recent 32, each 256 characters)', () => {
    expect([FAV_MAX, RECENT_MAX, ENTRY_MAX]).toEqual([64, 32, 256]);
  });
  it('round-trip a window, with its row and state', () => {
    const s = { kind: 'object', path: '/interface/vlan', row: 'vlan10' };
    expect(decodeSpec(encodeSpec(s)!)).toEqual(s);
    expect(decodeSpec(encodeSpec({ kind: 'firewall', path: '/firewall', arg: '{"tab":"log"}' })!)).toEqual({ kind: 'firewall', path: '/firewall', arg: '{"tab":"log"}' });
    expect(decodeSpec('["list","not-a-path"]')).toBeNull();
  });
  it('keep recent windows newest first, each place once, at most 32, never an event\'s details', () => {
    let r: string[] = [];
    for (let i = 0; i < 40; i++) r = pushRecent(r, { kind: 'object', path: '/interface/vlan', row: `vlan${i}` });
    expect(r.length).toBe(32);
    expect(decodeSpec(r[0])!.row).toBe('vlan39');
    r = pushRecent(r, { kind: 'object', path: '/interface/vlan', row: 'vlan20' });
    expect(decodeSpec(r[0])!.row).toBe('vlan20');
    expect(r.filter((e) => decodeSpec(e)!.row === 'vlan20').length).toBe(1);
    expect(pushRecent([], { kind: 'event', path: '/firewall/event', arg: '{}' })).toEqual([]);
  });
  it('drop a long state rather than the window, and refuse a pin only when even the place is too long', () => {
    const long = { kind: 'firewall', path: '/firewall', arg: 'x'.repeat(400) };
    expect(decodeSpec(pushRecent([], long)[0])).toEqual({ kind: 'firewall', path: '/firewall', row: undefined });
    expect(togglePin([], { kind: 'list', path: '/' + 'a'.repeat(300) })).toEqual({ ok: false, why: 'long' });
    const ok = togglePin([], { kind: 'list', path: '/interface' });
    expect(ok.ok && isPinned(ok.list, { kind: 'list', path: '/interface' })).toBe(true);
    expect(togglePin(ok.ok ? ok.list : [], { kind: 'list', path: '/interface' })).toEqual({ ok: true, list: [] });
  });
  it('refuse a 65th pin', () => {
    const list = Array.from({ length: 64 }, (_, i) => encodeSpec({ kind: 'list', path: `/p${i}` })!);
    expect(togglePin(list, { kind: 'list', path: '/more' })).toEqual({ ok: false, why: 'full' });
  });
  it('read the menu as shown when nothing was stored, and as the empty entry says otherwise', () => {
    expect(menuFrom(undefined)).toEqual({ shown: true, open: [] });
    expect(menuFrom(['', '/firewall'])).toEqual({ shown: true, open: ['/firewall'] });
    expect(menuFrom(['/firewall'])).toEqual({ shown: false, open: ['/firewall'] });
    expect(menuTo(false, ['/firewall'])).toEqual(['/firewall']);
    expect(menuTo(true, ['/firewall', ''])).toEqual(['', '/firewall']);
  });
});

describe('alerts', () => {
  const rows: HealthRow[] = [
    { id: 'all-checks-down:wan0', severity: 'error' },
    { id: 'dns-down', severity: 'critical', acknowledged: true },
    { id: 'retention-held', severity: 'warning' },
  ];
  it('count what nobody acknowledged, with the worst severity', () => {
    expect(countOf(rows)).toEqual({ total: 2, worst: 'error' });
    expect(countOf([])).toEqual({ total: 0, worst: 'none' });
  });
  const ev = (op: string, kind: string, severity = '') => ({ type: 'alarm', op, alarm: { kind, severity, detail: 'every check failed' } });
  it('toast an alarm raised at error or worse, by the severity /system/health lists now', () => {
    expect(toastFor(ev('raised', 'all-checks-down:wan0'), 1, [], rows)).toMatchObject({ kind: 'alarm', alarm: 'all-checks-down:wan0', severity: 'error', text: 'every check failed' });
    // The kind is an id: the words are the detail, and the kind only when there is none.
    expect(toastFor({ type: 'alarm', op: 'raised', alarm: { kind: 'dns-down', severity: 'error', detail: '' } }, 1, [], [])).toMatchObject({ text: 'dns-down' });
  });
  it('and not a warning, an acknowledged one, a clear, or a change between serious ones (the controls)', () => {
    expect(toastFor(ev('raised', 'retention-held'), 1, [], rows)).toBeNull();
    expect(toastFor(ev('raised', 'dns-down'), 1, [], rows)).toBeNull();
    expect(toastFor(ev('cleared', 'all-checks-down:wan0'), 1, [], rows)).toBeNull();
    expect(toastFor(ev('changed', 'all-checks-down:wan0'), 1, [{ id: 'all-checks-down:wan0', severity: 'critical' }], rows)).toBeNull();
    expect(toastFor(ev('changed', 'all-checks-down:wan0'), 1, [{ id: 'all-checks-down:wan0', severity: 'warning' }], rows)).not.toBeNull();
  });
  it('shows a chip as the core said it, and warning when it said none (A-5240)', () => {
    expect(chipSeverity('warning')).toBe('warning');
    expect(chipSeverity('error')).toBe('error');
    expect(chipSeverity('critical')).toBe('critical');
    expect(chipSeverity('info')).toBe('info');
    expect(chipSeverity(undefined)).toBe('warning');
    expect(chipSeverity('loud')).toBe('warning');
  });
  it('read an alarm that did not say its severity as warning, which does not toast (A-5240)', () => {
    expect(toastFor(ev('raised', 'unknown-kind'), 1, [], [])).toBeNull();
    expect(sevOf(undefined)).toBe('warning');
    expect(sevOf('error')).toBe('error');
  });
  it('toast a safe-mode revert, and not its other changes', () => {
    expect(toastFor({ type: 'safe-mode', op: 'revert', holder: 'alice' }, 2, [], [])).toMatchObject({ kind: 'revert', text: 'alice' });
    expect(toastFor({ type: 'safe-mode', op: 'on' }, 2, [], [])).toBeNull();
  });
});

describe('moving a window from the keyboard', () => {
  const b = { x: 100, y: 100, w: 400, h: 300 };
  it('moves by a step, or one pixel with Ctrl, and sizes with Shift, never below the smallest window', () => {
    expect(keyBox(b, 'ArrowRight', false, false)).toEqual({ ...b, x: 100 + KEY_STEP });
    expect(keyBox(b, 'ArrowUp', false, true)).toEqual({ ...b, y: 99 });
    expect(keyBox(b, 'ArrowDown', true, false)).toEqual({ ...b, h: 300 + KEY_STEP });
    expect(keyBox({ ...b, w: 240 }, 'ArrowLeft', true, false)!.w).toBe(240);
    expect(keyBox(b, 'Enter', false, false)).toBeNull();
  });
});

describe('the search', () => {
  const obj = (path: string, title: string, fields: string[], kind: ObjectMeta['kind'] = 'collection') => ({ path, title, kind, fields: fields.map((name) => ({ name, type: { kind: 'int' } })) }) as unknown as ObjectMeta;
  const src: Sources = {
    objects: [obj('/interface/vlan', 'VLAN', ['name', 'mtu', 'vlan-id']), obj('/interface/ethernet', 'Ethernet', ['name', 'mtu', 'l2mtu']), obj('/interface/wireguard', 'WireGuard', ['name', 'mtu']), obj('/ip/dns', 'DNS', ['servers'], 'singleton')],
    windows: [{ id: 7, title: '/interface/vlan' }],
    specials: [{ id: 'matrix', label: 'Zone matrix' }],
    rows: [{ kind: 'rule', rows: [{ path: '/firewall/rule', sel: '*1', name: 'web-out', more: 'outbound web' }] }, { kind: 'zone', rows: [{ path: '/firewall/zone', sel: 'TRUST', name: 'TRUST' }] }],
  };
  it('finds every object with an MTU field for "mtu", each as a field hit that opens at the field', () => {
    const hits = searchAll('mtu', src).filter((h) => h.kind === 'field');
    expect(hits.map((h) => h.act)).toEqual(
      expect.arrayContaining([
        { t: 'object', path: '/interface/vlan', field: 'mtu' },
        { t: 'object', path: '/interface/ethernet', field: 'mtu' },
        { t: 'object', path: '/interface/wireguard', field: 'mtu' },
        { t: 'object', path: '/interface/ethernet', field: 'l2mtu' },
      ]),
    );
    // The control: an object with no such field is not a field hit.
    expect(hits.some((h) => h.detail.includes('/ip/dns'))).toBe(false);
  });
  it('finds an address of either family, offering details, aliases and events, and not for a word that only looks like one', () => {
    for (const a of ['192.0.2.10', '2001:db8::10', '198.51.100.0/24']) expect(searchAll(a, src).filter((h) => h.kind === 'address').length).toBeGreaterThanOrEqual(2);
    expect(searchAll('2001:db8::10', src)[0].act).toEqual({ t: 'address', addr: '2001:db8::10', how: 'details' });
    expect(searchAll('192.0.2', src).some((h) => h.kind === 'address')).toBe(false);
  });
  it('finds rules by name and comment, zones, windows and special windows', () => {
    expect(searchAll('web', src)[0]).toMatchObject({ kind: 'rule', act: { t: 'row', path: '/firewall/rule', sel: '*1' } });
    expect(searchAll('outbound', src).some((h) => h.kind === 'rule')).toBe(true);
    expect(searchAll('trust', src)[0]).toMatchObject({ kind: 'zone' });
    expect(searchAll('matrix', src)[0]).toMatchObject({ kind: 'special', act: { t: 'special', id: 'matrix' } });
    expect(searchAll('vlan', src).some((h) => h.act.t === 'win')).toBe(true);
    expect(searchAll('', src)).toEqual([]);
  });
  it('ranks an exact match over a prefix over a word inside over letters in order', () => {
    expect(match('mtu', 'mtu')).toBeGreaterThan(match('mtu', 'mtu-v6'));
    expect(match('mtu', 'mtu-v6')).toBeGreaterThan(match('mtu', 'l2-mtu'));
    expect(match('mtu', 'l2-mtu')).toBeGreaterThan(match('mtu', 'l2mtu'));
    expect(match('mtu', 'l2mtu')).toBeGreaterThan(match('mtu', 'm-t-u'));
    expect(match('mtu', 'name')).toBe(0);
  });
});

describe('docs links', () => {
  it('use the docs site\'s own base (site/hugo.toml)', () => {
    const toml = readFileSync(join(repo, 'site', 'hugo.toml'), 'utf8');
    expect(toml).toContain(`baseURL = "${DOCS_BASE}"`);
  });
  it('point at a generated reference page that exists, for the box\'s version, at a field', () => {
    for (const p of ['/interface/vlan', '/system/user/preferences', '/firewall/alias-list']) {
      expect(existsSync(join(repo, 'site', 'content', 'reference', 'objects', ...p.split('/').filter(Boolean), '_index.md'))).toBe(true);
      expect(docsURL(p, 'mtu', '1.2.0', 'https://docs.example.org/')).toBe(`https://docs.example.org/1.2.0/reference/objects${p}/#mtu`);
    }
  });
  it('stay on the address the page came from while the site is the placeholder (A-4373)', () => {
    // The shipped base is the placeholder: a link is a path, so the browser keeps the origin, an IP address or a name.
    expect(isPlaceholder(DOCS_BASE)).toBe(true);
    expect(docsURL('/firewall/alias-list', 'comment', '1.2.0')).toBe('/docs/1.2.0/reference/objects/firewall/alias-list/#comment');
    expect(docsURL('/firewall/alias-list')).toBe(`${DOCS_LOCAL}development/reference/objects/firewall/alias-list/`);
    // The control: a published base is used as it is.
    expect(isPlaceholder('https://docs.example.org/')).toBe(false);
    expect(docsURL('/interface/vlan', '', '1.0.0', 'https://docs.example.org/')).toBe('https://docs.example.org/1.0.0/reference/objects/interface/vlan/');
    expect(isPlaceholder('not a url')).toBe(true);
  });
  it('are read back by the box\'s own reference page, plain paths only', () => {
    expect(parseDocsPath('/docs/1.2.0/reference/objects/firewall/alias-list/', '#comment')).toEqual({ version: '1.2.0', path: '/firewall/alias-list', field: 'comment' });
    expect(parseDocsPath('/docs/development/reference/objects/interface/vlan', '')).toEqual({ version: 'development', path: '/interface/vlan', field: '' });
    expect(parseDocsPath('/docs/1.2.0/reference/objects/interface/vlan/', '#x"><b')?.field).toBe('');
    expect(parseDocsPath('/docs/../reference/objects/interface/vlan/')).toBeNull();
    expect(parseDocsPath('/docs/1.2.0/reference/objects/Interface/')).toBeNull();
    expect(parseDocsPath('/rest/schema')).toBeNull();
  });
  it('are built only from plain paths and names, never from text the box sent (the controls)', () => {
    expect(docsURL('/interface/vlan" onclick="x')).toBe('');
    expect(docsURL('javascript:alert(1)')).toBe('');
    expect(docsURL('/interface/vlan', 'mtu"><b')).toBe(`${DOCS_LOCAL}development/reference/objects/interface/vlan/`);
    expect(docsURL('/interface/vlan', '', '../../evil')).toBe(`${DOCS_LOCAL}development/reference/objects/interface/vlan/`);
  });
});

describe('lengths as the core counts them', () => {
  it('count a name in bytes of UTF-8: 33 two-byte letters are over 64, 64 ASCII letters are not', async () => {
    const { nameProblem } = await import('../views/views');
    expect(nameProblem('é'.repeat(33))).toBe('long');
    expect(nameProblem('é'.repeat(32))).toBeNull();
    expect(nameProblem('e'.repeat(64))).toBeNull();
  });
  it('refuse a favourite whose entry is over 256 bytes though under 256 characters', () => {
    expect(encodeSpec({ kind: 'list', path: '/' + 'é'.repeat(130) })).toBeNull();
    expect(encodeSpec({ kind: 'list', path: '/' + 'e'.repeat(120) })).not.toBeNull();
  });
});

describe('pop out', () => {
  it('opens at the page\'s own URL with only the window\'s uid, and finds it back', () => {
    expect(popURL('abcdef012345')).toBe('/#pop=abcdef012345');
    expect(popUidOf('#pop=abcdef012345')).toBe('abcdef012345');
    expect(popUidOf('#pop=ABC')).toBeNull();
    expect(popUidOf('#pop=abcdef012345&csrf=x')).toBeNull();
    expect(popUidOf('')).toBeNull();
  });
  it('opens a popup at the size and place it had, or the window\'s own size', () => {
    expect(popFeatures({ x: 1700, y: 40, w: 800, h: 600 }, 400, 300)).toBe('popup=yes,width=800,height=600,left=1700,top=40');
    expect(popFeatures(undefined, 760, 360)).toBe('popup=yes,width=760,height=400');
  });
  it('drops anything on the channel that is not a message of ours', () => {
    expect(isMsg({ t: 'want', uid: 'abcdef012345' })).toBe(true);
    expect(isMsg({ t: 'want', uid: '../x' })).toBe(false);
    expect(isMsg('want')).toBe(false);
    expect(isMsg(null)).toBe(false);
  });
});

describe('polling cadence', () => {
  it('polls the window in front, and a pop-out window, at full rate, and every other window slower', () => {
    expect(cadenceFactor(4, 4, false)).toBe(1);
    expect(cadenceFactor(4, 7, true)).toBe(1);
    expect(cadenceFactor(4, 7, false)).toBe(BACKGROUND_FACTOR);
    expect(BACKGROUND_FACTOR).toBeGreaterThan(1);
  });
});

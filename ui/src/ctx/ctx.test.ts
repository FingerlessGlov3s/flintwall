import { describe, expect, it } from 'vitest';
import { addressesIn, itemsFor, registerCtx, resetCtx, type CtxItem } from './registry';
import { isMenuKey, isSearchKey } from './keys';
import { isAddressText } from './providers';
import { aliasTakes, withEntry } from './dialogs';
import { listArg, rowTargets } from '../windows/ListWindow';
import { actionFill } from '../windows/ObjectWindow';
import type { ObjectMeta } from '../schema/types';

const item = (key: string): CtxItem => ({ key, label: key, onClick: () => {} });

describe('the context menu registry', () => {
  it('puts the window\'s own items first, then each target\'s providers, each key once', () => {
    resetCtx();
    registerCtx('address', (a) => [item(`which:${a.value}`), item('shared')]);
    registerCtx('row', () => [item('open'), item('shared')]);
    const out = itemsFor([{ type: 'address', value: '192.0.2.10' }, { type: 'address', value: '2001:db8::10' }, { type: 'row', path: '/x', sel: 'a', row: {} }], {}, [item('local')]);
    expect(out.map((i) => i.key)).toEqual(['local', 'which:192.0.2.10', 'shared', 'which:2001:db8::10', 'open']);
  });

  it('gives nothing for a kind no one registered (the control: a registered kind gives its items)', () => {
    resetCtx();
    expect(itemsFor([{ type: 'zone', name: 'TRUST' }])).toEqual([]);
    registerCtx('zone', (z) => [item(`zone:${z.name}`)]);
    expect(itemsFor([{ type: 'zone', name: 'TRUST' }]).map((i) => i.key)).toEqual(['zone:TRUST']);
  });

  it('gives a provider the window\'s env, so filter items appear only where the window can filter', () => {
    resetCtx();
    registerCtx('address', (a, env) => (env.include ? [item(`in:${a.value}`)] : []));
    expect(itemsFor([{ type: 'address', value: '192.0.2.1' }])).toEqual([]);
    expect(itemsFor([{ type: 'address', value: '192.0.2.1' }], { include: () => {} }).map((i) => i.key)).toEqual(['in:192.0.2.1']);
  });

  it('takes the addresses of a cell: one, or a list\'s first five, each once', () => {
    expect(addressesIn('198.51.100.20')).toEqual(['198.51.100.20']);
    expect(addressesIn(['192.0.2.10', '2001:db8::10', '192.0.2.10', 7, ''])).toEqual(['192.0.2.10', '2001:db8::10']);
    expect(addressesIn(['a', 'b', 'c', 'd', 'e', 'f'])).toHaveLength(5);
    expect(addressesIn(undefined)).toEqual([]);
  });

  it('offers address items for addresses and prefixes of both families, and not for names or ranges', () => {
    for (const a of ['192.0.2.10', '203.0.113.0/24', '2001:db8::10', '2001:db8:100::/48']) expect(isAddressText(a)).toBe(true);
    for (const a of ['host.example.org', '192.0.2.1-192.0.2.9', 'ether1', '']) expect(isAddressText(a)).toBe(false);
  });
});

describe('the keys', () => {
  const k = (key: string, o: Partial<{ ctrlKey: boolean; metaKey: boolean; altKey: boolean; shiftKey: boolean }> = {}) => ({ key, ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, ...o });
  it('open the menu with the menu key and Shift+F10, not F10 alone', () => {
    expect(isMenuKey(k('ContextMenu'))).toBe(true);
    expect(isMenuKey(k('F10', { shiftKey: true }))).toBe(true);
    expect(isMenuKey(k('F10'))).toBe(false);
  });
  it('open the search with Ctrl+K or Cmd+K, never inside a terminal, and not with Ctrl+Shift+K', () => {
    expect(isSearchKey(k('k', { ctrlKey: true }), false)).toBe(true);
    expect(isSearchKey(k('K', { metaKey: true }), false)).toBe(true);
    expect(isSearchKey(k('k', { ctrlKey: true }), true)).toBe(false);
    expect(isSearchKey(k('K', { ctrlKey: true, shiftKey: true }), false)).toBe(false);
    expect(isSearchKey(k('k'), false)).toBe(false);
  });
});

describe('what a list row offers', () => {
  const o = (path: string, kind: ObjectMeta['kind'], view = false): ObjectMeta => ({ path, title: path, kind, view, fields: [] }) as unknown as ObjectMeta;
  it('an interface, a rule of an ordered list, a zone, and always the row', () => {
    expect(rowTargets(o('/interface/ethernet', 'collection'), { name: 'ether1' }, 'ether1').map((x) => x.type)).toEqual(['interface', 'row']);
    expect(rowTargets(o('/firewall/rule', 'ordered'), { name: 'web-out', disabled: true }, '*3').map((x) => x.type)).toEqual(['rule', 'row']);
    expect(rowTargets(o('/firewall/zone', 'collection'), { name: 'TRUST' }, 'TRUST').map((x) => x.type)).toEqual(['zone', 'row']);
    expect(rowTargets(o('/firewall/alias-list', 'collection'), { name: 'office' }, 'office').map((x) => x.type)).toEqual(['row']);
  });
  it('carries a rule\'s disabled state, so the menu says Enable for a disabled one', () => {
    const r = rowTargets(o('/firewall/rule', 'ordered'), { name: 'web-out', disabled: true }, '*3')[0];
    expect(r).toMatchObject({ type: 'rule', disabled: true, name: 'web-out', sel: '*3' });
  });
  it('a list window\'s filter is its state, and anything else is no filter', () => {
    expect(listArg(JSON.stringify({ filter: '2001:db8:100' })).filter).toBe('2001:db8:100');
    expect(listArg('not json').filter).toBe('');
    expect(listArg(undefined).filter).toBe('');
  });
});

describe('a tool opened from a menu', () => {
  it('takes the action and its arguments, and nothing that is not one', () => {
    expect(actionFill(JSON.stringify({ action: 'run', args: { address: '2001:db8::1' } }))).toEqual({ action: 'run', args: { address: '2001:db8::1' } });
    expect(actionFill(JSON.stringify({ name: 'x' }))).toBeNull();
    expect(actionFill(undefined)).toBeNull();
  });
  it('offers an address only host aliases and a prefix only network aliases, and any other or unknown type none', () => {
    expect(aliasTakes('host', '192.0.2.10')).toBe(true);
    expect(aliasTakes('host', '2001:db8::10')).toBe(true);
    expect(aliasTakes('network', '192.0.2.10')).toBe(false);
    expect(aliasTakes('network', '2001:db8:100::/48')).toBe(true);
    expect(aliasTakes('host', '198.51.100.0/24')).toBe(false);
    for (const ty of ['geoip', 'nested', 'url-import', undefined, '']) expect(aliasTakes(ty, '192.0.2.10')).toBe(false);
  });
  it('adds an address to an alias once, at the end', () => {
    expect(withEntry(['192.0.2.10'], '2001:db8::10')).toEqual(['192.0.2.10', '2001:db8::10']);
    expect(withEntry(['192.0.2.10'], '192.0.2.10')).toEqual(['192.0.2.10']);
    expect(withEntry(undefined, '192.0.2.10')).toEqual(['192.0.2.10']);
  });
});

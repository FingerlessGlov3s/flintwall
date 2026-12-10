import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { searchAll, type Hit, type HitKind } from './find';
import { hitIcon } from './hitIcon';
import { WinIcon } from '../shell/icons';
import { encodeSpec } from '../shell/favs';
import { registerSpecialA } from '../special/register-a';
import { registerSpecialB } from '../special/register-b';
import { registerUx } from '../special/register-ux';
import { wm } from '../wm/store';
import type { ObjectMeta } from '../schema/types';

// INT-SEARCH-ICON: every kind of search result has the icon of the window it opens, in the palette and in the menu's
// search. The results are generated from the kinds the search can make (find.ts's HitKind), not listed by hand: a kind
// added there without an icon fails here.
registerSpecialA();
registerSpecialB();
registerUx();

const ALL_KINDS: HitKind[] = ['window', 'special', 'setting', 'field', 'rule', 'interface', 'alias', 'zone', 'address'];
const obj = (path: string, title: string, fields: string[]): ObjectMeta => ({ path, title, help: '', kind: 'collection', fields: fields.map((name) => ({ name, type: { kind: 'string' }, impact: 'live', help: '' })) });
const markup = (h: Hit) => renderToStaticMarkup(hitIcon(h) ?? <i />);
const generic = renderToStaticMarkup(<WinIcon kind="no-such-kind" />);

describe('a search result has its window icon', () => {
  const id = wm.open({ kind: 'matrix', path: '/firewall/policy', arg: '{}' })!;
  const hits = searchAll('x', {
    objects: [obj('/firewall/rule', 'Rule x', ['xfield'])],
    windows: [{ id, title: 'Zone matrix x' }],
    specials: [{ id: 'matrix', label: 'Zone matrix x' }, { id: 'log', label: 'Log x' }],
    rows: ([['rule', '/firewall/rule'], ['interface', '/interface'], ['alias', '/firewall/alias-list'], ['zone', '/firewall/zone']] as const).map(([kind, path]) => ({ kind, rows: [{ path, sel: 'x', name: 'x' }] })),
  });
  // An address is searched for only when it parses as one.
  const addr = searchAll('192.0.2.7', { objects: [], windows: [], specials: [], rows: [] });
  const all = [...hits, ...addr];

  it('the generated results cover every kind (control: a missing kind would be listed)', () => {
    const got = new Set(all.map((h) => h.kind));
    expect(ALL_KINDS.filter((k) => !got.has(k))).toEqual([]);
  });
  it('every result has an icon that is its window kind’s, not the fallback', () => {
    const none = all.filter((h) => !markup(h).includes('<svg') || markup(h).includes('data-icon="generic"'));
    expect(none.map((h) => h.kind)).toEqual([]);
    // Windows that are not generated lists or forms have their own icon, not the form's.
    const sp = all.filter((h) => h.act.t === 'special' || h.act.t === 'win');
    expect(sp.length).toBeGreaterThan(0);
    for (const h of sp) expect(markup(h)).not.toBe(generic);
  });
  it('a window and a special result for the same window show the same icon', () => {
    const w = all.find((h) => h.kind === 'window')!;
    const s = all.find((h) => h.kind === 'special' && h.act.t === 'special' && h.act.id === 'matrix')!;
    expect(markup(w)).toBe(markup(s));
    // Control: another window's differs.
    const other = all.find((h) => h.kind === 'special' && h.act.t === 'special' && h.act.id === 'log')!;
    expect(markup(other)).not.toBe(markup(s));
  });
  it('the pinned and recent entries (a spec) have the icon of their window', () => {
    const e = encodeSpec({ kind: 'matrix', path: '/firewall/policy' })!;
    const h: Hit = { key: 'fav', kind: 'window', title: 't', detail: '', act: { t: 'special', id: `spec:${e}` }, score: 0 };
    expect(markup(h)).toBe(markup(all.find((x) => x.act.t === 'special' && x.act.id === 'matrix')!));
    // Control: a spec that does not decode gets the form's icon, not nothing.
    expect(markup({ ...h, act: { t: 'special', id: 'spec:not json' } })).toContain('<svg');
  });
});

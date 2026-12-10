import { describe, expect, it } from 'vitest';
import { columnsFor, decodeView, dropView, encodeView, mergeColumns, nameProblem, putView, renameView, startView, VIEW_MAX, VIEWS_MAX, type View } from './views';
import { WindowManager, type SavedLayout } from '../wm/store';

// The limits below are the core's (internal/schema/system/platform.go: views is a list of at most 64 texts of at
// most 65536 characters; default-view a text of at most 64), written here again by hand, not read from views.ts.
const CORE_VIEW_CHARS = 65536;
const CORE_VIEWS = 64;

const layout = (n: number, arg?: string): SavedLayout => ({
  version: 1,
  windows: Array.from({ length: n }, (_, i) => ({ kind: 'list', path: `/firewall/alias-list`, x: 10 * i, y: 10 * i, w: 400, h: 300, z: i + 1, min: false, max: false, uid: `uidaaaaaaaa${i}`, arg })),
});
const view = (name: string, l = layout(2)): View => ({ name, ws: { width: 1600, height: 900 }, layout: l, columns: [] });

describe('views', () => {
  it('match the core\'s limits', () => {
    expect(VIEW_MAX).toBe(CORE_VIEW_CHARS);
    expect(VIEWS_MAX).toBe(CORE_VIEWS);
  });

  it('round-trip a view, its windows\' state (an IPv6 filter) and the size it was saved at', () => {
    const v = view('WAN debug', layout(1, JSON.stringify({ filter: '2001:db8:100::/48' })));
    const back = decodeView(encodeView(v))!;
    expect(back.name).toBe('WAN debug');
    expect(back.ws).toEqual({ width: 1600, height: 900 });
    expect(JSON.parse(back.layout.windows[0].arg!).filter).toBe('2001:db8:100::/48');
  });

  it('refuse names that are empty, too long, "last", or hold invisible characters, and take a plain one (the control)', () => {
    expect(nameProblem('  ')).toBe('empty');
    expect(nameProblem('x'.repeat(65))).toBe('long');
    expect(nameProblem('Last')).toBe('reserved');
    expect(nameProblem('wan‮debug')).toBe('control');
    expect(nameProblem('x'.repeat(64))).toBeNull();
    expect(nameProblem('WireGuard 192.0.2.1')).toBeNull();
  });

  it('save under a new name, and update in place under the same name whatever its case', () => {
    const a = putView([], view('WireGuard'));
    expect(a.ok && a.list.length).toBe(1);
    const b = putView(a.ok ? a.list : [], view('wireguard', layout(3)));
    expect(b.ok && b.replaced).toBe(true);
    expect(b.ok && b.list.length).toBe(1);
    expect(b.ok && decodeView(b.list[0])!.layout.windows.length).toBe(3);
  });

  it('refuse a view bigger than the core keeps, naming its biggest window, and keep the list as it was', () => {
    const big = view('Big', layout(1, 'x'.repeat(CORE_VIEW_CHARS)));
    const r = putView(['keep'], big);
    expect(r.ok).toBe(false);
    expect(!r.ok && r.why === 'too-big' && r.size > CORE_VIEW_CHARS).toBe(true);
    expect(!r.ok && r.why === 'too-big' && r.biggest).toBe('/firewall/alias-list');
    // The control: a view just under the limit is taken.
    const fits = view('Fits', layout(1, 'x'.repeat(CORE_VIEW_CHARS - 1000)));
    expect(encodeView(fits).length).toBeLessThanOrEqual(CORE_VIEW_CHARS);
    expect(putView([], fits).ok).toBe(true);
  });

  it('refuse a 65th view, and still update one of the 64 (the control)', () => {
    let list: string[] = [];
    for (let i = 0; i < CORE_VIEWS; i++) {
      const r = putView(list, view(`v${i}`, layout(1)));
      if (!r.ok) throw new Error('could not add');
      list = r.list;
    }
    const r = putView(list, view('one more', layout(1)));
    expect(!r.ok && r.why).toBe('full');
    expect(putView(list, view('v7', layout(2))).ok).toBe(true);
  });

  it('rename, refusing a name another view has and keeping its windows', () => {
    const l1 = (putView([], view('A')) as { list: string[] }).list;
    const l2 = (putView(l1, view('B')) as { list: string[] }).list;
    expect(renameView(l2, 'A', 'b')).toEqual({ ok: false, why: 'taken' });
    const r = renameView(l2, 'A', 'Alpha');
    expect(r.ok && r.list.map((e) => decodeView(e)!.name)).toEqual(['Alpha', 'B']);
    expect(renameView(l2, 'A', 'a').ok).toBe(true); // a case change of its own name
    expect(renameView(l2, 'gone', 'x')).toEqual({ ok: false, why: 'missing' });
  });

  it('delete by name and leave entries that are not views of ours', () => {
    const l = (putView(['not ours'], view('A')) as { list: string[] }).list;
    expect(dropView(l, 'a')).toEqual(['not ours']);
  });

  it('open the default view at login, the last layout without one, and say when the default is gone', () => {
    const l = (putView([], view('WAN')) as { list: string[] }).list;
    expect(startView(l, 'wan').view?.name).toBe('WAN');
    expect(startView(l, 'last')).toEqual({ view: null, missing: '' });
    expect(startView(l, '')).toEqual({ view: null, missing: '' });
    expect(startView(l, 'Deleted')).toEqual({ view: null, missing: 'Deleted' });
  });

  it('keep the columns of the lists a view shows, and put them in place of the user\'s for those paths only', () => {
    const entries = ['/firewall/alias-list=name:120,type', '/interface=name,mtu'];
    expect(columnsFor(layout(1), entries)).toEqual(['/firewall/alias-list=name:120,type']);
    expect(mergeColumns(entries, ['/firewall/alias-list=name'])).toEqual(['/interface=name,mtu', '/firewall/alias-list=name']);
  });
});

describe('opening a view in the window manager', () => {
  it('replaces the open windows, or adds beside them with new uids, so a view opened twice is two sets', () => {
    const wm = new WindowManager();
    wm.open({ kind: 'log', path: '/log' });
    wm.load(layout(2), 'add');
    expect(wm.get().length).toBe(3);
    wm.load(layout(2), 'add');
    const uids = wm.get().map((w) => w.uid);
    expect(new Set(uids).size).toBe(5);
    // Added windows are new windows, whatever is open: a view opened beside an empty workspace takes none of the
    // saved uids, which a pop-out of another page could still answer to.
    const empty = new WindowManager();
    empty.load(layout(2), 'add');
    expect(empty.get().some((w) => w.uid.startsWith('uidaaaaaaaa'))).toBe(false);
    wm.load(layout(2), 'replace');
    expect(wm.get().map((w) => w.path)).toEqual(['/firewall/alias-list', '/firewall/alias-list']);
    // A replace keeps the saved uids, which is how a reloaded page finds its pop-outs again.
    expect(wm.get().map((w) => w.uid)).toEqual(['uidaaaaaaaa0', 'uidaaaaaaaa1']);
  });

  it('keeps a popped-out window\'s place in the saved layout, and takes it back in', () => {
    const wm = new WindowManager();
    const id = wm.open({ kind: 'list', path: '/interface' });
    wm.setPop(id, { x: 1700, y: 40, w: 800, h: 600 });
    const saved = wm.saved();
    expect(saved.windows[0].pop).toEqual({ x: 1700, y: 40, w: 800, h: 600 });
    const again = new WindowManager();
    expect(again.load(saved)).toBe(true);
    expect(again.get()[0].pop).toEqual({ x: 1700, y: 40, w: 800, h: 600 });
    again.setPop(again.get()[0].id, undefined);
    expect(again.saved().windows[0].pop).toBeUndefined();
  });

  it('refuses a layout whose pop is not a box (the control: a good one loads)', () => {
    const wm = new WindowManager();
    const bad = { version: 1, windows: [{ ...layout(1).windows[0], pop: { x: 'left' } }] };
    expect(wm.load(bad)).toBe(false);
    expect(wm.load(layout(1))).toBe(true);
  });
});

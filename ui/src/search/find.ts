import { parseAddr, parsePrefix } from '../ip/ip';
import type { ObjectMeta } from '../schema/types';

// Ctrl+K, the global search (06-webui.md, How it behaves): any setting, rule, interface, address, alias, zone or
// window, jumping straight to it. "mtu" lists every object with an MTU field, and choosing one opens its window at
// that field. Pure: what is searched is given, what is found is data (an act), and the palette runs the act
// (A-4365).

export type Act =
  | { t: 'object'; path: string; field?: string }
  | { t: 'row'; path: string; sel: string; iface?: { type: string; owner?: string } }
  | { t: 'win'; id: number }
  | { t: 'special'; id: string }
  | { t: 'address'; addr: string; how: 'details' | 'aliases' | 'log' };

export type HitKind = 'window' | 'special' | 'setting' | 'field' | 'rule' | 'interface' | 'alias' | 'zone' | 'address';

export interface Hit {
  key: string;
  kind: HitKind;
  title: string;
  detail: string;
  act: Act;
  score: number;
}

export interface RowRef {
  path: string;
  sel: string;
  name: string;
  /** More text the row is found by: its comment, its type. */
  more?: string;
  /** A row of the interface view: its type and owner, which say which window it opens (its type's own, or the view's). */
  iface?: { type: string; owner?: string };
}

export interface Sources {
  objects: ObjectMeta[];
  /** Open windows, by id and title. */
  windows: { id: number; title: string }[];
  /** Special windows that can be opened, by id and label. */
  specials: { id: string; label: string }[];
  rows: { kind: 'rule' | 'interface' | 'alias' | 'zone'; rows: RowRef[] }[];
}

/** How well q matches text: 0 for not at all. Exact, then a prefix, then a word's start, then anywhere, then the letters in order. */
export function match(q: string, text: string): number {
  const s = text.toLowerCase();
  if (!q || !s) return 0;
  if (s === q) return 100;
  if (s.startsWith(q)) return 80;
  const at = s.indexOf(q);
  if (at > 0 && /[\s/_.:-]/.test(s[at - 1])) return 60;
  if (at > 0) return 40;
  if (q.length >= 3) {
    let i = 0;
    for (let j = 0; j < s.length && i < q.length; j++) if (s[j] === q[i]) i++;
    if (i === q.length) return 10;
  }
  return 0;
}

const KIND_BONUS: Record<HitKind, number> = { address: 9, window: 8, special: 6, rule: 5, interface: 5, alias: 5, zone: 5, setting: 4, field: 3 };

export function searchAll(query: string, src: Sources, limit = 120): Hit[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const hits: Hit[] = [];
  const add = (h: Omit<Hit, 'score'>, m: number) => m > 0 && hits.push({ ...h, score: m + KIND_BONUS[h.kind] });

  // An address or a prefix typed in: its details, the aliases it is in, the firewall's events about it.
  const raw = query.trim();
  if (parseAddr(raw) || parsePrefix(raw)) {
    if (parseAddr(raw)) add({ key: `addr:d:${raw}`, kind: 'address', title: raw, detail: 'details', act: { t: 'address', addr: raw, how: 'details' } }, 100);
    add({ key: `addr:a:${raw}`, kind: 'address', title: raw, detail: 'aliases', act: { t: 'address', addr: raw, how: 'aliases' } }, 99);
    add({ key: `addr:l:${raw}`, kind: 'address', title: raw, detail: 'log', act: { t: 'address', addr: raw, how: 'log' } }, 98);
  }

  for (const w of src.windows) add({ key: `win:${w.id}`, kind: 'window', title: w.title, detail: '', act: { t: 'win', id: w.id } }, match(q, w.title));
  for (const s of src.specials) add({ key: `sp:${s.id}`, kind: 'special', title: s.label, detail: '', act: { t: 'special', id: s.id } }, match(q, s.label));

  for (const o of src.objects) {
    const m = Math.max(match(q, o.title), match(q, o.path), match(q, o.path.split('/').pop() ?? ''));
    add({ key: `obj:${o.path}`, kind: 'setting', title: o.title, detail: o.path, act: { t: 'object', path: o.path } }, m);
    // Every field whose name matches: "mtu" is each object's mtu, each its own hit, so all of them are listed.
    for (const f of o.fields ?? []) {
      const fm = match(q, f.name);
      if (fm >= 40) add({ key: `field:${o.path}:${f.name}`, kind: 'field', title: f.name, detail: `${o.title} (${o.path})`, act: { t: 'object', path: o.path, field: f.name } }, fm);
    }
  }

  for (const group of src.rows)
    for (const r of group.rows) {
      const m = Math.max(match(q, r.name), r.more ? Math.min(40, match(q, r.more)) : 0);
      add({ key: `${group.kind}:${r.path}:${r.sel}`, kind: group.kind, title: r.name, detail: r.path, act: { t: 'row', path: r.path, sel: r.sel, ...(r.iface ? { iface: r.iface } : {}) } }, m);
    }

  hits.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title) || a.detail.localeCompare(b.detail));
  return hits.slice(0, limit);
}

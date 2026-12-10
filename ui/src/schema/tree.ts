import type { ObjectMeta } from './types';
import { labelOfSegment } from './words';

// The left menu, made from /rest/schema's paths: the same tree as the CLI (06-webui.md, Left menu). Nothing
// here names an object, so an addon's objects appear in it as the box's own do.

export interface MenuNode {
  /** The path this node stands for, such as /interface or /firewall/alias-list. */
  path: string;
  label: string;
  /** The object at this path, if there is one: a path can be only a branch (/firewall). */
  object?: ObjectMeta;
  children: MenuNode[];
  /** A node the schema has no path for: a branch of the menu's own, or a heading that is always open. */
  group?: 'branch' | 'header';
}

/** A path segment as a label: "alias-list" is "Alias list", "ip" is "IP", "wireguard" is "WireGuard". */
export const segmentLabel = labelOfSegment;

/** The tree of every object path, sorted by label at each level. Views and personal objects are kept. */
export function buildTree(objects: ObjectMeta[]): MenuNode[] {
  const root: MenuNode = { path: '', label: '', children: [] };
  const byPath = new Map<string, MenuNode>([['', root]]);
  const ensure = (path: string): MenuNode => {
    const have = byPath.get(path);
    if (have) return have;
    const cut = path.lastIndexOf('/');
    const parent = ensure(path.slice(0, cut));
    const node: MenuNode = { path, label: segmentLabel(path.slice(cut + 1)), children: [] };
    parent.children.push(node);
    byPath.set(path, node);
    return node;
  };
  for (const o of objects) {
    if (!o.path.startsWith('/')) continue;
    const n = ensure(o.path);
    n.object = o;
    if (o.title) n.label = o.title;
  }
  const sort = (n: MenuNode) => {
    n.children.sort((a, b) => a.label.localeCompare(b.label));
    n.children.forEach(sort);
  };
  sort(root);
  return root.children;
}

export interface SearchHit {
  object: ObjectMeta;
  /** The fields whose names matched, for a search like "mtu" that finds every object with one. */
  fields: string[];
  score: number;
}

/** Fuzzy enough: each character of q in order. */
function subsequence(q: string, s: string): boolean {
  let i = 0;
  for (let j = 0; j < s.length && i < q.length; j++) if (s[j] === q[i]) i++;
  return i === q.length;
}

/**
 * Every object a query finds, best first: by title or path, by a field's name, then by the path's letters in
 * order. An empty query finds nothing.
 */
export function search(objects: ObjectMeta[], query: string, limit = 50): SearchHit[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const hits: SearchHit[] = [];
  for (const o of objects) {
    const title = o.title.toLowerCase();
    const path = o.path.toLowerCase();
    const fields = (o.fields ?? []).filter((f) => f.name.toLowerCase().includes(q)).map((f) => f.name);
    let score = 0;
    if (title === q || path.endsWith('/' + q)) score = 4;
    else if (title.includes(q) || path.includes(q)) score = 3;
    else if (fields.length) score = 2;
    else if (q.length >= 3 && subsequence(q, path)) score = 1;
    if (score) hits.push({ object: o, fields, score });
  }
  hits.sort((a, b) => b.score - a.score || a.object.path.localeCompare(b.object.path));
  return hits.slice(0, limit);
}

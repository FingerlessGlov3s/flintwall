import type { ObjectMeta } from '../../schema/types';
import { labelOfSegment } from '../../schema/words';

// The web UI settings window's model (A-4670): what each part of /system/user/ui-state holds, as names a person
// reads, from the entries the interface writes. Pure, so a test reads it without a browser. A technical key
// (an entry's encoding, a menu mark, an option's name) is never what the window shows.

/** A list window's chosen columns: each column with its width when set by hand, and the sort. */
export interface ColumnsRow {
  path: string;
  cols: { id: string; width?: number }[];
  sort?: { id: string; desc: boolean };
}

/** columns entries ("<path>=<col>[:<width>],...,^[-]<sort>") as rows; an entry not of the form is left out. */
export function columnRows(entries: string[]): ColumnsRow[] {
  const out: ColumnsRow[] = [];
  for (const e of entries) {
    const eq = e.indexOf('=');
    if (eq <= 0 || !e.startsWith('/')) continue;
    const row: ColumnsRow = { path: e.slice(0, eq), cols: [] };
    for (const it of e.slice(eq + 1).split(',').filter(Boolean)) {
      if (it.startsWith('^')) {
        const desc = it.startsWith('^-');
        row.sort = { id: it.slice(desc ? 2 : 1), desc };
        continue;
      }
      const m = /^(.*?)(?::(\d+))?$/.exec(it)!;
      row.cols.push(m[2] ? { id: m[1], width: Number(m[2]) } : { id: m[1] });
    }
    out.push(row);
  }
  return out;
}

/** A column's name as a list shows it: a status column by its field's name, a merged one by its words. */
export const columnName = (id: string) => id.replace(/^status:/, '').replace(/^merged:/, '');

/** A window kind's remembered size, from a window-sizes entry ("<kind>[:<path>]=<w>x<h>"). */
export interface SizeRow {
  key: string;
  kind: string;
  path?: string;
  w: number;
  h: number;
}

export function sizeRows(entries: string[]): SizeRow[] {
  const out: SizeRow[] = [];
  for (const e of entries) {
    const m = /^(.+)=(\d{2,5})x(\d{2,5})$/.exec(e);
    if (!m) continue;
    const [kind, ...rest] = m[1].split(':');
    out.push({ key: m[1], kind, path: rest.length ? rest.join(':') : undefined, w: Number(m[2]), h: Number(m[3]) });
  }
  return out;
}

/** The menu's state: the tree's expanded branches, the groups closed, and whether the menu is shown at all. */
export function menuParts(menuOpen: string[]): { expanded: string[]; closed: string[] } {
  return {
    expanded: menuOpen.filter((k) => !k.startsWith('~') && k !== ''),
    closed: menuOpen.filter((k) => k.startsWith('~closed:')).map((k) => k.slice('~closed:'.length)),
  };
}

/** A path as a person names it: the object's title where the schema has one, else the path's last part. */
export function pathName(path: string, byPath: Map<string, ObjectMeta>): string {
  const o = byPath.get(path);
  if (o?.title) return o.title;
  const last = path.split('/').filter(Boolean).pop() ?? path;
  return labelOfSegment(last);
}

/** An option ("<name>=<value>") as a row; the window names it by what it does, never by its key. */
export function optionRows(entries: string[]): { name: string; value: string }[] {
  return entries
    .map((e) => {
      const eq = e.indexOf('=');
      return eq > 0 ? { name: e.slice(0, eq), value: e.slice(eq + 1) } : null;
    })
    .filter((x): x is { name: string; value: string } => !!x);
}

/** Every part of ui-state set back to nothing: what Reset everything writes, in one request. */
export const RESET_ALL = { layout: '', 'menu-state': [''], favourites: [], recent: [], columns: [], dashboard: '', searches: [], 'window-sizes': [], options: [] } as const;

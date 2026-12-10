import { schemaStore, columnsStore, prefsStore } from '../api/stores';
import { allColumns, decodeColumns, defaultColumns, defaultWidth, headersOf } from '../schema/columns';
import type { ObjectMeta } from '../schema/types';
import { setSizeHint, type SizeWant } from '../wm/sizehint';
import type { WinSpec } from '../wm/store';

// How big a generated window wants to open (A-5001): a list wide enough for the columns it opens with, a form tall
// enough for its common fields. The window manager caps what is asked at its share of the screen and never uses it
// when the user has sized that kind of window themselves. Pure apart from the registration at the foot.

/** A list's flags column, its scroll bar and its frame, beside the columns. */
const LIST_CHROME = 44 + 18 + 4;
/** A form's title bar, tabs, description, buttons and the room round its first fields. */
const FORM_CHROME = 200;
/** One field with its label and its help line, and one section's head. */
const FIELD_PX = 54;
const SECTION_PX = 40;
/** A form's first screen: more fields than this are reached by scrolling, as before. */
const FORM_FIELDS = 12;

/** The width a list opens at: the columns its user chose for the path, or the object's own default ones. */
export function listWidth(o: ObjectMeta, density: 'compact' | 'comfortable', entries: string[]): number {
  const defs = allColumns(o);
  const known = new Set(defs.map((d) => d.id));
  let saved = null;
  for (const e of entries) {
    saved = decodeColumns(e, o.path, known);
    if (saved) break;
  }
  const ids = saved?.cols ?? defaultColumns(o);
  const headers = headersOf(defs);
  const byId = new Map(defs.map((d) => [d.id, d]));
  let sum = LIST_CHROME;
  for (const id of ids) {
    const c = byId.get(id);
    if (c) sum += saved?.widths[id] ?? defaultWidth(c, density, o.key, headers.get(id) ?? c.name);
  }
  return sum;
}

/** The height a form opens at: its common fields (not the advanced, computed or conditional ones) and their sections. */
export function formHeight(o: ObjectMeta): number {
  const shown = (o.fields ?? []).filter((f) => !f.advanced && !f.computed && !(f['show-when']?.length) && !(f.when?.length));
  const n = Math.min(FORM_FIELDS, shown.length);
  const groups = new Set(shown.slice(0, FORM_FIELDS).map((f) => f.group ?? ''));
  return FORM_CHROME + n * FIELD_PX + Math.min(groups.size, 3) * SECTION_PX;
}

export function wantOf(spec: WinSpec, byPath: Map<string, ObjectMeta>, density: 'compact' | 'comfortable', entries: string[]): SizeWant | null {
  const o = byPath.get(spec.path);
  if (!o) return null;
  if (spec.kind === 'list') return { w: listWidth(o, density, entries) };
  // A tool's window is its form, run and answer, sized by its own rule (A-4854): the content does not ask more of it.
  if (spec.kind === 'object' && !spec.path.startsWith('/tool/')) return { h: formHeight(o) };
  return null;
}

export function registerSizeWant() {
  setSizeHint((spec) => wantOf(spec, schemaStore.get().byPath, prefsStore.get().density, columnsStore.get().entries));
}

// The dashboard's layout (06-webui.md, Special windows: "a customisable start window"), kept per user in ui-state's
// dashboard field, in the UI's own format: a list of widgets in order, each one or two columns wide. Anything in
// the field that is not this format is not read as a layout: the default is shown, and the window says so. Pure,
// unit-tested.

export type WidgetType = 'system' | 'wan' | 'alarms' | 'talkers' | 'pending' | 'traffic' | 'interfaces';
export const WIDGET_TYPES: WidgetType[] = ['system', 'wan', 'alarms', 'pending', 'talkers', 'interfaces', 'traffic'];

export interface Widget {
  id: string;
  type: WidgetType;
  /** Columns it takes: 1 or 2. */
  w: 1 | 2;
  /** For a traffic widget: the interface. */
  name?: string;
}

export interface Layout {
  version: 1;
  widgets: Widget[];
}

/** The most widgets a dashboard holds, so a stored layout can't make the start window heavy. */
export const MAX_WIDGETS = 24;

export const DEFAULT_LAYOUT: Layout = {
  version: 1,
  widgets: [
    { id: 'w1', type: 'system', w: 1 },
    { id: 'w2', type: 'wan', w: 1 },
    { id: 'w3', type: 'alarms', w: 1 },
    { id: 'w4', type: 'pending', w: 1 },
    { id: 'w5', type: 'talkers', w: 2 },
  ],
};

const NAME = /^[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}$/;

/** A stored layout, or null when the text is not one; unknown widgets are dropped, not guessed at. */
export function parseLayout(text: string | undefined | null): { layout: Layout; dropped: number } | null {
  if (!text) return null;
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  const o = v as Partial<Layout>;
  if (!o || o.version !== 1 || !Array.isArray(o.widgets)) return null;
  const widgets: Widget[] = [];
  const ids = new Set<string>();
  let dropped = 0;
  for (const raw of o.widgets) {
    const x = raw as Partial<Widget>;
    const ok =
      x && typeof x.id === 'string' && x.id.length <= 16 && !ids.has(x.id) && WIDGET_TYPES.includes(x.type as WidgetType) && (x.w === 1 || x.w === 2) && (x.type !== 'traffic' || (typeof x.name === 'string' && NAME.test(x.name)));
    if (!ok || widgets.length >= MAX_WIDGETS) {
      dropped++;
      continue;
    }
    ids.add(x.id!);
    widgets.push({ id: x.id!, type: x.type as WidgetType, w: x.w as 1 | 2, ...(x.type === 'traffic' ? { name: x.name } : {}) });
  }
  return { layout: { version: 1, widgets }, dropped };
}

export const encodeLayout = (l: Layout) => JSON.stringify(l);

function nextId(l: Layout): string {
  let n = 1;
  const have = new Set(l.widgets.map((w) => w.id));
  while (have.has(`w${n}`)) n++;
  return `w${n}`;
}

export function addWidget(l: Layout, type: WidgetType, name?: string): Layout {
  if (l.widgets.length >= MAX_WIDGETS) return l;
  if (type === 'traffic' && !(name && NAME.test(name))) return l;
  return { ...l, widgets: [...l.widgets, { id: nextId(l), type, w: type === 'talkers' || type === 'interfaces' ? 2 : 1, ...(type === 'traffic' ? { name } : {}) }] };
}

export function removeWidget(l: Layout, id: string): Layout {
  return { ...l, widgets: l.widgets.filter((w) => w.id !== id) };
}

export function moveWidget(l: Layout, id: string, by: -1 | 1): Layout {
  const i = l.widgets.findIndex((w) => w.id === id);
  const j = i + by;
  if (i < 0 || j < 0 || j >= l.widgets.length) return l;
  const ws = [...l.widgets];
  [ws[i], ws[j]] = [ws[j], ws[i]];
  return { ...l, widgets: ws };
}

export function resizeWidget(l: Layout, id: string): Layout {
  return { ...l, widgets: l.widgets.map((w) => (w.id === id ? { ...w, w: w.w === 1 ? 2 : 1 } : w)) };
}

export interface Talker {
  src: string;
  bps: number;
  conns: number;
}

/** Top talkers by source: the connections' rates both ways, summed per source address, highest first. */
export function topTalkers(rows: Record<string, unknown>[], n = 5): Talker[] {
  const by = new Map<string, Talker>();
  for (const r of rows) {
    const src = typeof r['src-address'] === 'string' ? r['src-address'] : '';
    if (!src) continue;
    const bps = (Number(r['orig-rate']) || 0) + (Number(r['repl-rate']) || 0);
    const t = by.get(src) ?? { src, bps: 0, conns: 0 };
    t.bps += bps;
    t.conns++;
    by.set(src, t);
  }
  return [...by.values()].sort((a, b) => b.bps - a.bps || b.conns - a.conns || a.src.localeCompare(b.src)).slice(0, n);
}

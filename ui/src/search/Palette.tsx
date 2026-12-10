import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { Input, Modal, type InputRef } from 'antd';
import { get } from '../api/client';
import { candidateStore, schemaStore, useSchema } from '../api/stores';
import { useSession } from '../api/session';
import { t, type Key } from '../i18n';
import { Text } from '../text/Text';
import { openAddress, openFirewall, openLog, openObject, openRowWindow } from '../windows/open';
import { ifaceOf } from '../special/net/model';
import { openAliasLookup, openHistory, openMatrix, openRules, openSimulator } from '../special/open-a';
import { openCapture, openDashboard, openNetmap, openTerminal } from '../special/open';
import { canCapture } from '../special/hooks';
import { titleOf, useWindows, wm } from '../wm/store';
import { decodeSpec, useFavs } from '../shell/favs';
import { requestFocus } from './focus';
import { hitIcon } from './hitIcon';
import { searchAll, type Act, type Hit, type RowRef, type Sources } from './find';

// The search box Ctrl+K opens, anywhere (06-webui.md): type, arrow to a hit, Enter. With nothing typed it lists
// the pinned and recent windows. Rows (rules, interfaces, aliases, zones) are read when it opens, in the
// background, from this session's candidate when there is one (A-4365).

let shown = false;
const ls = new Set<() => void>();
export const palette = {
  open() {
    shown = true;
    ls.forEach((l) => l());
  },
  close() {
    shown = false;
    ls.forEach((l) => l());
  },
};
const usePaletteShown = () =>
  useSyncExternalStore(
    (l) => {
      ls.add(l);
      return () => void ls.delete(l);
    },
    () => shown,
  );

const ROWS: { kind: 'rule' | 'interface' | 'alias' | 'zone'; path: string }[] = [
  { kind: 'rule', path: '/firewall/rule' },
  { kind: 'interface', path: '/interface' },
  { kind: 'alias', path: '/firewall/alias-list' },
  { kind: 'zone', path: '/firewall/zone' },
];

async function readRows(): Promise<Sources['rows']> {
  const { byPath } = schemaStore.get();
  const cid = candidateStore.get().id;
  const out: Sources['rows'] = [];
  await Promise.all(
    ROWS.filter((r) => byPath.has(r.path)).map(async (r) => {
      const o = byPath.get(r.path)!;
      const key = o.view ? (o['view-key'] ?? o.key) : o.key;
      try {
        const got = await get<{ rows?: Record<string, unknown>[] }>(`/rest${r.path}${o.view ? '?limit=1000' : ''}`, { background: true, ...(cid && !o.view ? { candidate: cid } : {}) });
        // A row is opened by its key, or by its id where the object has none (an ordered list's rules).
        const rows: RowRef[] = (got.rows ?? []).map((x) => {
          const sel = String((key ? x[key] : x.id) ?? x.id ?? '');
          const name = String(x.name ?? sel);
          const i = r.path === '/interface' ? ifaceOf(x) : undefined;
          return { path: r.path, sel, name, more: [x.comment, x.type].filter((v) => typeof v === 'string').join(' '), ...(i ? { iface: { type: i.type, owner: i.owner } } : {}) };
        });
        out.push({ kind: r.kind, rows: rows.filter((x) => x.name) });
      } catch {
        /* a path this user may not read, or a box without it: nothing found there */
      }
    }),
  );
  return out;
}

export function useSpecials(): Sources['specials'] {
  const { byPath } = useSchema();
  const perms = useSession().self?.permissions;
  return useMemo(() => {
    const has = (p: string, action?: string) => !!byPath.get(p) && (!action || !!byPath.get(p)?.actions?.some((a) => a.name === action));
    const out: { id: string; label: string }[] = [];
    const add = (id: string, key: Key, ok = true) => ok && out.push({ id, label: t(key) });
    add('log', 'menu.log', has('/log'));
    add('firewall', 'menu.firewall', has('/firewall/connection') || has('/firewall/connection-log'));
    add('dashboard', 'menu.dashboard');
    add('netmap', 'menu.netmap', has('/interface'));
    add('terminal', 'menu.terminal');
    add('capture', 'menu.capture', has('/tool/capture') && canCapture(perms));
    add('rules', 'menu.rules', has('/firewall/rule') && has('/firewall/policy', 'matrix'));
    add('matrix', 'menu.matrix', has('/firewall/policy', 'matrix'));
    add('simulator', 'menu.simulator', has('/firewall/simulate', 'evaluate'));
    add('aliases', 'menu.aliases', has('/firewall/alias-list', 'lookup'));
    add('history', 'menu.history');
    return out;
  }, [byPath, perms]);
}

const SPECIAL_OPEN: Record<string, () => unknown> = {
  log: () => openLog(),
  firewall: () => openFirewall(),
  dashboard: openDashboard,
  netmap: openNetmap,
  terminal: openTerminal,
  capture: () => openCapture(),
  rules: () => openRules(),
  matrix: openMatrix,
  simulator: () => openSimulator(),
  aliases: () => openAliasLookup(),
  history: openHistory,
};
export const openSpecial = (id: string) => SPECIAL_OPEN[id]?.();

/** Carries out a hit: opens or brings forward its window, at the field it names. */
export function runAct(a: Act) {
  switch (a.t) {
    case 'win':
      return wm.restore(a.id);
    case 'special':
      return openSpecial(a.id);
    case 'address':
      return a.how === 'details' ? openAddress(a.addr) : a.how === 'aliases' ? openAliasLookup(a.addr) : openFirewall({ tab: 'history', query: a.addr });
    case 'row':
      // A row of the interface view opens its type's own window, as a double click on the list does.
      if (a.iface) return openRowWindow(a.path, a.sel, { type: a.iface.type, owner: a.iface.owner });
      return wm.open({ kind: 'object', path: a.path, row: a.sel });
    case 'object': {
      const o = schemaStore.get().byPath.get(a.path);
      if (!o) return;
      if (!a.field) return openObject(o);
      // A singleton opens at the field; a collection's list opens with the field's column shown and in view.
      const id = o.kind === 'singleton' ? wm.open({ kind: 'object', path: o.path, row: '' }) : wm.open({ kind: 'list', path: o.path });
      if (id) {
        wm.restore(id);
        requestFocus(id, a.field);
      }
    }
  }
}

const KIND_WORD: Record<Hit['kind'], Key> = {
  window: 'search.kind.window',
  special: 'search.kind.special',
  setting: 'search.kind.setting',
  field: 'search.kind.field',
  rule: 'search.kind.rule',
  interface: 'search.kind.interface',
  alias: 'search.kind.alias',
  zone: 'search.kind.zone',
  address: 'search.kind.address',
};
const ADDR_WORD: Record<string, Key> = { details: 'search.addr.details', aliases: 'search.addr.aliases', log: 'search.addr.log' };

export function Palette() {
  const open = usePaletteShown();
  return open ? <PaletteBody /> : null;
}

function PaletteBody() {
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(0);
  const [rows, setRows] = useState<Sources['rows']>([]);
  const { doc } = useSchema();
  const wins = useWindows();
  const specials = useSpecials();
  const favs = useFavs();
  const input = useRef<InputRef>(null);
  const list = useRef<HTMLUListElement>(null);
  useEffect(() => {
    void readRows().then(setRows);
  }, []);
  useEffect(() => {
    setSel(0);
  }, [q]);

  const hits: Hit[] = useMemo(() => {
    if (q.trim()) return searchAll(q, { objects: doc?.objects ?? [], windows: wins.map((w) => ({ id: w.id, title: titleOf(w) })), specials, rows });
    // Nothing typed: the pinned windows, then the recent ones.
    const out: Hit[] = [];
    const seen = new Set<string>();
    for (const [group, entries] of [['fav', favs.favourites], ['recent', favs.recent]] as const)
      for (const e of entries) {
        const s = decodeSpec(e);
        if (!s || seen.has(e)) continue;
        seen.add(e);
        out.push({ key: `${group}:${e}`, kind: 'window', title: titleOf(s), detail: t(group === 'fav' ? 'search.pinned' : 'search.recent'), act: { t: 'special', id: `spec:${e}` }, score: 0 });
      }
    return out;
  }, [q, doc, wins, specials, rows, favs]);

  const choose = (h: Hit | undefined) => {
    if (!h) return;
    palette.close();
    if (h.act.t === 'special' && h.act.id.startsWith('spec:')) {
      const s = decodeSpec(h.act.id.slice(5));
      if (s) wm.open(s);
      return;
    }
    runAct(h.act);
  };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') setSel((i) => Math.min(hits.length - 1, i + 1));
    else if (e.key === 'ArrowUp') setSel((i) => Math.max(0, i - 1));
    else if (e.key === 'Home' && e.ctrlKey) setSel(0);
    else if (e.key === 'End' && e.ctrlKey) setSel(hits.length - 1);
    else if (e.key === 'Enter') choose(hits[sel]);
    else return;
    e.preventDefault();
  };
  // In braces: a browser's scrollIntoView may return a promise, which an effect must not hand back to React.
  useEffect(() => {
    list.current?.querySelector(`[data-index="${sel}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [sel]);

  return (
    <Modal open title={t('search.title')} footer={null} onCancel={() => palette.close()} afterOpenChange={(o) => o && input.current?.focus()} width={640} className="fw-palette" data-testid="palette" destroyOnHidden>
      <Input
        ref={input}
        autoFocus
        value={q}
        onChange={(e) => setQ(e.target.value)}
        onKeyDown={onKey}
        placeholder={t('search.placeholder')}
        aria-label={t('search.placeholder')}
        role="combobox"
        aria-expanded={hits.length > 0}
        aria-controls="fw-palette-list"
        aria-activedescendant={hits[sel] ? `fw-pal-${sel}` : undefined}
        aria-autocomplete="list"
        data-testid="palette-input"
      />
      <p className="fw-note fw-palette-hint">{q.trim() ? t('search.count', { n: hits.length }) : t('search.empty-hint')}</p>
      <ul id="fw-palette-list" ref={list} role="listbox" aria-label={t('search.results')} className="fw-palette-list" data-testid="palette-list">
        {hits.map((h, i) => (
          <li
            key={h.key}
            id={`fw-pal-${i}`}
            role="option"
            aria-selected={i === sel}
            data-index={i}
            data-key={h.key}
            className={`fw-palette-item${i === sel ? ' fw-palette-sel' : ''}`}
            onMouseMove={() => setSel(i)}
            onClick={() => choose(h)}
          >
            <span className="fw-palette-kind">
              {hitIcon(h)} {t(KIND_WORD[h.kind])}
            </span>
            <span className="fw-palette-title">
              <Text value={h.title} />
            </span>
            <span className="fw-palette-detail">
              <Text value={h.act.t === 'address' ? t(ADDR_WORD[h.act.how]) : h.detail} />
            </span>
          </li>
        ))}
      </ul>
    </Modal>
  );
}

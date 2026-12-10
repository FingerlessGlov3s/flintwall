import { useMemo, useState, type ReactNode } from 'react';
import { Empty, Input, Menu, type MenuProps } from 'antd';
import { DownOutlined, PushpinFilled } from '@ant-design/icons';
import { useSchema } from '../api/stores';
import { useSession } from '../api/session';
import { search, type MenuNode } from '../schema/tree';
import { allOf, composeMenu, toolObjects } from '../schema/menu';
import { titleOf, wm, type WinKind } from '../wm/store';
import { decodeSpec, pin, setMenuOpen, useFavs } from './favs';
import { GroupIcon, WinIcon } from './icons';
import { openCtx } from '../ctx/registry';
import { t, type Key } from '../i18n';
import { listNames } from './recentNames';
import { openFirewall, openLog, openObject } from '../windows/open';
import { canCapture } from '../special/hooks';
import { openCapture, openDashboard, openNetmap, openTerminal } from '../special/open';
import { openAliasLookup, openHistory, openMatrix, openRules, openSimulator } from '../special/open-a';

type Item = Required<MenuProps>['items'][number];

export function items(nodes: MenuNode[]): Item[] {
  return nodes.map((n): Item => {
    const leaf = (label: string) => <span data-path={n.path}>{label}</span>;
    // A heading of the menu's own, always open: the Firewall's parts.
    if (n.group === 'header') return { type: 'group', key: n.path, label: <span data-group={n.path}>{n.label}</span>, children: items(n.children) };
    // Each entry has its window's icon, the one its title bar and taskbar entry show (A-4550).
    // A group the menu makes for itself has its own icon, so every top-level entry has one.
    const icon = n.group ? <GroupIcon id={n.path.replace(/^grp:/, '')} /> : <WinIcon kind="list" path={n.path} />;
    if (!n.children.length) return { key: `open:${n.path}`, label: leaf(n.label), title: n.path, icon };
    const kids = items(n.children);
    // A path that is an object and a branch opens from its first entry, named for what it lists (Interfaces: All interfaces).
    if (n.object) kids.unshift({ key: `open:${n.path}`, label: leaf(allOf(n.object.title)), title: n.path, icon });
    return { key: n.path, label: <span data-branch={n.path}>{n.label}</span>, title: n.group ? undefined : n.path, children: kids, icon };
  });
}

// The menu's own groups, each with a heading that says what it holds (A-4485). A group's closed state is kept with
// the user in menu-state, beside the tree's expanded paths, as an entry the tree can never have: "~closed:<group>".
type Group = 'pinned' | 'recent' | 'tools' | 'settings';
const CLOSED = (g: Group) => `~closed:${g}`;

function MenuGroup({ id, title, hint, count, children }: { id: Group; title: Key; hint: Key; count?: number; children: ReactNode }) {
  const favs = useFavs();
  const open = !favs.menuOpen.includes(CLOSED(id));
  const toggle = () => setMenuOpen(open ? [...favs.menuOpen, CLOSED(id)] : favs.menuOpen.filter((k) => k !== CLOSED(id)));
  const bodyId = `fw-menu-g-${id}`;
  return (
    <section className="fw-menu-group" data-testid={`menu-group-${id}`} data-open={open ? '1' : '0'} aria-labelledby={`${bodyId}-h`}>
      <button type="button" id={`${bodyId}-h`} className="fw-menu-ghead" aria-expanded={open} aria-controls={bodyId} onClick={toggle} title={t(hint)} data-testid={`menu-group-${id}-head`}>
        <span className="fw-menu-gchev" aria-hidden="true">
          <DownOutlined />
        </span>
        <span>{t(title)}</span>
        {count !== undefined && <span className="fw-menu-gcount">{count}</span>}
      </button>
      {open && (
        <div id={bodyId}>
          <p className="fw-menu-ghint">{t(hint)}</p>
          {children}
        </div>
      )}
    </section>
  );
}

/** One entry of a group: the window's icon and its name. */
function Entry({ kind, path, name, hint, onClick, testid, extra, ...rest }: { kind: WinKind; path?: string; name: string; hint?: string; onClick: () => void; testid: string; extra?: ReactNode; [k: string]: unknown }) {
  return (
    <button type="button" className="fw-menu-item" onClick={onClick} data-testid={testid} title={hint ? `${name}: ${hint}` : name} {...rest}>
      <WinIcon kind={kind} path={path} />
      <span className="fw-menu-item-name">{name}</span>
      {extra}
    </button>
  );
}

/** The pinned windows, then the recent ones not pinned (06-webui.md, Left menu). */
function Places({ onOpened }: { onOpened: () => void }) {
  const f = useFavs();
  const favs = f.favourites.map((e) => ({ e, s: decodeSpec(e) })).filter((x) => x.s);
  const pinned = new Set(f.favourites);
  const recent = f.recent
    .filter((e) => !pinned.has(e))
    .map((e) => ({ e, s: decodeSpec(e) }))
    .filter((x) => x.s)
    .slice(0, 6);
  const nameOf = new Map<string, string>();
  for (const list of [favs, recent]) listNames(list.map((x) => x.s!)).forEach((n, i) => nameOf.set(`${list === favs ? 'fav' : 'recent'}:${list[i].e}`, n));
  const entry = (x: { e: string; s: ReturnType<typeof decodeSpec> }, group: 'fav' | 'recent') => (
    <li key={`${group}:${x.e}`} onContextMenu={(e) => group === 'fav' && openCtx(e, [], {}, [{ key: 'unpin', label: t('fav.unpin'), onClick: () => void pin(x.s!) }])}>
      <Entry kind={x.s!.kind} path={x.s!.path} name={nameOf.get(`${group}:${x.e}`) ?? titleOf(x.s!)} onClick={() => (wm.open(x.s!), onOpened())} testid={group === 'fav' ? 'menu-fav' : 'menu-recent'} data-spec={x.e} extra={group === 'fav' ? <PushpinFilled className="fw-place-pin" aria-label={t('fav.pinned')} /> : undefined} />
    </li>
  );
  return (
    <>
      {favs.length > 0 && (
        <MenuGroup id="pinned" title="menu.favourites" hint="menu.favourites.hint" count={favs.length}>
          <ul className="fw-place-list">{favs.map((x) => entry(x, 'fav'))}</ul>
        </MenuGroup>
      )}
      {recent.length > 0 && (
        <MenuGroup id="recent" title="menu.recent" hint="menu.recent.hint" count={recent.length}>
          <ul className="fw-place-list">{recent.map((x) => entry(x, 'recent'))}</ul>
        </MenuGroup>
      )}
    </>
  );
}

/** What a tool's entry says on a hover: what the window shows, so Log, Firewall and Commit history are told apart (A-4669). */
const TOOL_HINT: Record<string, Key> = { log: 'menu.hint.log', firewall: 'menu.hint.firewall', history: 'menu.hint.history' };

/** The tools: windows that watch, explain or test, rather than one setting; each shown only when the box has what it reads. */
function Tools({ onOpened }: { onOpened: () => void }) {
  const { byPath } = useSchema();
  const perms = useSession().self?.permissions;
  const has = (path: string, action?: string) => !!byPath.get(path) && (!action || !!byPath.get(path)?.actions?.some((a) => a.name === action));
  const tools = toolObjects([...byPath.values()]).sort((a, b) => (a.path === '/tool/capture' ? 'tcpdump' : a.title).localeCompare(b.path === '/tool/capture' ? 'tcpdump' : b.title));
  const go = (open: () => unknown) => () => (open(), onOpened());
  const groups: { sub: Key; items: [string, WinKind, Key | { text: string }, () => unknown, boolean, string?][] }[] = [
    {
      sub: 'menu.tools.watch',
      items: [
        // Log is the first, then the Firewall window: the special windows the tree has no row for.
        ['log', 'log', 'menu.log', () => openLog(), has('/log')],
        ['firewall', 'firewall', 'menu.firewall.activity', () => openFirewall(), has('/firewall/connection') || has('/firewall/connection-log')],
        ['dashboard', 'dashboard', 'menu.dashboard', openDashboard, true],
        ['netmap', 'netmap', 'menu.netmap', openNetmap, has('/interface')],
      ],
    },
    {
      sub: 'menu.tools.firewall',
      items: [
        ['rules', 'rules', 'menu.rules', () => openRules(), has('/firewall/rule') && has('/firewall/policy', 'matrix')],
        ['matrix', 'matrix', 'menu.matrix', openMatrix, has('/firewall/policy', 'matrix')],
        ['simulator', 'simulator', 'menu.simulator', () => openSimulator(), has('/firewall/simulate', 'evaluate')],
        ['aliases', 'aliases', 'menu.aliases', () => openAliasLookup(), has('/firewall/alias-list', 'lookup')],
      ],
    },
    {
      // Every /tool object the box has, the schema's own tree: ping, traceroute, live traffic, lookups and the rest. The
      // packet capture is the same family (path /tool/capture); its entry opens the tcpdump window, not the generic one.
      sub: 'menu.tools.network',
      items: tools.map((o): [string, WinKind, Key | { text: string }, () => unknown, boolean, string?] => {
        const seg = o.path.slice('/tool/'.length);
        if (o.path === '/tool/capture') return ['capture', 'capture', 'menu.capture', () => openCapture(), canCapture(perms)];
        return [`tool-${seg}`, 'list', { text: o.title }, () => openObject(o), o.path !== '/tool/traffic' || canCapture(perms), o.path];
      }),
    },
    {
      sub: 'menu.tools.diagnose',
      items: [
        ['terminal', 'terminal', 'menu.terminal', openTerminal, true],
        ['history', 'history', 'menu.history', openHistory, true],
      ],
    },
  ];
  return (
    <MenuGroup id="tools" title="menu.tools" hint="menu.tools.hint">
      {groups.map((g) => {
        const shown = g.items.filter((x) => x[4]);
        if (!shown.length) return null;
        return (
          <div key={g.sub} role="group" aria-label={t(g.sub)}>
            <div className="fw-menu-sub">{t(g.sub)}</div>
            {shown.map(([id, kind, label, open, , path]) => (
              <Entry key={id} kind={kind} path={path} name={typeof label === 'string' ? t(label) : label.text} hint={TOOL_HINT[id] ? t(TOOL_HINT[id]) : undefined} onClick={go(open)} testid={`menu-${id}`} />
            ))}
          </div>
        );
      })}
    </MenuGroup>
  );
}

// The left menu: a search box that finds any setting, then the user's pinned and recent windows, the tools, and the
// settings as the CLI's path tree, made from /rest/schema (06-webui.md, Left menu). Each group has a heading that
// says what it is, and can be closed; what is closed or expanded is kept for the user in ui-state, between sessions.
export function LeftMenu({ onOpened }: { onOpened: () => void }) {
  const { doc, byPath, error } = useSchema();
  const favs = useFavs();
  const [q, setQ] = useState('');
  const tree = useMemo(() => (doc ? items(composeMenu(doc.objects)) : []), [doc]);
  const hits = useMemo(() => (doc ? search(doc.objects, q) : []), [doc, q]);
  // The tree's own expanded paths: the groups' closed marks are not the tree's.
  const open = favs.menuOpen.filter((k) => !k.startsWith('~'));
  const marks = favs.menuOpen.filter((k) => k.startsWith('~'));
  const onOpen = (keys: string[]) => setMenuOpen([...marks, ...keys]);
  const onClick: MenuProps['onClick'] = ({ key }) => {
    const o = byPath.get(String(key).replace(/^open:/, ''));
    if (o) {
      openObject(o);
      onOpened();
    }
  };

  return (
    <nav id="fw-left-menu" className={`fw-menu${favs.menuShown ? '' : ' fw-menu-hidden'}`} aria-label={t('menu.label')} data-testid="left-menu" data-shown={favs.menuShown ? '1' : '0'}>
      <div className="fw-menu-search">
        <Input.Search allowClear placeholder={t('menu.search')} aria-label={t('menu.search')} value={q} onChange={(e) => setQ(e.target.value)} data-testid="menu-search" />
      </div>
      {error && <div className="fw-menu-error" role="alert">{t('menu.schema-failed', { error })}</div>}
      <div className="fw-menu-scroll">
        {q.trim() ? (
          hits.length ? (
            <ul className="fw-hits" data-testid="menu-hits">
              {hits.map((h) => (
                <li key={h.object.path}>
                  <button type="button" className="fw-hit" onClick={() => (openObject(h.object), onOpened())} title={h.object.help}>
                    <span className="fw-hit-title">
                      <WinIcon kind="list" path={h.object.path} /> {h.object.title}
                    </span>
                    <span className="fw-hit-path">{h.object.path}</span>
                    {h.fields.length > 0 && <span className="fw-hit-fields">{h.fields.join(', ')}</span>}
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('menu.nothing')} />
          )
        ) : (
          <>
            <Places onOpened={onOpened} />
            <Tools onOpened={onOpened} />
            <MenuGroup id="settings" title="menu.settings" hint="menu.settings.hint">
              <Menu mode="inline" inlineIndent={10} selectable={false} items={tree} openKeys={open} onOpenChange={onOpen} onClick={onClick} data-testid="menu-tree" />
            </MenuGroup>
          </>
        )}
      </div>
    </nav>
  );
}

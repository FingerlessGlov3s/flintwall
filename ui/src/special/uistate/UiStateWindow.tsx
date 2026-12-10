import { useEffect, useState, useSyncExternalStore, type ReactNode } from 'react';
import { Alert, Button, Modal, Switch } from 'antd';
import { CloseOutlined } from '@ant-design/icons';
import { get, patch } from '../../api/client';
import { columnsStore, optionsStore, resetViewOptions, saveColumnsSoon, setOption, useSchema } from '../../api/stores';
import { isViewOption, LIST_ROWS_OPTION, listRowsPref, WINDOW_SIZE_OPTION, windowSizePref } from '../../wm/viewopts';
import { rowLabel, sizeLabel } from '../prefs/model';
import { en as enStrings } from '../../strings/en';
import { decodeSpec, favStore, setFavourites, setMenuOpen, setMenuShown, setRecent } from '../../shell/favs';
import { WinIcon } from '../../shell/icons';
import { putSavedSearch, useSavedSearches } from '../../fw/stores';
import { parseLayout } from '../dash/layout';
import { kindSpec, type KindProps } from '../../wm/kinds';
import { titleOf, useWindows, wm } from '../../wm/store';
import { t, type Key } from '../../i18n';
import { Text } from '../../text/Text';
import { columnName, columnRows, menuParts, optionRows, pathName, RESET_ALL, sizeRows } from './model';

// The web UI settings window (A-4670): what /system/user/ui-state holds, by name, in sections, each with the change
// it allows. Every change goes through the same ui-state write the interface makes as it works (no candidate, no
// audit), through the stores that hold it in the page, so the page and the box agree at once. Its keys and encodings
// are never shown; the object's own generated window is not what its menu entry opens.

// The Preferences window's choices, in words: never the entry's name.
const PREF_LABEL: Record<string, { key: Key; word: (v: string) => string }> = {
  [WINDOW_SIZE_OPTION]: { key: 'uis.pref.size', word: (v) => sizeLabel(windowSizePref([`${WINDOW_SIZE_OPTION}=${v}`])) },
  [LIST_ROWS_OPTION]: { key: 'uis.pref.rows', word: (v) => rowLabel(listRowsPref([`${LIST_ROWS_OPTION}=${v}`])) },
};

const OPTION_LABEL: Record<string, Key> = { 'rules.implicit': 'rules.implicit.show' };

function Section({ title, about, actions, children, testid }: { title: string; about: string; actions?: ReactNode; children: ReactNode; testid: string }) {
  return (
    <section className="fw-card" data-testid={testid}>
      <header className="fw-card-head">
        <h3>{title}</h3>
        {actions && <span className="fw-uis-actions">{actions}</span>}
      </header>
      <div className="fw-card-body">
        <p className="fw-note">{about}</p>
        {children}
      </div>
    </section>
  );
}

const Empty = ({ text }: { text: string }) => <p className="fw-empty" data-testid="uis-empty">{text}</p>;

function RemoveButton({ label, onClick, testid }: { label: string; onClick: () => void; testid: string }) {
  return <Button size="small" type="text" icon={<CloseOutlined />} aria-label={label} title={label} onClick={onClick} data-testid={testid} />;
}

export function UiStateWindow({ winId }: KindProps) {
  const { byPath } = useSchema();
  const favs = useSyncExternalStore(favStore.subscribe, favStore.get);
  const cols = useSyncExternalStore(columnsStore.subscribe, columnsStore.get);
  const opts = useSyncExternalStore(optionsStore.subscribe, optionsStore.get);
  const viewRows = optionRows(opts.entries).filter((o) => isViewOption(o.name));
  const searches = useSavedSearches();
  const wins = useWindows();
  const [, bump] = useState(0);
  const [dash, setDash] = useState<string | null>(null);
  const [err, setErr] = useState('');
  const [confirm, setConfirm] = useState(false);
  useEffect(() => {
    get<{ dashboard?: string }>('/rest/system/user/ui-state', { background: true })
      .then((u) => setDash(u.dashboard ?? ''))
      .catch((e) => setErr(e instanceof Error ? e.message : String(e)));
  }, []);
  const sizes = sizeRows(wm.sizeEntries());
  const menu = menuParts(favs.menuOpen);
  const widgets = parseLayout(dash)?.layout.widgets ?? [];

  const write = async (body: Record<string, unknown>) => {
    try {
      await patch('/rest/system/user/ui-state', body, { background: true });
      setErr('');
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };
  const nameOf = (kind: string, path?: string) => (kind === 'list' || kind === 'object' ? pathName(path ?? '', byPath) : (kindSpec(kind)?.title({ path: path ?? '' }) ?? titleOf({ kind, path: path ?? '' })));

  const resetAll = async () => {
    setConfirm(false);
    for (const w of wm.get()) if (w.id !== winId) wm.close(w.id);
    favStore.set({ favourites: [], recent: [], menuShown: true, menuOpen: [] });
    columnsStore.set({ entries: [] });
    optionsStore.set({ entries: [] });
    wm.forgetSize();
    for (const s of searches.list) await putSavedSearch(null, s);
    setDash('');
    await write({ ...RESET_ALL });
    bump((n) => n + 1);
  };

  return (
    <div className="fw-uis" data-testid="uistate-window">
      <p className="fw-note">{t('uis.about')}</p>
      {(err || favs.error || cols.error) && <Alert type="error" showIcon title={<Text value={err || favs.error || cols.error} />} data-testid="uis-error" />}
      <div className="fw-cards">
        <Section
          title={t('uis.layout')}
          about={t('uis.layout.about')}
          testid="uis-layout"
          actions={
            <Button size="small" disabled={wins.length <= 1} onClick={() => wm.get().forEach((w) => w.id !== winId && wm.close(w.id))} data-testid="uis-clear-layout">
              {t('uis.layout.clear')}
            </Button>
          }
        >
          <ul className="fw-uis-list">
            {wins.map((w) => (
              <li key={w.id} className="fw-uis-item" data-testid="uis-window" data-kind={w.kind}>
                <WinIcon kind={w.kind} path={w.path} />
                <span className="fw-uis-item-name">
                  <Text value={titleOf(w)} />
                </span>
                <span className="fw-uis-item-meta">{t('uis.layout.geom', { w: Math.round(w.w), h: Math.round(w.h), x: Math.round(w.x), y: Math.round(w.y) })}</span>
                {w.min && <span className="fw-chip">{t('uis.layout.min')}</span>}
                {w.max && <span className="fw-chip">{t('uis.layout.max')}</span>}
              </li>
            ))}
          </ul>
        </Section>

        <Section
          title={t('uis.menu')}
          about={t('uis.menu.about')}
          testid="uis-menu"
          actions={
            <Button size="small" disabled={!menu.expanded.length && !menu.closed.length} onClick={() => setMenuOpen([])} data-testid="uis-collapse-all">
              {t('uis.menu.collapse')}
            </Button>
          }
        >
          <label className="fw-uis-item">
            <Switch size="small" checked={favs.menuShown} onChange={(v) => setMenuShown(v)} data-testid="uis-menu-shown" />
            {t('uis.menu.shown')}
          </label>
          {menu.expanded.length === 0 ? (
            <Empty text={t('uis.menu.none')} />
          ) : (
            <div className="fw-uis-chips" data-testid="uis-menu-open">
              {menu.expanded.map((p) => (
                <span key={p} className="fw-chip" title={p}>
                  {pathName(p, byPath)}
                </span>
              ))}
            </div>
          )}
          {menu.closed.length > 0 && <p className="fw-note">{t('uis.menu.closed', { groups: menu.closed.map((g) => t(`menu.${g === 'pinned' ? 'favourites' : g}` as Key)).join(', ') })}</p>}
        </Section>

        <Section title={t('uis.pinned')} about={t('uis.pinned.about')} testid="uis-pinned">
          {favs.favourites.length === 0 ? (
            <Empty text={t('uis.pinned.none')} />
          ) : (
            <ul className="fw-uis-list">
              {favs.favourites.map((e) => {
                const s = decodeSpec(e);
                return (
                  <li key={e} className="fw-uis-item" data-testid="uis-pin">
                    {s && <WinIcon kind={s.kind} path={s.path} />}
                    <span className="fw-uis-item-name">{s ? <Text value={titleOf(s)} /> : t('uis.unreadable')}</span>
                    <RemoveButton label={t('uis.pinned.remove')} onClick={() => void setFavourites(favs.favourites.filter((x) => x !== e))} testid="uis-unpin" />
                  </li>
                );
              })}
            </ul>
          )}
        </Section>

        <Section
          title={t('uis.recent')}
          about={t('uis.recent.about')}
          testid="uis-recent"
          actions={
            <Button size="small" disabled={!favs.recent.length} onClick={() => void setRecent([])} data-testid="uis-clear-recent">
              {t('uis.recent.clear')}
            </Button>
          }
        >
          {favs.recent.length === 0 ? (
            <Empty text={t('uis.recent.none')} />
          ) : (
            <ul className="fw-uis-list">
              {favs.recent.map((e) => {
                const s = decodeSpec(e);
                return (
                  <li key={e} className="fw-uis-item" data-testid="uis-recent-item">
                    {s && <WinIcon kind={s.kind} path={s.path} />}
                    <span className="fw-uis-item-name">{s ? <Text value={titleOf(s)} /> : t('uis.unreadable')}</span>
                    <RemoveButton label={t('uis.recent.remove')} onClick={() => void setRecent(favs.recent.filter((x) => x !== e))} testid="uis-recent-remove" />
                  </li>
                );
              })}
            </ul>
          )}
        </Section>

        <Section title={t('uis.columns')} about={t('uis.columns.about')} testid="uis-columns">
          {columnRows(cols.entries).length === 0 ? (
            <Empty text={t('uis.columns.none')} />
          ) : (
            <ul className="fw-uis-list">
              {columnRows(cols.entries).map((r) => (
                <li key={r.path} className="fw-uis-item" data-testid="uis-columns-row" data-path={r.path}>
                  <WinIcon kind="list" path={r.path} />
                  <span className="fw-uis-item-name">
                    <strong>{pathName(r.path, byPath)}</strong>
                    <span className="fw-uis-chips">
                      {r.cols.map((c) => (
                        <span key={c.id} className="fw-chip" title={c.width ? t('uis.columns.width', { w: c.width }) : undefined}>
                          {columnName(c.id)}
                          {c.width ? <span className="fw-note">{` ${c.width} px`}</span> : null}
                        </span>
                      ))}
                    </span>
                    {r.sort && <span className="fw-note">{t('uis.columns.sort', { col: columnName(r.sort.id), dir: t(r.sort.desc ? 'uis.columns.desc' : 'uis.columns.asc') })}</span>}
                  </span>
                  <Button size="small" onClick={() => saveColumnsSoon(cols.entries.filter((e) => !e.startsWith(`${r.path}=`)), 0)} data-testid="uis-columns-reset">
                    {t('uis.columns.reset')}
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </Section>

        <Section
          title={t('uis.sizes')}
          about={t('uis.sizes.about')}
          testid="uis-sizes"
          actions={
            <Button size="small" disabled={!sizes.length} onClick={() => (wm.forgetSize(), bump((n) => n + 1))} data-testid="uis-forget-all">
              {t('uis.sizes.forget-all')}
            </Button>
          }
        >
          {sizes.length === 0 ? (
            <Empty text={t('uis.sizes.none')} />
          ) : (
            <div className="fw-data-table">
              <table>
                <thead>
                  <tr>
                    <th scope="col">{t('uis.sizes.window')}</th>
                    <th scope="col">{t('uis.sizes.size')}</th>
                    <th scope="col">
                      <span className="fw-uis-sr">{t('uis.sizes.forget')}</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {sizes.map((r) => (
                    <tr key={r.key} data-testid="uis-size" data-key={r.key}>
                      <td>
                        <span className="fw-uis-item">
                          <WinIcon kind={r.kind} path={r.path} />
                          <span>
                            {nameOf(r.kind, r.path)}
                            {r.kind === 'list' ? <span className="fw-note">{` ${t('uis.sizes.list')}`}</span> : null}
                          </span>
                        </span>
                      </td>
                      <td className="fw-stat-num">{`${r.w} x ${r.h}`}</td>
                      <td>
                        <Button size="small" onClick={() => (wm.forgetSize(r.key), bump((n) => n + 1))} data-testid="uis-forget">
                          {t('uis.sizes.forget')}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Section>

        <Section title={t('uis.options')} about={t('uis.options.about')} testid="uis-options">
          <label className="fw-uis-item">
            <Switch size="small" checked={optionRows(opts.entries).some((o) => o.name === 'rules.implicit' && o.value === 'on')} onChange={(v) => setOption('rules.implicit', v ? 'on' : undefined)} data-testid="uis-opt-implicit" />
            {t('rules.implicit.show')}
          </label>
          {optionRows(opts.entries)
            .filter((o) => PREF_LABEL[o.name])
            .map((o) => (
              <div key={o.name} className="fw-uis-item" data-testid="uis-pref" data-option={o.name}>
                <span className="fw-uis-item-name">{t(PREF_LABEL[o.name].key, { v: PREF_LABEL[o.name].word(o.value) })}</span>
                <RemoveButton label={t('uis.pref.forget')} onClick={() => setOption(o.name, undefined)} testid="uis-pref-forget" />
              </div>
            ))}
          {optionRows(opts.entries)
            .filter((o) => !OPTION_LABEL[o.name] && !isViewOption(o.name) && !PREF_LABEL[o.name])
            .map((o) => (
              <div key={o.name} className="fw-uis-item" data-testid="uis-option">
                <span className="fw-uis-item-name">{t('uis.options.other', { value: o.value })}</span>
                <RemoveButton label={t('uis.options.forget')} onClick={() => setOption(o.name, undefined)} testid="uis-option-forget" />
              </div>
            ))}
        </Section>

        <Section
          title={t('uis.view')}
          about={t('uis.view.about')}
          testid="uis-view"
          actions={
            <Button size="small" disabled={viewRows.length === 0} onClick={() => resetViewOptions()} data-testid="uis-view-reset">
              {t('uis.view.reset')}
            </Button>
          }
        >
          {viewRows.length === 0 ? (
            <Empty text={t('uis.view.none')} />
          ) : (
            <ul className="fw-uis-list">
              {viewRows.map((o) => {
                const [, kind, key] = /^view\.([^.]+)\.(.+)$/.exec(o.name) ?? [];
                const word = (k: string) => (t(`uis.view.${k}` as Key) as string);
                let v = o.value;
                try {
                  const j: unknown = JSON.parse(o.value);
                  const known = `uis.view.value.${String(j)}` in enStrings;
                  v = typeof j === 'boolean' || known ? word(`value.${String(j)}`) : j && typeof j === 'object' ? word('value.dragged') : String(j);
                } catch {
                  /* shown as it is */
                }
                return (
                  <li key={o.name} className="fw-uis-item" data-testid="uis-view-option" data-option={o.name}>
                    <span className="fw-uis-item-name">{t('uis.view.row', { window: word(`win.${kind}`), option: word(`opt.${key}`), value: v })}</span>
                    <RemoveButton label={t('uis.view.forget')} onClick={() => setOption(o.name, undefined)} testid="uis-view-forget" />
                  </li>
                );
              })}
            </ul>
          )}
        </Section>

        <Section
          title={t('uis.dashboard')}
          about={t('uis.dashboard.about')}
          testid="uis-dashboard"
          actions={
            <Button size="small" disabled={!dash} onClick={() => (setDash(''), void write({ dashboard: '' }))} data-testid="uis-dash-reset">
              {t('uis.dashboard.reset')}
            </Button>
          }
        >
          {!dash ? (
            <Empty text={t('uis.dashboard.default')} />
          ) : (
            <div className="fw-uis-chips" data-testid="uis-dash-widgets">
              {widgets.map((w) => (
                <span key={w.id} className="fw-chip">
                  {t(`dash.w.${w.type}` as Key)}
                  {w.name ? `: ${w.name}` : ''}
                </span>
              ))}
            </div>
          )}
        </Section>

        <Section title={t('uis.searches')} about={t('uis.searches.about')} testid="uis-searches">
          {searches.list.length === 0 ? (
            <Empty text={t('uis.searches.none')} />
          ) : (
            <ul className="fw-uis-list">
              {searches.list.map((s) => (
                <li key={`${s.window}:${s.name}`} className="fw-uis-item" data-testid="uis-search">
                  <WinIcon kind={s.window} />
                  <span className="fw-uis-item-name">
                    <Text value={s.name} />
                    <span className="fw-note">{` ${t(s.window === 'log' ? 'uis.searches.log' : 'uis.searches.firewall')}`}</span>
                  </span>
                  <RemoveButton label={t('uis.searches.remove')} onClick={() => void putSavedSearch(null, s)} testid="uis-search-remove" />
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>
      <footer className="fw-uis-foot">
        <Button danger size="small" onClick={() => setConfirm(true)} data-testid="uis-reset-all">
          {t('uis.reset')}
        </Button>
      </footer>
      {confirm && (
        <Modal open title={t('uis.reset.title')} onCancel={() => setConfirm(false)} onOk={() => void resetAll()} okText={t('uis.reset.ok')} okButtonProps={{ danger: true, 'data-testid': 'uis-reset-ok' } as never} cancelText={t('uis.reset.cancel')}>
          <p>{t('uis.reset.text')}</p>
        </Modal>
      )}
    </div>
  );
}

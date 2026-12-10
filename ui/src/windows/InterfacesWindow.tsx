import { useCallback, useMemo, useState } from 'react';
import { Button, Dropdown, Select } from 'antd';
import { DownOutlined, PlusOutlined } from '@ant-design/icons';
import { useSchema } from '../api/stores';
import { IFACE, newMenu, scopeKey, scopeOf, tableScopes, typeScopes, type Scope } from '../schema/ifaces';
import type { ObjectMeta, Row } from '../schema/types';
import { ifaceOf } from '../special/net/model';
import { t } from '../i18n';
import { wm } from '../wm/store';
import { ListWindow, type ListExtras } from './ListWindow';
import { PEER_PATH, peerExtras, peerLayout } from './peers';

// The Interfaces window (the one left-menu entry for every interface): the kernel's interfaces as one list, a filter by
// type, and the tables that hang off an interface or are set up before it exists (a tunnel's peers, a bridge's ports, a
// client's sessions, the PPP clients), each a scope of the same window. New offers every type that can be created,
// grouped. A row opens its type's own window, from the list (openRowWindow). The CLI keeps its per-type paths.

const BAR_H = 34;

/** The scope a window's argument names, and the filter beside it. */
export function interfacesArg(arg: string | undefined): { scope: Scope; filter: string } {
  try {
    const j = arg ? JSON.parse(arg) : {};
    return { scope: scopeOf(typeof j.scope === 'string' ? j.scope : ''), filter: typeof j.filter === 'string' ? j.filter : '' };
  } catch {
    return { scope: { kind: 'all' }, filter: '' };
  }
}

export function InterfacesWindow({ object: o, winId, arg, width, height }: { object: ObjectMeta; winId: number; arg?: string; width: number; height: number }) {
  const { doc, byPath } = useSchema();
  const { scope, filter } = interfacesArg(arg);
  const [seen, setSeen] = useState<string[]>([]);
  const objects = doc?.objects ?? [];
  const types = useMemo(() => typeScopes(objects, seen), [objects, seen]);
  const tables = useMemo(() => tableScopes(objects), [objects]);
  const menu = useMemo(() => newMenu(objects), [objects]);

  const setScope = (s: Scope) => {
    const key = scopeKey(s);
    // A filter typed for one table is not carried to another: a new table starts unfiltered.
    const keep = s.kind === 'table' || scope.kind === 'table' ? '' : filter;
    wm.setArg(winId, key || keep ? JSON.stringify({ ...(key ? { scope: key } : {}), ...(keep ? { filter: keep } : {}) }) : '');
  };

  const onRows = useCallback((rows: Row[]) => {
    const ts = [...new Set(rows.map((r) => ifaceOf(r).type).filter(Boolean))].sort();
    setSeen((cur) => (cur.length === ts.length && cur.every((x, i) => x === ts[i]) ? cur : ts));
  }, []);

  const table = scope.kind === 'table' ? byPath.get(scope.path) : undefined;
  const target = table ?? o;
  const extras: ListExtras = useMemo(() => {
    const base: ListExtras = { scope: scopeKey(scope) || 'all', argExtra: scope.kind === 'all' ? undefined : { scope: scopeKey(scope) } };
    if (table) return table.path === PEER_PATH ? peerExtras(base, undefined, width) : base;
    return { ...base, hideReadonly: true, onRows, ...(scope.kind === 'type' ? { rowFilter: (row: Row) => ifaceOf(row).type === scope.type } : {}) };
  }, [scope.kind, scope.kind === 'type' ? scope.type : '', scope.kind === 'table' ? scope.path : '', table, onRows, table?.path === PEER_PATH ? peerLayout(width, true).columns.join(',') : '']);

  const options = [
    { value: '', label: t('ifaces.all') },
    { label: t('ifaces.group.types'), options: types.map((x) => ({ value: `type:${x.type}`, label: x.label })) },
    { label: t('ifaces.group.tables'), options: tables.map((x) => ({ value: `table:${x.path}`, label: x.label })) },
  ];
  const value = scopeKey(scope);
  // A scope the box has no object for (a table of an addon that left) reads as All.
  const known = scope.kind !== 'table' || !!table;

  return (
    <div className="fw-ifaces" data-testid="interfaces-window" data-scope={scopeKey(scope) || 'all'}>
      <div className="fw-iface-bar" style={{ height: BAR_H }}>
        <Select
          size="small"
          showSearch
          optionFilterProp="label"
          value={known ? value : ''}
          options={options}
          onChange={(v: string) => setScope(scopeOf(v))}
          className="fw-iface-type"
          aria-label={t('ifaces.type')}
          popupMatchSelectWidth={false}
          data-testid="iface-type"
        />
        <Dropdown
          trigger={['click']}
          menu={{
            items: menu.map((g) => ({
              type: 'group' as const,
              key: `g:${g.id}`,
              label: <span data-new-group={g.id}>{g.label}</span>,
              children: g.entries.map((e) => ({ key: e.path, label: <span data-new={e.path}>{e.label}</span> })),
            })),
            onClick: ({ key }) => wm.open({ kind: 'object', path: String(key) }),
          }}
        >
          <Button size="small" type="primary" icon={<PlusOutlined />} data-testid="iface-new">
            {t('ifaces.new')} <DownOutlined />
          </Button>
        </Dropdown>
      </div>
      <ListWindow key={`${target.path}${table?.path === PEER_PATH ? peerLayout(width, true).columns.join(',') : ''}`} object={target} width={width} height={Math.max(0, height - BAR_H)} winId={winId} extras={extras} />
    </div>
  );
}

export const isInterfacesWindow = (kind: string, path: string) => kind === 'list' && path === IFACE;

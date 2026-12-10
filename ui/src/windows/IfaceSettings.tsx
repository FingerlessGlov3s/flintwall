import { useEffect, useState } from 'react';
import { Alert, Button } from 'antd';
import { EditOutlined, PlusOutlined } from '@ant-design/icons';
import { useSchema } from '../api/stores';
import { t } from '../i18n';
import { editLabel, ifaceEdit, openEdit, resolveIfaceEdit, type IfaceEdit } from './ifaceedit';

// The Interfaces window's own row window (an interface's status, from the /interface view) says where the interface's
// settings are and opens them: Edit for a row its type has, Create settings for a port with none yet, and the reason
// in words where there is nothing to edit, so the window is never a dead end (A-5053).

const CLIENTS = new Set(['/interface/pppoe-client', '/interface/l2tp-client']);

/** Where this view row's settings are, a PPP link's client looked up once the row is read. */
export function useIfaceEdit(row: Record<string, unknown>, on: boolean): IfaceEdit | null {
  const { byPath } = useSchema();
  const name = typeof row.name === 'string' ? row.name : '';
  const key = `${name}|${String(row.type ?? '')}|${String(row.owner ?? '')}|${String(row['default-name'] ?? '')}`;
  const [e, setE] = useState<IfaceEdit | null>(null);
  useEffect(() => {
    if (!on || !name) return setE(null);
    const first = ifaceEdit(row, (p) => byPath.get(p));
    setE(first.kind === 'lookup' ? null : first);
    if (first.kind !== 'lookup') return;
    let stop = false;
    void resolveIfaceEdit(first).then((r) => !stop && setE(r));
    return () => {
      stop = true;
    };
  }, [on, key, byPath]); // row is read through key
  return e;
}

/** The sentence at the top of the window: where the settings are, or why there are none. */
export function IfaceSettingsNote({ e }: { e: IfaceEdit | null }) {
  if (!e || e.kind === 'lookup') return null;
  const text =
    e.kind === 'row'
      ? CLIENTS.has(e.path)
        ? t('iface.edit.client', { name: e.name, client: e.sel, path: e.path })
        : t('iface.edit.has-row', { name: e.name, path: e.path })
      : e.kind === 'create'
        ? t('iface.edit.no-row', { name: e.name, path: e.path })
        : e.why;
  return <Alert type="info" showIcon title={text} className="fw-iface-settings" data-testid="iface-settings" data-kind={e.kind} data-path={e.kind === 'none' ? '' : e.path} />;
}

/** The window's primary button: Edit or Create settings. None where there is nothing to edit. */
export function IfaceEditButton({ e }: { e: IfaceEdit | null }) {
  if (!e || (e.kind !== 'row' && e.kind !== 'create')) return null;
  return (
    <Button size="small" type="primary" icon={e.kind === 'create' ? <PlusOutlined /> : <EditOutlined />} onClick={() => openEdit(e, e.name)} data-testid="iface-edit" data-kind={e.kind} data-path={e.path}>
      {editLabel(e)}
    </Button>
  );
}

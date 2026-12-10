import { useEffect, useState } from 'react';
import { Alert, Button, Select, Space } from 'antd';
import { ApiError, get, patch, rowPath } from '../api/client';
import { candidateStore, ensureCandidate, refreshPending, schemaStore } from '../api/stores';
import { refName, useRefRows } from '../api/refs';
import { cliForSave } from '../schema/cli';
import { CopyCLI } from '../windows/CopyCLI';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { dataChanged } from '../windows/bus';
import { wm } from '../wm/store';

// "Add to alias" from any address's menu: choose an alias, and the address is added to its entries in this
// session's candidate, for review and commit like any change. Nothing is committed from here (A-4364). It is a small
// window of its own, never a dialog over the desktop (A-4854).

export function addToAlias(a: string) {
  wm.open({ kind: 'add-alias', path: '/firewall/alias-list', arg: a });
}

/**
 * Whether an address may go into an alias of a type, as the core's checks take it: an address into a host alias, a
 * prefix into a network alias, and nothing into any other type or an alias whose type is not known (fail closed,
 * A-4377). The core refuses the rest at commit (E-FW-37), so offering them only leads to a refused commit.
 */
export function aliasTakes(type: unknown, address: string): boolean {
  if (type === 'host') return !address.includes('/');
  if (type === 'network') return address.includes('/');
  return false;
}

/** The entries an alias gets: the address added once, at the end. */
export function withEntry(entries: unknown, a: string): string[] {
  const list = Array.isArray(entries) ? entries.filter((x): x is string => typeof x === 'string') : [];
  return list.includes(a) ? list : [...list, a];
}

/** Nothing now: the menu's forms are windows of their own (A-4854). Kept so the shells that draw it need no change. */
export function CtxDialogs() {
  return null;
}

/** The Add to alias window: its address is the window's argument. */
export function AddToAliasWindow({ winId, arg }: { winId: number; arg?: string }) {
  return arg ? <AddToAlias key={arg} address={arg} close={() => wm.close(winId)} /> : null;
}

function AddToAlias({ address, close }: { address: string; close: () => void }) {
  const refs = useRefRows('/firewall/alias-list');
  // The aliases' types, read with the dialog: only those that take this address are offered.
  const [types, setTypes] = useState<Map<string, unknown> | null>(null);
  useEffect(() => {
    const cid = candidateStore.get().id;
    void get<{ rows?: { name?: string; type?: unknown }[] }>('/rest/firewall/alias-list', cid ? { candidate: cid, background: true } : { background: true })
      .then((r) => setTypes(new Map((r.rows ?? []).map((x) => [String(x.name ?? ''), x.type]))))
      .catch(() => setTypes(new Map()));
  }, []);
  const aliases = { ...refs, rows: refs.rows.filter((r) => types !== null && aliasTakes(types.get(r.name), address)) };
  const [name, setName] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  // The alias's entries as they would be, read when it is chosen: what Add stages and Copy as CLI writes.
  const [after, setAfter] = useState<string[] | null>(null);
  useEffect(() => {
    setAfter(null);
    if (!name) return;
    const cid = candidateStore.get().id;
    void get<{ entries?: unknown }>(rowPath('/firewall/alias-list', name), cid ? { candidate: cid } : {})
      .then((r) => setAfter(withEntry(r.entries, address)))
      .catch(() => setAfter(null));
  }, [name, address]);
  const o = schemaStore.get().byPath.get('/firewall/alias-list');
  const run = async () => {
    if (!name) return;
    setBusy(true);
    setErr('');
    try {
      const cid = await ensureCandidate();
      const url = rowPath('/firewall/alias-list', name);
      const row = await get<{ entries?: unknown }>(url, { candidate: cid });
      await patch(url, { entries: withEntry(row.entries, address) }, { candidate: cid });
      dataChanged('/firewall/alias-list');
      void refreshPending();
      close();
    } catch (e) {
      setErr(e instanceof ApiError ? e.problems.map((p) => p.message).filter(Boolean).join('; ') || e.message : e instanceof Error ? e.message : String(e));
      if (e instanceof ApiError && e.status === 404 && candidateStore.get().id) void refreshPending();
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="fw-pane fw-ctx-form" data-testid="add-alias">
      <p>
        {t('ctx.add-alias.help')} <Text value={address} mono />
      </p>
      <Select
        size="small"
        showSearch={{ optionFilterProp: 'label' }}
        className="fw-wide"
        placeholder={t('ctx.add-alias.pick')}
        aria-label={t('ctx.add-alias.pick')}
        options={aliases.rows.map((r) => ({ value: r.name, label: r.name }))}
        value={name}
        onChange={setName}
        data-testid="add-alias-pick"
      />
      {aliases.error && <Alert type="warning" showIcon title={aliases.error} />}
      {types !== null && aliases.rows.length === 0 && <Alert type="info" showIcon title={t(address.includes('/') ? 'ctx.add-alias.none-net' : 'ctx.add-alias.none-host')} data-testid="add-alias-none" />}
      {err && <Alert type="error" showIcon title={err} data-testid="add-alias-error" />}
      <Space wrap className="fw-ctx-buttons">
        <Button size="small" type="primary" disabled={!name} loading={busy} onClick={() => void run()} data-testid="add-alias-ok">
          {t('ctx.add-alias.ok')}
        </Button>
        <Button size="small" onClick={close}>
          {t('common.cancel')}
        </Button>
        {o && <CopyCLI disabled={!name || !after} lines={() => (o && name && after ? cliForSave(o, name, { entries: after }, false, refName) : [])} />}
      </Space>
    </div>
  );
}

import { patch, post, rowPath } from '../api/client';
import { ensureCandidate, refreshPending, schemaStore } from '../api/stores';
import { session } from '../api/session';
import { t } from '../i18n';
import { parseAddr, parsePrefix } from '../ip/ip';
import { dataChanged } from '../windows/bus';
import { firewallTerm } from '../windows/Sessions';
import { openAddress, openFirewall, openLog, openRowWindow } from '../windows/open';
import { editLabel, ifaceEdit, openIfaceEdit } from '../windows/ifaceedit';
import { openAliasLookup, openRules } from '../special/open-a';
import { addRule, openZoneRules } from '../special/rules/prefill';
import { captureAddress, canCapture } from '../special/hooks';
import { openCapture, openTraffic } from '../special/open';
import { wm } from '../wm/store';
import { registerCtx, type CtxEnv, type CtxItem } from './registry';
import { addToAlias } from './dialogs';
import { registerSensorCtx } from './sensorignore';
import { registerRowActionCtx } from './rowactions';

// The items each kind of thing offers wherever it is right-clicked (06-webui.md, How it behaves): on an address,
// filter by it, exclude it, which aliases, add to alias, ping, traceroute and capture; on a rule, edit, enable or
// disable, show hits and move; on an interface, traffic, capture and log; on a log value, include, exclude and
// open. Each item is offered only when the box has what it needs (the object in the schema, the permission), so a
// menu never holds an item that can only fail (A-4364).

const has = (path: string) => schemaStore.get().byPath.has(path);
const perms = () => session.get().self?.permissions;
const may = (p: string) => !!perms()?.includes(p);

/** An address or a prefix of either family, as written; anything else (a hostname, a range) is not offered. */
export function isAddressText(v: string): boolean {
  const s = v.trim();
  return !!(parseAddr(s) || parsePrefix(s));
}

/** A tool's window (/tool/ping, /tool/traceroute) with its run filled in, for review before Run. */
export function openToolRun(path: string, args: Record<string, string>) {
  return wm.open({ kind: 'object', path, row: '', arg: JSON.stringify({ action: 'run', args }) });
}

export function registerBuiltinCtx() {
  registerRowActionCtx();
  registerSensorCtx();
  registerCtx('address', (a, env) => {
    if (!isAddressText(a.value)) return [];
    const v = a.value.trim();
    const items: CtxItem[] = [];
    if (env.include) items.push({ key: `in:${v}`, label: t('ctx.filter', { v }), onClick: () => env.include!(a) });
    if (env.exclude) items.push({ key: `out:${v}`, label: t('ctx.exclude', { v }), onClick: () => env.exclude!(a) });
    if (!v.includes('/')) items.push({ key: `open-addr:${v}`, label: t('fw.ctx.address', { addr: v }), onClick: () => openAddress(v) });
    if (has('/firewall/alias-list')) {
      items.push({ key: `which-aliases:${v}`, label: t('ctx.which', { v }), onClick: () => openAliasLookup(v) });
      items.push({ key: `add-alias:${v}`, label: t('ctx.add-alias', { v }), onClick: () => addToAlias(v) });
    }
    const bare = v.split('/')[0];
    if (!v.includes('/') && has('/tool/ping') && may('tools')) items.push({ key: `ping:${v}`, label: t('ctx.ping', { v: bare }), onClick: () => openToolRun('/tool/ping', { address: bare }) });
    if (!v.includes('/') && has('/tool/traceroute') && may('tools')) items.push({ key: `traceroute:${v}`, label: t('ctx.traceroute', { v: bare }), onClick: () => openToolRun('/tool/traceroute', { address: bare }) });
    if (has('/tool/capture') && canCapture(perms())) items.push({ key: `capture-addr:${v}`, label: t('ctx.capture', { v }), onClick: () => captureAddress(v) });
    // A free word: the address on either side of an event, in either family (an address is compared as one).
    if (has('/firewall/connection') || has('/firewall/connection-log')) items.push({ key: `fw-addr:${v}`, label: t('ctx.fw-log', { v }), onClick: () => openFirewall({ tab: 'history', query: v }) });
    return items;
  });

  registerCtx('rule', (r, env) => {
    const items: CtxItem[] = [{ key: 'edit', label: t('ctx.edit', { name: r.name }), onClick: () => wm.open({ kind: 'object', path: r.path, row: r.sel }) }];
    const o = schemaStore.get().byPath.get(r.path);
    if (o?.fields?.some((f) => f.name === 'disabled') && !o.view)
      items.push({
        key: 'toggle',
        label: r.disabled ? t('ctx.enable') : t('ctx.disable'),
        onClick: () =>
          void (async () => {
            const cid = await ensureCandidate();
            await patch(rowPath(r.path, r.sel), { disabled: r.disabled ? null : true }, { candidate: cid });
            dataChanged(r.path);
            void refreshPending();
          })(),
      });
    const term = firewallTerm(r.path, r.name);
    if (term && (has('/firewall/connection') || has('/firewall/connection-log'))) items.push({ key: 'hits', label: t('ctx.hits'), onClick: () => openFirewall({ tab: 'history', query: term }) });
    if (env.move) {
      items.push({ key: 'move-up', label: t('list.move.up'), onClick: () => env.move!(-1) });
      items.push({ key: 'move-down', label: t('list.move.down'), onClick: () => env.move!(1) });
    }
    if (r.path === '/firewall/rule' && has('/firewall/policy')) items.push({ key: 'rules-window', label: t('ctx.rules-window'), onClick: () => openRules() });
    return items;
  });

  registerCtx('interface', (i) => {
    const items: CtxItem[] = [];
    const ifo = i.path ? schemaStore.get().byPath.get(i.path) : undefined;
    if ((ifo?.status ?? []).some((s) => s.name === 'rate-history') && i.path) items.push({ key: 'traffic', label: t('traffic.open'), onClick: () => openTraffic({ path: i.path!, name: i.name, sel: i.sel }) });
    if (has('/tool/capture') && canCapture(perms())) items.push({ key: 'capture-if', label: t('ctx.capture-if', { name: i.name }), onClick: () => openCapture({ interface: i.name }) });
    if (has('/firewall/connection') || has('/firewall/connection-log')) items.push({ key: 'fw-if', label: t('ctx.fw-if'), onClick: () => openFirewall({ tab: 'history', query: firewallTerm('/interface', i.name) }) });
    if (has('/log')) items.push({ key: 'log-if', label: t('ctx.log-if'), onClick: () => openLog({ query: { object: i.name } }) });
    return items;
  });

  registerCtx('zone', (z) => {
    const items: CtxItem[] = [];
    if (has('/firewall/zone')) items.push({ key: `open-zone:${z.name}`, label: t('fw.ctx.zone', { zone: z.name }), onClick: () => wm.open({ kind: 'object', path: '/firewall/zone', row: z.name }) });
    // The zone's rules, and a rule from it filled in (A-4505).
    if (has('/firewall/rule') && has('/firewall/policy') && z.name !== 'self' && z.name !== 'any') items.push({ key: `zone-rules:${z.name}`, label: t('zone.rules'), onClick: () => openZoneRules(z.name) });
    if (has('/firewall/rule')) items.push({ key: `zone-add-rule:${z.name}`, label: t('zone.add-rule'), onClick: () => addRule(z.name) });
    if (has('/firewall/connection') || has('/firewall/connection-log')) items.push({ key: `fw-zone:${z.name}`, label: t('ctx.fw-zone', { zone: z.name }), onClick: () => openFirewall({ tab: 'history', query: firewallTerm('/firewall/zone', z.name) }) });
    return items;
  });

  registerCtx('row', (r, env) => {
    const o = schemaStore.get().byPath.get(r.path);
    if (!o) return [];
    if (r.path === '/interface') return ifaceRowItems(r.sel, r.row, env);
    return [{ key: 'open-row', label: t('ctx.open'), onClick: () => openRowWindow(r.path, r.sel, r.row) }];
  });

  registerCtx('value', (v, env) => {
    const items: CtxItem[] = [];
    if (env.include) items.push({ key: `in:${v.field}:${v.value}`, label: t('ctx.include', { field: v.field, v: v.value }), onClick: () => env.include!(v) });
    if (env.exclude) items.push({ key: `out:${v.field}:${v.value}`, label: t('ctx.exclude-value', { field: v.field, v: v.value }), onClick: () => env.exclude!(v) });
    return items;
  });
}

/**
 * A row of the Interfaces window, right-clicked (A-5053): Edit (or Create settings) where its settings are, its Status
 * window, Enable or Disable where its type's row has a disabled setting, and Copy name. The interface's own items
 * (traffic, capture, its firewall log and log) follow from the interface target.
 */
export function ifaceRowItems(sel: string, row: Record<string, unknown>, env: CtxEnv = {}): CtxItem[] {
  const byPath = schemaStore.get().byPath;
  const full = { name: sel, ...row };
  const e = ifaceEdit(full, (p) => byPath.get(p));
  const items: CtxItem[] = [];
  if (e.kind !== 'none') items.push({ key: 'iface-edit', label: editLabel(e), onClick: () => void openIfaceEdit(full, sel) });
  items.push({ key: 'iface-status', label: t('iface.edit.status'), onClick: () => wm.open({ kind: 'object', path: '/interface', row: sel }) });
  const to = e.kind === 'row' ? byPath.get(e.path) : undefined;
  if (e.kind === 'row' && to && !to.view && to.fields?.some((f) => f.name === 'disabled' && f.type.kind === 'bool')) {
    const s = (row.status && typeof row.status === 'object' ? row.status : row) as Record<string, unknown>;
    const off = s.disabled === true || s.disabled === 'yes';
    items.push({
      key: 'iface-toggle',
      label: off ? t('iface.edit.enable') : t('iface.edit.disable'),
      onClick: () =>
        void (async () => {
          const cid = await ensureCandidate();
          await patch(rowPath(e.path, e.sel), { disabled: off ? null : true }, { candidate: cid });
          dataChanged(e.path);
          dataChanged('/interface');
          void refreshPending();
        })().catch((err) => env.notify?.(false, err instanceof Error ? err.message : String(err))),
    });
  }
  // A browser gives the clipboard only to a secure page (https, or localhost): elsewhere the name is said, to copy by hand.
  const copied = () => env.notify?.(true, t('iface.edit.copied', { name: sel }));
  const refused = () => env.notify?.(false, t('iface.edit.copy-refused', { name: sel }));
  items.push({ key: 'iface-copy', label: t('iface.edit.copy-name'), onClick: () => void (navigator.clipboard ? navigator.clipboard.writeText(sel).then(copied, refused) : refused()) });
  return items;
}

/** Moves a row of an ordered list before or after another, staged in this session's candidate. */
export async function moveRow(path: string, sel: string, other: string, dir: -1 | 1) {
  const cid = await ensureCandidate();
  await post(`${rowPath(path, sel)}/move`, dir < 0 ? { before: other } : { after: other }, { candidate: cid });
  dataChanged(path);
  void refreshPending();
}

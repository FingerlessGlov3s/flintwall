import { get, rowPath } from '../api/client';
import { candidateStore, schemaStore } from '../api/stores';
import { t } from '../i18n';
import { wm } from '../wm/store';
import { madeBy } from './madeby';

// Where a row of the Interfaces window (the /interface view, every interface the kernel has) is edited (A-5053). The view
// holds no settings; each interface's are its type's own row, so a double click, Enter, the right-click Edit and the
// status window's Edit all go there, by this one rule:
//   a row a config row names (owner static)          its type's window, under the row's key (an Ethernet port's
//                                                    default-name, every other type's name)
//   a PPP client's session (pppoe-client:x, or a     the client's own window
//     ppp link a client row of that name makes)
//   a physical port, or a phone's tether, with no    its type's add form with the port's name filled in: settings
//     row yet (owner kernel, or external)            for it are made, never a dead end
//   the kernel's own loopback, a container's host    nothing to edit, said in words: why, and where its settings
//     end, a link made outside Flintwall               are when they are somewhere
// The CLI says the same in its refusal of a write at /interface (internal/cli, interfaceWriteHint).

export type IfaceEdit =
  /** The type's window of the row that configures this interface. */
  | { kind: 'row'; path: string; sel: string; name: string }
  /** No settings row yet: the type's add form, with the key filled in. */
  | { kind: 'create'; path: string; fill: Record<string, string>; name: string }
  /** A PPP link: the client of that name, under one of these paths, found by reading them. */
  | { kind: 'lookup'; paths: string[]; name: string }
  /** Nothing here has settings: why, in words. */
  | { kind: 'none'; why: string; name: string };

/** Kernel kinds whose settings are another type's: an IPv6 GRE tunnel is a GRE row, a dummy a loopback row. */
const ALIAS: Record<string, string> = { ip6gre: 'gre', dummy: 'loopback' };
/** Types whose kernel interfaces no row names yet may be given one by name: a port, and a phone's tether. */
const CREATABLE: Record<string, string> = { ethernet: 'default-name', 'usb-tether': 'name' };
/** The PPP clients, whose sessions are ppp links named as the client row is. */
const PPP_CLIENTS = ['/interface/pppoe-client', '/interface/l2tp-client'];

const str = (v: unknown) => (typeof v === 'string' ? v : '');

/** A row of the /interface view's own values, at the top or under status. */
function viewValues(row: Record<string, unknown>): Record<string, unknown> {
  return (row.status && typeof row.status === 'object' ? { ...row, ...(row.status as Record<string, unknown>) } : row) as Record<string, unknown>;
}

/** The rule above, for one row of /interface, given which paths the box's schema has. */
export function ifaceEdit(row: Record<string, unknown>, objectAt: (p: string) => { key?: string } | undefined): IfaceEdit {
  const has = (p: string) => !!objectAt(p);
  const v = viewValues(row);
  const name = str(v.name);
  const type = ALIAS[str(v.type)] ?? str(v.type);
  const owner = str(v.owner);
  const path = `/interface/${type}`;
  // A PPP client's session: the client's window.
  const m = /^(pppoe-client|l2tp-client):(.+)$/.exec(owner);
  if (m && has(`/interface/${m[1]}`)) return { kind: 'row', path: `/interface/${m[1]}`, sel: m[2], name };
  if (owner.startsWith('container/')) return { kind: 'none', name, why: t('iface.edit.container', { name, container: owner.slice('container/'.length) }) };
  if (type === 'ppp') {
    const paths = PPP_CLIENTS.filter(has);
    return paths.length ? { kind: 'lookup', paths, name } : { kind: 'none', name, why: t('iface.edit.ppp-none', { name }) };
  }
  if (type === 'loopback' && owner !== 'static') return { kind: 'none', name, why: t('iface.edit.lo', { name }) };
  if (!type || !has(path)) return { kind: 'none', name, why: type ? t('iface.edit.no-type', { name, type }) : t('iface.edit.no-type-unknown', { name }) };
  // A port's row is keyed by the name it was first seen with, which a renamed port no longer has.
  const key = objectAt(path)?.key ?? 'name';
  const sel = key === 'default-name' ? str(v['default-name']) || name : name;
  if (owner === 'static' || owner === '') return { kind: 'row', path, sel, name };
  if (CREATABLE[type] && (owner === 'kernel' || owner === 'external')) return { kind: 'create', path, fill: { [CREATABLE[type]]: sel }, name };
  if (owner === 'kernel') return { kind: 'none', name, why: t('iface.edit.kernel', { name }) };
  if (owner === 'external') return { kind: 'none', name, why: t('iface.edit.external', { name }) };
  // Another part of the box made it (an addon, a subsystem): its settings are that owner's.
  return { kind: 'none', name, why: t('iface.edit.owned', { name, owner: madeBy(owner) }) };
}

/** Whether the row of path under key sel is there, read from the candidate when there is one. */
function rowThere(path: string, sel: string): Promise<boolean> {
  const cid = candidateStore.get().id;
  return get(rowPath(path, sel), { background: true, ...(cid ? { candidate: cid } : {}) })
    .then(() => true)
    .catch(() => false);
}

/**
 * A lookup resolved: the client row the ppp link is named after, read from the candidate when there is one. A create
 * whose key a row already has is that row (A-5482): the view can call a port the kernel's while its row is there (a
 * row the candidate added, or a box whose row the view did not count), and the add form would stage a second row the
 * commit refuses.
 */
export async function resolveIfaceEdit(e: IfaceEdit): Promise<IfaceEdit> {
  if (e.kind === 'create') {
    const sel = Object.values(e.fill)[0] ?? '';
    return sel && (await rowThere(e.path, sel)) ? { kind: 'row', path: e.path, sel, name: e.name } : e;
  }
  if (e.kind !== 'lookup') return e;
  const cid = candidateStore.get().id;
  for (const p of e.paths) {
    const ok = await get(rowPath(p, e.name), { background: true, ...(cid ? { candidate: cid } : {}) })
      .then(() => true)
      .catch(() => false);
    if (ok) return { kind: 'row', path: p, sel: e.name, name: e.name };
  }
  return { kind: 'none', name: e.name, why: t('iface.edit.ppp-none', { name: e.name }) };
}

/** The button's or menu item's words for an edit: Edit, Create settings, or none. */
export function editLabel(e: IfaceEdit): string {
  return e.kind === 'create' ? t('iface.edit.create') : t('iface.edit.edit');
}

/** Opens what a resolved edit names. Nothing to edit: the view's own window, which says why (never nothing at all). */
export function openEdit(e: IfaceEdit, sel: string) {
  if (e.kind === 'row') wm.open({ kind: 'object', path: e.path, row: e.sel });
  else if (e.kind === 'create') wm.open({ kind: 'object', path: e.path, arg: JSON.stringify({ ...e.fill, [FROM_IFACE]: e.name }) });
  else wm.open({ kind: 'object', path: '/interface', row: sel });
}

/**
 * Opens where a row of /interface is edited: the type's window of the row at once; its add form filled in once it is
 * known no row has that key (else that row); a PPP link once its client is found. Returns the edit (a promise of it
 * when it is looked up).
 */
export function openIfaceEdit(row: Record<string, unknown>, sel: string): IfaceEdit | Promise<IfaceEdit> {
  const e = ifaceEdit(row, (p) => schemaStore.get().byPath.get(p));
  if (e.kind !== 'lookup' && e.kind !== 'create') {
    openEdit(e, sel);
    return e;
  }
  return resolveIfaceEdit(e).then((r) => (openEdit(r, sel), r));
}

/** The mark an add form filled in from the Interfaces window carries, so it says why it is a new row. */
export const FROM_IFACE = '@from-interface';

/** The interface an add form was filled in for, from the Interfaces window: its name, or empty. */
export function fromIface(fill: string | undefined): string {
  if (!fill) return '';
  try {
    const j = JSON.parse(fill) as Record<string, unknown>;
    return str(j[FROM_IFACE]);
  } catch {
    return '';
  }
}

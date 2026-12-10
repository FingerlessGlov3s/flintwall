import type { ObjectMeta } from '../schema/types';
import { wm } from '../wm/store';
import { schemaStore } from '../api/stores';
import { tableScopes } from '../schema/ifaces';
import { openIfaceEdit } from './ifaceedit';
import { openUiSettings, UI_STATE_PATH } from '../special/register-d1';

/** The Firewall window's tab that shows each of its views. */
const FIREWALL_TAB: Record<string, string> = { '/firewall/connection': 'conn', '/firewall/connection-log': 'history', '/firewall/history': 'history' };

/**
 * Opens what a menu entry or a search hit names: a collection's list, or a singleton's one row. The log and the
 * firewall's live table and history open as their special windows, and the firewall's rules by zone (06-webui.md,
 * Special windows).
 */
export function openObject(o: ObjectMeta) {
  if (o.path === '/log') return openLog();
  // What the web UI keeps for the user opens as its own settings window, by name, never as its raw form (A-4670).
  if (o.path === UI_STATE_PATH) return void openUiSettings();
  // The firewall's rules open by from zone, the table one click away in that window (A-4504).
  if (o.path === '/firewall/rule' && schemaStore.get().byPath.get('/firewall/policy')?.actions?.some((a) => a.name === 'matrix')) return void wm.open({ kind: 'rules', path: '/firewall/rule', arg: '{}' });
  if (FIREWALL_TAB[o.path]) return openFirewall({ tab: FIREWALL_TAB[o.path] });
  // A table of the interfaces (a tunnel's peers, a bridge's ports, a client's sessions, the PPP clients) is a scope of the
  // Interfaces window, where its type filter holds it beside the interfaces.
  if (tableScopes([...schemaStore.get().byPath.values()]).some((x) => x.path === o.path) && schemaStore.get().byPath.has('/interface')) return wm.open({ kind: 'list', path: '/interface', arg: JSON.stringify({ scope: `table:${o.path}` }) });
  if (o.kind === 'singleton') wm.open({ kind: 'object', path: o.path, row: '' });
  else wm.open({ kind: 'list', path: o.path });
}

/** The Firewall window, on a tab and filtered: what a rule's hits, a zone pair, an interface or an address open. */
export function openFirewall(state: { tab?: string; query?: string; range?: string } = {}) {
  return wm.open({ kind: 'firewall', path: '/firewall', arg: JSON.stringify(state) });
}

export function openLog(state: { query?: Record<string, string> } = {}) {
  return wm.open({ kind: 'log', path: '/log', arg: JSON.stringify(state) });
}

/** An address's details window: one a address, brought forward when it is open already. */
export function openAddress(addr: string) {
  return wm.open({ kind: 'address', path: '/firewall/alias-list', row: addr });
}

/**
 * Opens one row of a list. A row of the all-interfaces view opens where its settings are (ifaceedit.ts, A-5053): its
 * type's own window (the wireguard tunnel's, the VLAN's and so on, with its General and Status tabs) under the row's own
 * key; a port with no settings row yet, its type's add form filled in; a PPP session, its client's window; and only an
 * interface with nothing to edit (the kernel's loopback, a container's host end) the view's own window, which says why.
 */
export function openRowWindow(path: string, sel: string, row: Record<string, unknown>) {
  if (path === '/interface') return void openIfaceEdit({ name: sel, ...row }, sel);
  return wm.open({ kind: 'object', path, row: sel });
}

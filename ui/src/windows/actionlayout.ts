import type { ActionMeta } from '../schema/types';
import { t } from '../i18n';

// How an object's actions are laid out (A-5250): one primary action as a button, the others in a More menu, the ones
// that disrupt or destroy last after a divider. Pure, so the window, the list's menu, the reach check and the tests
// read the same layout.

const ACRONYMS = new Set(['dns', 'ntp', 'csr', 'tpm', 'usb', 'esp', 'mtu', 'mac', 'fdb', 'lsdb', 'bfd', 'mrt', 'totp', 'ula', 'ssh', 'bgp', 'ospf', 'ip', 'api', 'smart', 'ha', 'rtc', 'usm', 'ndp']);

/** An action's plain name: the schema's title, or its name in words ("reset-counters" is "Reset counters"). */
export function plainName(a: Pick<ActionMeta, 'name' | 'title'>): string {
  if (a.title) return a.title;
  const words = a.name.split('-').filter(Boolean).map((w) => (ACRONYMS.has(w) ? w.toUpperCase() : w));
  const s = words.join(' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Whether an action is asked about first and kept apart: the schema says it disrupts or destroys. */
export const isDestructive = (a: Pick<ActionMeta, 'impact'>) => !!a.impact;

export interface ActionLayout {
  /** The one action shown as a button, if there is a safe obvious one (or the only action there is). */
  primary?: ActionMeta;
  /** The actions of the More menu that neither disrupt nor destroy, in the schema's order. */
  safe: ActionMeta[];
  /** The ones that do, last. */
  danger: ActionMeta[];
}

export function layoutActions(list: ActionMeta[]): ActionLayout {
  const safe = list.filter((a) => !isDestructive(a));
  const primary = safe.find((a) => a.primary) ?? safe[0];
  return { primary, safe: safe.filter((a) => a !== primary), danger: list.filter(isDestructive) };
}

/** A whole menu's order: the primary first, the other safe ones, then the ones that disrupt or destroy. */
export function orderedActions(list: ActionMeta[]): ActionMeta[] {
  const l = layoutActions(list);
  return [...(l.primary ? [l.primary] : []), ...l.safe, ...l.danger];
}

/** What the strip draws, in order: a button (the primary, or the only action), then a menu of the rest, if any. */
export function stripOf(list: ActionMeta[]): { button?: ActionMeta; menu: ActionMeta[]; dividerAt: number } {
  if (list.length === 1) return { button: list[0], menu: [], dividerAt: -1 };
  const l = layoutActions(list);
  const menu = [...l.safe, ...l.danger];
  return { button: l.primary, menu, dividerAt: l.safe.length > 0 && l.danger.length > 0 ? l.safe.length : -1 };
}

/** Why a session cannot run an action, or undefined when it can (the core still checks). Permissions unknown means allowed. */
export function blockedReason(a: ActionMeta, perms: string[] | undefined): string | undefined {
  if (!perms || a['own-row']) return undefined;
  const need = a.needs || 'commit';
  if (need === 'read' || need === 'write') return undefined;
  if (perms.includes(need)) return undefined;
  return t('action.blocked', { perm: need });
}

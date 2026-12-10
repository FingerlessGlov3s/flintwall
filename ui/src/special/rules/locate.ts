import { wm } from '../../wm/store';
import { loadRules } from './data';
import { IMPLICIT_WORDS, pairKey } from './rules';

// Showing and editing the rule an event, an address, a connection or the simulator names (06-webui.md, Special
// windows: Firewall rules). The name is what the log and the history keep of a rule; it is looked up in the rules
// as they are now, so a rule renamed or deleted since is said to be gone rather than opened wrongly.

export type RuleHit =
  | { kind: 'rule'; id: string; name: string }
  | { kind: 'default' }
  | { kind: 'implicit' }
  | { kind: 'gone' };

/** Whether a name is one of the default actions the log writes ("default-drop"), when no rule of the name exists. */
export const looksDefault = (name: string) => name.startsWith('default');

/** What a name is now: a rule of the rules list, a pair's default action, an implicit row, or nothing any more. */
export async function findRule(name: string): Promise<RuleHit> {
  if (!name) return { kind: 'gone' };
  try {
    const rows = await loadRules();
    const hit = rows.find((r) => r.name === name) ?? rows.find((r) => r.id === name);
    if (hit) return { kind: 'rule', id: hit.id, name: String(hit.name ?? hit.id) };
  } catch {
    /* the rules are not readable here: only the words below can be said */
  }
  if (IMPLICIT_WORDS.includes(name.replace(/^implicit:/, ''))) return { kind: 'implicit' };
  if (looksDefault(name)) return { kind: 'default' };
  return { kind: 'gone' };
}

/** The Firewall rules window by zone, the rule's pair open, the row scrolled to and marked for a few seconds. */
export function openRuleShown(hit: RuleHit, from?: string, to?: string): void {
  if (hit.kind === 'gone') return;
  const fpair = from && to ? pairKey(from, to) : undefined;
  const focus = hit.kind === 'rule' ? hit.id : hit.kind === 'default' ? 'default' : undefined;
  wm.open({ kind: 'rules', path: '/firewall/rule', arg: JSON.stringify({ ...(focus ? { focus } : {}), ...(fpair ? { fpair } : {}) }) });
}

/** The rule's own object window. */
export function openRuleEdit(hit: RuleHit): void {
  if (hit.kind === 'rule') wm.open({ kind: 'object', path: '/firewall/rule', row: hit.id });
}

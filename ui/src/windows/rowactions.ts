import { post } from '../api/client';
import { session } from '../api/session';
import type { ActionMeta, ObjectMeta, Row } from '../schema/types';
import type { Key } from '../i18n';
import { dataChanged } from './bus';

// Actions a list offers on its rows directly (A-5460): a toolbar button and a right-click item that run an action the
// object declares, with the action's selector argument filled from the row, so nothing is typed. Only for an action
// that is safe to repeat and asks for nothing else (acknowledging an alarm), so none of them asks first; an action
// that disrupts or destroys stays behind the Actions menu and its confirmation. Pure, so the window, the menu and the
// tests read the same table.

export interface RowAction {
  /** The schema's action name. */
  action: string;
  /** The argument that names the row: filled from the row, never asked for. */
  arg: string;
  /** Whether it applies to a row in this state. */
  applies: (row: Row) => boolean;
  label: Key;
  /** The label for several rows, with {n}. */
  labelMany: Key;
  testid: string;
}

const acked = (r: Row) => r.acknowledged === true || r.acknowledged === 'yes';

const TABLE: Record<string, RowAction[]> = {
  '/system/health': [
    { action: 'acknowledge', arg: 'id', applies: (r) => !acked(r), label: 'row.ack', labelMany: 'row.ack.many', testid: 'row-ack' },
    { action: 'unacknowledge', arg: 'id', applies: (r) => acked(r), label: 'row.unack', labelMany: 'row.unack.many', testid: 'row-unack' },
  ],
};

/** The row actions an object offers this session: the schema declares the action, and the user may write the object. */
export function rowActionsFor(o: Pick<ObjectMeta, 'path' | 'actions'>, access: Record<string, string> | undefined = session.get().self?.access): RowAction[] {
  if (access?.[o.path] !== 'write') return [];
  const declared = new Set((o.actions ?? []).map((a: ActionMeta) => a.name));
  return (TABLE[o.path] ?? []).filter((a) => declared.has(a.action));
}

/** The rows an action applies to, of those given. */
export const appliesTo = (a: RowAction, rows: Row[]): Row[] => rows.filter((r) => a.applies(r));

/** Runs the action on each row in turn, the selector from the row. Says which failed, and why. */
export async function runRowAction(path: string, a: RowAction, rows: Row[]): Promise<{ done: number; failed: { id: string; error: string }[] }> {
  const failed: { id: string; error: string }[] = [];
  let done = 0;
  for (const r of appliesTo(a, rows)) {
    const id = String(r[a.arg] ?? r.id ?? '');
    try {
      await post(`/rest${path}/action/${encodeURIComponent(a.action)}`, { [a.arg]: id });
      done++;
    } catch (e) {
      failed.push({ id, error: e instanceof Error ? e.message : String(e) });
    }
  }
  dataChanged(path);
  return { done, failed };
}

import { schemaStore } from '../api/stores';
import { t } from '../i18n';
import { appliesTo, rowActionsFor, runRowAction } from '../windows/rowactions';
import { registerCtx, type CtxItem } from './registry';

// Acknowledge and Unacknowledge on an alarm's row (A-5460): the item that applies to the row's state, on every
// selected row it applies to when the row is one of several selected. The selector comes from the row.

export function registerRowActionCtx() {
  registerCtx('row', (r, env): CtxItem[] => {
    const o = schemaStore.get().byPath.get(r.path);
    if (!o) return [];
    const picked = env.selected?.some((x) => x.sel === r.sel) ? env.selected.map((x) => x.row) : [r.row];
    return rowActionsFor(o)
      .filter((a) => a.applies(r.row))
      .map((a) => {
        const rows = appliesTo(a, picked);
        return {
          key: `row-action:${a.action}`,
          label: rows.length > 1 ? t(a.labelMany, { n: rows.length }) : t(a.label),
          onClick: () => void runRowAction(r.path, a, rows).then((res) => res.failed.forEach((f) => env.notify?.(false, t('row.failed', { action: t(a.label), id: f.id, error: f.error })))),
        };
      });
  });
}

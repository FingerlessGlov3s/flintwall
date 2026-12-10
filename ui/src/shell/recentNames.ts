import { t } from '../i18n';
import { isRowId } from '../wm/titles';
import { subtitleOf, titleOf, type WinSpec } from '../wm/store';

/**
 * The names the Recent and pinned lists show. A window's title is the menu's name (and the row when there is one),
 * so a list, its rules window and one row's form can all read the same. Where two or more entries in the list would
 * read alike, each is told apart by what it is: its CLI path and its kind, and the row when it has one.
 */
export function listNames(specs: WinSpec[]): string[] {
  const names = specs.map(titleOf);
  const count = new Map<string, number>();
  names.forEach((n) => count.set(n, (count.get(n) ?? 0) + 1));
  const detail = (w: WinSpec): string => {
    const parts = [subtitleOf(w)];
    if (w.kind === 'object') parts.push(w.row === undefined ? t('recent.kind.new') : w.row === '' || isRowId(w.row) ? t('recent.kind.object') : `${t('recent.kind.object')} ${w.row}`);
    else if (w.kind === 'list') parts.push(t('recent.kind.list'));
    else if (w.kind === 'rules') parts.push(t('recent.kind.rules'));
    return parts.filter(Boolean).join(', ');
  };
  return specs.map((w, i) => ((count.get(names[i]) ?? 0) > 1 ? t('recent.detail', { name: names[i], detail: detail(w) }) : names[i]));
}

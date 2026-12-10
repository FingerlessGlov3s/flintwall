import { t } from '../../i18n';
import { SIZE_PREFS, type SizePref } from '../../wm/geometry';

// Preferences' pure parts: the password rules as a sentence, and the choices' words.

export interface PasswordRules {
  len: number;
  cats: number;
  name: boolean;
}

export const rulesText = (r: PasswordRules): string => t('pw.rules', { len: r.len, cats: r.cats > 0 ? t('pw.rules.cats', { n: r.cats }) : '', name: r.name ? t('pw.rules.name') : '' });

import type { RowPref } from '../../wm/viewopts';
export type { RowPref };
export const ROW_PREFS: RowPref[] = ['compact', 'normal', 'roomy'];

export const sizeLabel = (p: SizePref) => t(`prefs.size.${p}` as 'prefs.size.small');
export const rowLabel = (p: RowPref) => t(`prefs.rows.${p}` as 'prefs.rows.compact');
export { SIZE_PREFS };

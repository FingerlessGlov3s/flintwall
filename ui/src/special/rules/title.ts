import { t } from '../../i18n';
import { splitPair } from './rules';

/** The rules window's title: the menu's name, and the pair when it shows one alone (A-4981). */
export function rulesTitle(arg?: string): string {
  try {
    const a = JSON.parse(arg ?? '{}') as { pair?: string; only?: boolean };
    const p = a.only && a.pair ? splitPair(a.pair) : null;
    return p ? `${t('menu.rules')}: ${p.from} > ${p.to}` : t('menu.rules');
  } catch {
    return t('menu.rules');
  }
}

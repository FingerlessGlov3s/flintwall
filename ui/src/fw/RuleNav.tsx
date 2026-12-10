import { useCallback, type ReactNode } from 'react';
import { App, Button, Space } from 'antd';
import { t } from '../i18n';
import { Text } from '../text/Text';
import type { CtxItem } from '../ctx/registry';
import { useSchema } from '../api/stores';
import { findRule, openRuleEdit, openRuleShown, type RuleHit } from '../special/rules/locate';

// Showing and editing the rule an event, a connection, an address or the simulator names (06-webui.md, Special
// windows: Firewall rules). The log and the history keep a rule's name; each click looks it up in the rules as they
// are now, so a rule changed since is said to be gone, not opened wrongly, and a pair's default action or a built-in
// row opens its pair and says what it is.

export interface RuleNav {
  /** Whether this box has the rules window at all. */
  can: boolean;
  show: (rule: string, from?: string, to?: string) => Promise<RuleHit>;
  edit: (rule: string) => Promise<RuleHit>;
  /** Menu items for a rule named in a row, for a window's own items. */
  items: (rule: string | undefined, from?: string, to?: string) => CtxItem[];
}

export function useRuleNav(): RuleNav {
  const { message } = App.useApp();
  const { byPath } = useSchema();
  const can = byPath.has('/firewall/rule') && !!byPath.get('/firewall/policy')?.actions?.some((a) => a.name === 'matrix');
  const say = useCallback(
    (hit: RuleHit, rule: string) => {
      if (hit.kind === 'gone') void message.warning(t('rule.gone', { rule }));
      else if (hit.kind === 'default') void message.info(t('rule.default', { rule }));
      else if (hit.kind === 'implicit') void message.info(t('rule.implicit', { rule }));
    },
    [message],
  );
  const show = useCallback(
    async (rule: string, from?: string, to?: string) => {
      const hit = await findRule(rule);
      openRuleShown(hit, from, to);
      if (hit.kind !== 'rule') say(hit, rule);
      return hit;
    },
    [say],
  );
  const edit = useCallback(
    async (rule: string) => {
      const hit = await findRule(rule);
      if (hit.kind === 'rule') openRuleEdit(hit);
      else say(hit, rule);
      return hit;
    },
    [say],
  );
  const items = useCallback(
    (rule: string | undefined, from?: string, to?: string): CtxItem[] =>
      rule && can
        ? [
            { key: 'rule-show', label: t('rule.show.named', { rule }), onClick: () => void show(rule, from, to) },
            { key: 'rule-edit', label: t('rule.edit.named', { rule }), onClick: () => void edit(rule) },
          ]
        : [],
    [can, show, edit],
  );
  return { can, show, edit, items };
}

/** A rule's name as a link that shows it in the rules (the pair, where one is known, is opened). */
export function RuleLink({ rule, from, to, nav, testid }: { rule: string; from?: string; to?: string; nav: RuleNav; testid?: string }): ReactNode {
  if (!rule) return null;
  if (!nav.can) return <Text value={rule} />;
  return (
    <Button type="link" size="small" className="fw-rule-link" onClick={() => void nav.show(rule, from, to)} title={t('rule.show.help')} data-testid={testid ?? 'rule-link'} data-rule={rule}>
      <Text value={rule} />
    </Button>
  );
}

/** Show rule and Edit rule, as two buttons. */
export function RuleButtons({ rule, from, to, nav, testid = 'rule' }: { rule: string; from?: string; to?: string; nav: RuleNav; testid?: string }): ReactNode {
  if (!rule || !nav.can) return null;
  return (
    <Space size={4} wrap>
      <Button size="small" onClick={() => void nav.show(rule, from, to)} title={t('rule.show.help')} data-testid={`${testid}-show`}>
        {t('rule.show')}
      </Button>
      <Button size="small" onClick={() => void nav.edit(rule)} title={t('rule.edit.help')} data-testid={`${testid}-edit`}>
        {t('rule.edit')}
      </Button>
    </Space>
  );
}

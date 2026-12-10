import { Button } from 'antd';
import { useSchema } from '../../api/stores';
import { t } from '../../i18n';
import type { ObjectMeta } from '../../schema/types';
import { addRule, openZoneRules } from './prefill';

/** A zone's window's own tools: its rules, by pair, and a new rule from it, filled in (A-4505). */
export function ZoneTools({ o, row }: { o: ObjectMeta; row: Record<string, unknown> }) {
  const { byPath } = useSchema();
  const name = typeof row.name === 'string' ? row.name : '';
  if (o.path !== '/firewall/zone' || !name || !byPath.has('/firewall/rule')) return null;
  return (
    <>
      {byPath.has('/firewall/policy') && (
        <Button size="small" onClick={() => openZoneRules(name)} data-testid="zone-rules">
          {t('zone.rules')}
        </Button>
      )}
      <Button size="small" onClick={() => addRule(name)} data-testid="zone-add-rule">
        {t('zone.add-rule')}
      </Button>
    </>
  );
}

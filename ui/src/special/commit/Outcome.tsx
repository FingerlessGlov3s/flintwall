import { Alert } from 'antd';
import { t } from '../../i18n';
import { Text } from '../../text/Text';
import { outcome, type Report } from './flow';

/** A commit's result: the revision it made, or what failed, where, and whether the previous revision came back. */
export function Outcome({ report }: { report: Report }) {
  const o = outcome(report);
  if (o.ok)
    return (
      <Alert
        type="success"
        showIcon
        data-testid="commit-result"
        data-status={o.status}
        title={o.status === 'no-change' ? t('commit.result.nothing') : o.rev ? t('commit.result.applied', { rev: o.rev }) : t('commit.result.ok')}
      />
    );
  const where = [o.step && t('commit.result.step', { step: o.step }), o.subsystem && t('commit.result.subsystem', { subsystem: o.subsystem })].filter(Boolean).join(', ');
  return (
    <Alert
      type="error"
      showIcon
      data-testid="commit-result"
      data-status={o.status}
      title={
        o.reverted ? t('commit.result.reverted') : o.failsafe ? t('commit.result.failsafe') : o.status === 'needs-ack' ? t('commit.result.needs-ack') : t('commit.result.refused', { status: o.status })
      }
      description={
        <div>
          {where && <p>{where}</p>}
          {o.error && <Text value={o.error} />}
          {o.reverted && <p>{t('commit.result.reverted.help')}</p>}
          {o.failsafe && <p>{t('commit.result.failsafe.help')}</p>}
        </div>
      }
    />
  );
}

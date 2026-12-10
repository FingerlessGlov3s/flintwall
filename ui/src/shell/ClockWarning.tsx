import { Alert } from 'antd';
import { SKEW_LIMIT_MS, useSession } from '../api/session';
import { t } from '../i18n';

// The clock check: a browser whose clock differs from the box's misreads every time on screen, and a TOTP code
// fails. Checked at login, on each answer, and on the event socket's ping; shown above 30 seconds.
export function ClockWarning({ compact }: { compact?: boolean }) {
  const { skewMs } = useSession();
  if (Math.abs(skewMs) <= SKEW_LIMIT_MS) return null;
  const secs = Math.round(Math.abs(skewMs) / 1000);
  const text = t(skewMs > 0 ? 'clock.behind' : 'clock.ahead', { s: secs });
  return compact ? (
    <span className="fw-chip fw-chip-warn" role="status" data-testid="clock-warning" title={text}>
      {t('clock.short')}
    </span>
  ) : (
    <Alert type="warning" showIcon title={text} data-testid="clock-warning" />
  );
}

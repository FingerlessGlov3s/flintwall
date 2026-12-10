import { useEffect } from 'react';
import { Alert, Button } from 'antd';
import { boot, useSession } from '../api/session';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { Mark } from './Mark';
import { useBoxTitle } from './title';

// The web process cannot log anyone in without the core. This says so, and what still works: SSH and the console
// have the rescue set. It asks again every five seconds, and comes back by itself when the core does.
export function CoreDown() {
  const s = useSession();
  useBoxTitle(s.info?.box);
  useEffect(() => {
    const id = setInterval(() => void boot(), 5000);
    return () => clearInterval(id);
  }, []);
  return (
    <main className="fw-login" data-testid="core-down">
      <div className="fw-login-card">
        <Mark />
        <h1 className="fw-login-box">
          <Text value={s.info?.box || 'Flintwall'} />
        </h1>
        {s.down === 'unreachable' ? (
          <Alert type="error" showIcon title={t('core.unreachable.title')} description={t('core.unreachable.help')} data-testid="box-unreachable" />
        ) : (
          <Alert type="error" showIcon title={t('core.title')} description={t('core.help')} />
        )}
        <Button onClick={() => void boot()} data-testid="core-retry">
          {t('core.retry')}
        </Button>
      </div>
    </main>
  );
}

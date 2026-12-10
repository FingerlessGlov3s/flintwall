import { useEffect, useState } from 'react';
import { Button, Modal } from 'antd';
import { logout, refresh, session, stayActive, useSession } from '../api/session';
import { t } from '../i18n';

/** Seconds left before the idle limit, by what the core said and what this tab has done since. */
export function idleLeft(limitS: number | undefined, policy: string | undefined, activeAt: number, now: number): number | null {
  if (!limitS || policy === 'none') return null;
  return Math.max(0, Math.round(limitS - (now - activeAt) / 1000));
}

/** When the warning opens: a minute before the limit, or half way through a limit of under two minutes, and never
 * with less than 20 seconds to answer (WCAG 2.2.1). */
export function warnAt(limitS: number): number {
  return Math.min(60, Math.max(20, Math.floor(limitS / 2)));
}

// Before the idle limit, a warning with one click to stay signed in (WCAG 2.2.1). The core's own
// warning on the event socket opens it too, for activity in another tab of the same session counts there.
// It names safe mode when this session holds it, as a session that ends lets it revert.
export function IdleWarning() {
  const s = useSession();
  const [now, setNow] = useState(Date.now());
  const [pushed, setPushed] = useState(false);
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    const onWarn = () => setPushed(true);
    window.addEventListener('fw-idle-warning', onWarn);
    return () => {
      clearInterval(id);
      window.removeEventListener('fw-idle-warning', onWarn);
    };
  }, []);
  const left = idleLeft(s.self?.['idle-limit'], s.self?.['idle-policy'], session.get().activeAt, now);
  const limit = s.self?.['idle-limit'] ?? 0;
  const open = pushed || (left !== null && left <= warnAt(limit));
  // Before warning, and at the limit, ask the core in the background: activity in another tab of the session
  // moves the limit, and the core, not this tab, ends a session.
  const due = left !== null && (left === warnAt(limit) || left === 0);
  useEffect(() => {
    if (due) void refresh(true).catch(() => undefined);
  }, [due]);
  const stay = async () => {
    setPushed(false);
    await stayActive();
  };
  return (
    <Modal
      open={open}
      title={t('idle.title')}
      closable={false}
      maskClosable={false}
      keyboard={false}
      footer={[
        <Button key="out" onClick={() => void logout()}>
          {t('top.logout')}
        </Button>,
        <Button key="stay" type="primary" onClick={() => void stay()} data-testid="idle-stay">
          {t('idle.stay')}
        </Button>,
      ]}
    >
      <p data-testid="idle-warning">{t('idle.body', { s: left ?? 60 })}</p>
      {s.self?.['safe-mode']?.mine && <p>{t('idle.safe-mode')}</p>}
    </Modal>
  );
}

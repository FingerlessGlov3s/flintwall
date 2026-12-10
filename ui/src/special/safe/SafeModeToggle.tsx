import { useEffect, useState } from 'react';
import { clockOf, timeOf } from '../../tz/time';
import { useZone } from '../../tz/zonepref';
import { Alert, Button, Modal, Tooltip } from 'antd';
import { SafetyCertificateOutlined } from '@ant-design/icons';
import { useEvents } from '../../api/events';
import { useSession } from '../../api/session';
import { t } from '../../i18n';
import { Text } from '../../text/Text';
import { openHistory } from '../open-a';
import { Outcome } from '../commit/Outcome';
import { checkAfterLogin, describe, dismissNotice, loadSafe, rememberSeen, takeOver, turnOff, turnOn, useSafe } from './state';

/** Whether a key press is the safe-mode shortcut: Ctrl-X, but never while typing, where it is cut. */
export function isSafeKey(e: { ctrlKey: boolean; metaKey: boolean; altKey: boolean; shiftKey: boolean; key: string; target: EventTarget | null }): boolean {
  if (!e.ctrlKey || e.metaKey || e.altKey || e.shiftKey || e.key.toLowerCase() !== 'x') return false;
  const el = e.target as HTMLElement | null;
  if (!el || typeof el.closest !== 'function') return true;
  return !el.closest('input, textarea, select, [contenteditable=""], [contenteditable="true"], .xterm');
}

// The top bar's safe mode (06-webui.md, Safe mode in the UI): off by default, never covered by a window; when this
// session holds it, highlighted with the commits made under it and the guard's state; turning it off asks keep or
// revert; another user's guard shows who holds it and since when, with take over for those allowed; and after the
// connection comes back, or a new login, it says whether the guard reverted.
export function SafeModeToggle() {
  useZone();
  const sf = useSafe();
  const s = useSession();
  const ev = useEvents();
  const [asking, setAsking] = useState(false);
  useEffect(() => {
    void loadSafe();
    void checkAfterLogin();
  }, [s.self?.id]);
  const d = describe(sf.status, s.self?.id);
  const allowed = s.self?.permissions?.includes('safe-mode') ?? false;

  const click = () => {
    if (d.state === 'off') void turnOn();
    else if (d.state === 'mine' || d.state === 'failed') setAsking(true);
  };
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (!isSafeKey(e)) return;
      e.preventDefault();
      if (allowed || d.state === 'mine') click();
    };
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  });

  const guard = !sf.status
    ? ''
    : sf.status.deadline
      ? t('safe.guard.timer', { at: clockOf(sf.status.deadline) })
      : ev.state === 'open'
        ? t('safe.guard.alive', { grace: sf.status.grace })
        : t('safe.guard.lost', { grace: sf.status.grace });
  const since = sf.status ? clockOf(sf.status.since) : '';

  return (
    <>
      {d.state === 'other' ? (
        <span className="fw-safe fw-safe-other" role="status" data-testid="safe-mode" data-state="other" data-holder={d.holder}>
          <SafetyCertificateOutlined aria-hidden="true" /> {t('safe.held-by', { user: d.holder ?? '', since })}
          {allowed && (
            <Button size="small" onClick={() => void takeOver()} loading={sf.busy} data-testid="safe-takeover">
              {t('safe.takeover')}
            </Button>
          )}
        </span>
      ) : (
        <Tooltip title={d.state === 'off' ? (allowed ? t('safe.on.help') : t('safe.no-permission')) : guard}>
          <Button
            size="small"
            className={`fw-safe${d.state !== 'off' ? ' fw-safe-on' : ''}${d.state === 'failed' ? ' fw-safe-failed' : ''}`}
            icon={<SafetyCertificateOutlined />}
            onClick={click}
            loading={sf.busy}
            disabled={d.state === 'off' && !allowed}
            aria-pressed={d.state !== 'off'}
            data-testid="safe-mode"
            data-state={d.state}
            data-commits={d.commits}
          >
            {d.state === 'off' ? t('safe.off') : d.state === 'failed' ? t('safe.failed') : t('safe.on', { n: d.commits })}
            {d.state === 'mine' && <span className="fw-safe-guard" data-testid="safe-guard" data-socket={ev.state}>{guard}</span>}
          </Button>
        </Tooltip>
      )}
      {sf.error && (
        <span className="fw-chip fw-chip-warn" role="alert" data-testid="safe-error" title={sf.error}>
          <Text value={sf.error} />
        </span>
      )}
      <Modal
        open={asking}
        title={t('safe.off.title')}
        onCancel={() => setAsking(false)}
        footer={[
          <Button key="cancel" onClick={() => setAsking(false)}>
            {t('common.cancel')}
          </Button>,
          <Button key="revert" danger onClick={() => (setAsking(false), void turnOff(false))} data-testid="safe-revert">
            {t('safe.off.revert', { n: d.commits })}
          </Button>,
          <Button key="keep" type="primary" onClick={() => (setAsking(false), void turnOff(true))} data-testid="safe-keep">
            {t('safe.off.keep')}
          </Button>,
        ]}
      >
        <p data-testid="safe-off-ask">{t('safe.off.body', { n: d.commits, cp: sf.status?.checkpoint ?? 0 })}</p>
      </Modal>
      {sf.notice && (
        <div className="fw-safe-notice" data-testid="safe-notice" data-kind={sf.notice.kind}>
          <Alert
            type={sf.notice.kind === 'kept' ? 'success' : 'warning'}
            showIcon
            closable
            onClose={() => {
              if (sf.notice?.kind === 'reverted') rememberSeen(sf.notice.rev);
              dismissNotice();
            }}
            title={
              sf.notice.kind === 'reverted'
                ? t('safe.notice.reverted', { n: sf.notice.commits })
                : sf.notice.kind === 'ended'
                  ? sf.notice.by
                    ? t('safe.notice.ended-by', { user: sf.notice.by })
                    : t('safe.notice.ended')
                  : sf.notice.kind === 'kept'
                    ? t('safe.notice.kept')
                    : t('safe.notice.discarded')
            }
            description={
              sf.notice.kind === 'reverted' ? (
                <span>
                  {sf.notice.at && <span>{timeOf(sf.notice.at)} </span>}
                  {sf.notice.reason && <Text value={sf.notice.reason} />}{' '}
                  <Button size="small" type="link" onClick={() => openHistory()} data-testid="safe-notice-history">
                    {t('safe.notice.history')}
                  </Button>
                </span>
              ) : sf.notice.kind === 'discarded' ? (
                <Outcome report={sf.notice.report} />
              ) : undefined
            }
          />
        </div>
      )}
    </>
  );
}

import { useEffect, useState } from 'react';
import { App, Button, Popconfirm, Switch, Tooltip } from 'antd';
import { CheckOutlined, DiffOutlined, UndoOutlined } from '@ant-design/icons';
import { useCandidate } from '../../api/stores';
import { useSession } from '../../api/session';
import { t } from '../../i18n';
import { Text } from '../../text/Text';
import { outcome } from './flow';
import { confirmNow, discardOwn, dismissGone, loadConfirm, loadMode, openReview, setMode, startCommit, useCommitState } from './state';

/**
 * A confirm's time left, as the bar shows it: the core's own whole seconds left when it was asked, less the time
 * this browser has counted since the question was sent, rounded down. The question's own travel only makes it less,
 * so the bar never says more time than the core has left (A-4318). Neither clock's time of day is used.
 */
export function confirmLeft(coreLeft: number | undefined, askedAt: number, now: number): number | null {
  if (typeof coreLeft !== 'number' || !Number.isFinite(coreLeft)) return null;
  return Math.max(0, Math.floor(coreLeft - Math.max(0, now - askedAt) / 1000));
}

// The bottom bar's commit part (06-webui.md, Commit flow): the pending count, Diff, Commit and Discard, the
// Auto-commit toggle and its state, a commit in progress and how the last one ended, and a commit waiting for its
// confirm, with the time left and the button.
export function BarCommit() {
  const c = useCandidate();
  const cs = useCommitState();
  const s = useSession();
  const { message } = App.useApp();
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    loadMode();
    void loadConfirm();
  }, [s.self?.id]);
  useEffect(() => {
    if (!cs.confirm) return;
    setNow(Date.now());
    const id = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(id);
  }, [cs.confirm]);
  const canCommit = s.self?.permissions?.includes('commit') ?? true;
  const auto = cs.mode === 'auto';

  const commit = async () => {
    const d = await startCommit();
    if (d.kind === 'failed') message.error(d.error);
  };

  const last = cs.last ? outcome(cs.last) : null;
  const left = confirmLeft(cs.confirm?.left, cs.confirm?.askedAt ?? now, Math.max(now, cs.confirm?.askedAt ?? 0));
  return (
    <>
      <span className="fw-pending" data-testid="pending" data-count={c.pending}>
        {t('bar.pending', { n: c.pending })}
      </span>
      <Button size="small" icon={<DiffOutlined />} onClick={() => openReview()} data-testid="diff">
        {t('bar.diff')}
      </Button>
      <Button size="small" type="primary" icon={<CheckOutlined />} disabled={!c.pending || c.busy || cs.phase !== 'idle'} loading={cs.phase !== 'idle'} onClick={() => void commit()} data-testid="commit">
        {cs.phase === 'checking' ? t('bar.checking') : cs.phase === 'committing' ? t('bar.committing') : t('bar.commit')}
      </Button>
      <Popconfirm title={t('bar.discard.confirm', { n: c.pending })} onConfirm={() => void discardOwn()} okText={t('bar.discard')} cancelText={t('common.cancel')}>
        <Button size="small" icon={<UndoOutlined />} disabled={!c.pending || c.busy || cs.phase !== 'idle'} data-testid="discard">
          {t('bar.discard')}
        </Button>
      </Popconfirm>
      <Tooltip title={canCommit ? t('bar.auto.help') : t('bar.auto.no-permission')}>
        {/* A label, so the words are part of the switch's target, which is then 24 px or more (WCAG 2.5.8). */}
        <label className="fw-switch" data-testid="auto-commit" data-mode={cs.mode}>
          <Switch size="small" checked={auto} disabled={!canCommit} onChange={(on) => void setMode(on ? 'auto' : 'staged')} aria-label={t('bar.auto')} data-testid="auto-switch" />
          {auto ? <strong className="fw-auto-on">{t('bar.auto.on')}</strong> : t('bar.auto')}
        </label>
      </Tooltip>
      {auto && cs.waiting && (
        <span className="fw-chip fw-chip-warn" role="status" data-testid="auto-waiting" title={cs.waiting}>
          {t('bar.auto.waiting')} <Text value={cs.waiting} />
        </span>
      )}
      {cs.gone && (
        <button type="button" className="fw-chip fw-chip-warn fw-commit-last" role="status" data-testid="candidate-gone" onClick={dismissGone} title={t('bar.gone.help')}>
          {t('bar.gone')}
        </button>
      )}
      {cs.error && (
        <span className="fw-chip fw-chip-warn" role="alert" data-testid="commit-error" title={cs.error}>
          <Text value={cs.error} />
        </span>
      )}
      {last && (
        <button
          type="button"
          className={`fw-chip fw-commit-last ${last.ok ? 'fw-commit-ok' : 'fw-chip-warn'}`}
          role="status"
          data-testid="commit-last"
          data-status={last.status}
          onClick={() => !last.ok && openReview(['errors'])}
          title={last.ok ? undefined : t('bar.last.open')}
        >
          {last.ok
            ? last.rev
              ? t('bar.last.applied', { rev: last.rev })
              : t('bar.last.ok', { status: last.status })
            : last.reverted
              ? t('bar.last.reverted')
              : last.failsafe
                ? t('bar.last.failsafe')
                : t('bar.last.refused', { status: last.status })}
        </button>
      )}
      {cs.confirm && (
        <span className="fw-chip fw-chip-warn fw-confirm-wait" role="status" data-testid="confirm-pending" data-rev={cs.confirm.rev}>
          {t('bar.confirm.wait', { rev: cs.confirm.rev, s: left ?? 0 })}
          {cs.confirm.user === s.self?.user && (
            <Button size="small" type="primary" onClick={() => void confirmNow()} data-testid="confirm-now">
              {t('bar.confirm.now')}
            </Button>
          )}
        </span>
      )}
    </>
  );
}

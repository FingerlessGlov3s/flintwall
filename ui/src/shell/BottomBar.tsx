import { Dropdown, Tooltip } from 'antd';
import { useEvents } from '../api/events';
import { t } from '../i18n';
import { titleOf, useWindows, wm } from '../wm/store';
import { BarCommit } from '../special/commit/BarCommit';
import { WinIcon } from './icons';
import { ExportOutlined } from '@ant-design/icons';
import { focusPop, popIn, popStore, usePopVersion } from '../pop/main';

// Pending changes and commit, always visible, the event socket's state, and the taskbar of every open window in
// a stable order (06-webui.md, Bottom bar). The commit part, with Diff, auto-commit and a pending confirm, is
// BarCommit (M8 step 4a).
export function BottomBar() {
  const ev = useEvents();
  useWindows();
  usePopVersion();
  const bar = wm.taskbar();
  const out = (w: { pop?: unknown; uid: string }) => !!w.pop && popStore.isLive(w.uid);

  return (
    <footer className="fw-bottom" data-testid="bottom-bar">
      <BarCommit />
      <Tooltip title={ev.state === 'open' ? t('bar.live.help') : t('bar.down.help')}>
        <span className={`fw-live fw-live-${ev.state}`} role="status" data-testid="socket-state" data-state={ev.state}>
          <span className="fw-dot" aria-hidden="true" />
          {ev.state === 'open' ? t('bar.live') : ev.state === 'down' ? t('bar.down') : t('bar.connecting')}
        </span>
      </Tooltip>
      {ev.restarted && (
        <span className="fw-chip fw-chip-warn" role="status" data-testid="core-restarted">
          {t('bar.restarted')}
        </span>
      )}
      {ev.gap !== null && (
        <span className="fw-chip fw-chip-warn" role="status" data-testid="socket-gap">
          {ev.gap < 0 ? t('bar.gap.unknown') : t('bar.gap', { n: ev.gap })}
        </span>
      )}
      <span className="fw-sep" />
      <nav className="fw-taskbar" aria-label={t('bar.taskbar')} data-testid="taskbar">
        {bar.map((w) => (
          <Dropdown
            key={w.id}
            trigger={['contextMenu']}
            menu={{
              items: [
                // A popped-out window is brought into view by coming back into the workspace.
                { key: 'view', label: t('bar.bring'), onClick: () => (out(w) ? popIn(w.id) : wm.bringIntoView(w.id)) },
                ...(out(w) ? [{ key: 'pop-in', label: t('pop.back'), onClick: () => popIn(w.id) }] : []),
                { key: 'close', label: t('win.close'), onClick: () => (out(w) ? (popIn(w.id), wm.close(w.id)) : wm.close(w.id)) },
              ],
            }}
          >
            <button
              type="button"
              className={`fw-task${w.id === wm.active() && !w.min && !out(w) ? ' fw-task-active' : ''}${w.min ? ' fw-task-min' : ''}${out(w) ? ' fw-task-out' : ''}`}
              title={out(w) ? t('pop.task', { title: titleOf(w) }) : titleOf(w)}
              aria-label={out(w) ? t('pop.task', { title: titleOf(w) }) : titleOf(w)}
              aria-pressed={w.id === wm.active() && !w.min && !out(w)}
              data-testid="task"
              data-winid={w.id}
              data-out={out(w) ? '1' : '0'}
              onClick={() => (out(w) ? focusPop(w.uid) : wm.taskbarClick(w.id))}
            >
              <WinIcon kind={w.kind} path={w.path} />
              <span className="fw-task-name">{titleOf(w)}</span>
              {out(w) && <ExportOutlined className="fw-task-out-mark" aria-hidden="true" />}
            </button>
          </Dropdown>
        ))}
      </nav>
    </footer>
  );
}

import { useEffect } from 'react';
import { BellOutlined, CloseOutlined, WarningOutlined } from '@ant-design/icons';
import { get } from '../api/client';
import { events } from '../api/events';
import { schemaStore } from '../api/stores';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { openHistory } from '../special/open-a';
import { openDashboard } from '../special/open';
import { wm } from '../wm/store';
import { dropToast, holdToast, loadAlarms, onEvent, useAlerts, type HealthRow, type Toast } from './alarms';

// The top bar's alarm count and the toasts of serious events (06-webui.md, How it behaves: Alerts). The count is
// a word and a number, never a colour alone; it changes without moving focus or announcing itself. A toast is
// role="alert", sits at the bottom right above the taskbar, goes after a few seconds (held while pointed at or
// focused), closes with Escape, and opens its cause when clicked (A-4371).

/** Opens /system/health, the alarms, as a list. */
function openAlarms() {
  const o = schemaStore.get().byPath.get('/system/health');
  if (o) wm.open({ kind: 'list', path: o.path });
  else openDashboard();
}

/** An alarm's cause: the object and row it names (its link), else its object, else the alarms list. */
export async function openCause(kind: string) {
  const { byPath } = schemaStore.get();
  const out = await get<{ rows?: HealthRow[] }>('/rest/system/health', { background: true }).catch(() => ({ rows: [] as HealthRow[] }));
  const row = (out.rows ?? []).find((r) => r.id === kind);
  const link = typeof row?.link === 'string' ? row.link : '';
  // The longest object path the link starts with; what follows it is the row.
  const objPath = link ? [...byPath.keys()].filter((p) => link === p || link.startsWith(`${p}/`)).sort((a, b) => b.length - a.length)[0] : undefined;
  if (objPath) {
    const o = byPath.get(objPath)!;
    const rest = link.slice(objPath.length + 1);
    if (o.kind === 'singleton') return wm.open({ kind: 'object', path: o.path, row: '' });
    return rest ? wm.open({ kind: 'object', path: o.path, row: decodeURIComponent(rest) }) : wm.open({ kind: 'list', path: o.path });
  }
  const obj = typeof row?.object === 'string' ? byPath.get(row.object) : undefined;
  if (obj) return obj.kind === 'singleton' ? wm.open({ kind: 'object', path: obj.path, row: '' }) : wm.open({ kind: 'list', path: obj.path });
  return openAlarms();
}

export function AlarmCount() {
  const a = useAlerts();
  useEffect(() => {
    void loadAlarms();
    const off = events.on((m) => void onEvent(m));
    // The socket says when an alarm changes; this is only the fallback for a socket that is down.
    const id = setInterval(() => events.get().state !== 'open' && void loadAlarms(), 30_000);
    return () => {
      off();
      clearInterval(id);
    };
  }, []);
  if (!a.readable) return null;
  const n = a.counts.total;
  // The name starts with the number shown, so a voice user can say what they see (WCAG 2.5.3).
  const label = t('alarms.count', { n });
  return (
    <button type="button" className={`fw-alarm-count fw-alarm-${a.counts.worst}`} onClick={openAlarms} aria-label={label} title={a.error ? t('alarms.failed', { error: a.error }) : label} data-testid="alarm-count" data-count={n} data-worst={a.counts.worst}>
      {n > 0 ? <WarningOutlined aria-hidden="true" /> : <BellOutlined aria-hidden="true" />}
      <span>{n}</span>
      {a.error && <span className="fw-alarm-stale">?</span>}
    </button>
  );
}

function ToastItem({ x }: { x: Toast }) {
  const open = () => {
    dropToast(x.id);
    if (x.kind === 'revert') openHistory();
    else if (x.alarm) void openCause(x.alarm);
  };
  return (
    <div
      className={`fw-toast fw-toast-${x.kind === 'revert' ? 'revert' : x.severity}`}
      role="alert"
      data-testid="toast"
      data-kind={x.kind}
      data-alarm={x.alarm}
      onPointerEnter={() => holdToast(x.id, true)}
      onPointerLeave={() => holdToast(x.id, false)}
      onFocus={() => holdToast(x.id, true)}
      onBlur={() => holdToast(x.id, false)}
      onKeyDown={(e) => e.key === 'Escape' && dropToast(x.id)}
    >
      <button type="button" className="fw-toast-open" onClick={open} data-testid="toast-open">
        <WarningOutlined aria-hidden="true" />
        <span className="fw-toast-word">{x.kind === 'revert' ? t('toast.revert') : t('toast.alarm', { severity: x.severity ?? '' })}</span>
        <span className="fw-toast-text">{x.kind === 'revert' ? (x.text ? t('toast.revert.by', { user: x.text }) : t('toast.revert.help')) : <Text value={x.text} untrusted />}</span>
      </button>
      <button type="button" className="fw-toast-close" aria-label={t('toast.close')} title={t('toast.close')} onClick={() => dropToast(x.id)} data-testid="toast-close">
        <CloseOutlined />
      </button>
    </div>
  );
}

export function Toasts() {
  const a = useAlerts();
  if (!a.toasts.length) return null;
  return (
    <div className="fw-toasts" data-testid="toasts">
      {a.toasts.map((x) => (
        <ToastItem key={x.id} x={x} />
      ))}
    </div>
  );
}

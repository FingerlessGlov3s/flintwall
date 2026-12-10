import { useMemo } from 'react';
import { App, Button, Space, Tooltip } from 'antd';
import { CopyOutlined, DownOutlined, UpOutlined } from '@ant-design/icons';
import { localTime } from '../schema/status';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { wm } from '../wm/store';
import { StatusValue } from '../windows/StatusView';
import { statusType } from './columns';
import { fromLog, parseFields, type FwEvent } from './model';

// A log line's own window (A-4487): the same way to see one entry as event details is for a firewall line, a
// window of its own that can sit beside the log, not a dialog over it. Its header says the line's severity, topic
// and event once, the message is written whole, and every field the line carries is listed. Up and down step
// through the list of the Log window it was opened from.

interface Arg {
  raw: Record<string, unknown>;
  /** The Log window it was opened from, whose lines up and down step through. */
  list?: number;
}

function readArg(arg?: string): Arg | null {
  try {
    const a = arg ? (JSON.parse(arg) as Arg) : null;
    return a && typeof a === 'object' && a.raw && typeof a.raw === 'object' ? a : null;
  } catch {
    return null;
  }
}

// The lines a Log window shows, by window, for stepping. A window that has gone leaves the steps off, said so.
const lists = new Map<number, () => FwEvent[]>();
export const registerLines = (winId: number, read: () => FwEvent[]) => {
  lists.set(winId, read);
  return () => void lists.delete(winId);
};
function neighbour(listWin: number | undefined, key: string, step: -1 | 1): FwEvent | null | undefined {
  if (listWin === undefined) return undefined;
  const read = lists.get(listWin);
  if (!read) return undefined;
  const l = read();
  const i = l.findIndex((x) => x.key === key);
  if (i < 0) return null;
  return l[i + step] ?? null;
}

const str = (v: unknown) => (v === undefined || v === null ? '' : String(v));

/** The line as text, for a ticket or a chat: its fields one a line, as the box sent them. */
export function lineText(raw: Record<string, unknown>): string {
  return Object.entries(raw)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `${k.padEnd(10)} ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
    .join('\n');
}

export function LogLineWindow({ winId, arg }: { winId: number; arg?: string }) {
  const { message } = App.useApp();
  const a = useMemo(() => readArg(arg), [arg]);
  const e = useMemo(() => (a ? fromLog(a.raw) : null), [a]);
  if (!a || !e) return <div className="fw-empty">{t('log.line.gone')}</div>;
  const raw = a.raw;
  const sev = statusType('/log', 'severity');
  const fields = parseFields(str(raw.fields));
  const prev = neighbour(a.list, e.key, -1);
  const next = neighbour(a.list, e.key, 1);
  const step = (n: FwEvent | null | undefined) => n && wm.setArg(winId, JSON.stringify({ raw: n.raw, list: a.list }));
  const stepTitle = (n: FwEvent | null | undefined) => (n === undefined ? t('log.line.step.no-list') : n === null ? t('log.line.step.end') : str(n.raw.message) || str(n.raw.event));
  const time = str(raw.time);
  const shownKeys = ['message', 'fields'];
  return (
    <div className="fw-logline" data-testid="log-line-window" data-key={e.key}>
      <header className="fw-ev-head">
        <div className="fw-ev-headline" data-testid="log-line-head">
          <StatusValue type={sev} value={raw.severity} cell />
          <Text value={[str(raw.topic), str(raw.event)].filter(Boolean).join(' ')} />
        </div>
        <div className="fw-note">
          <Text value={[time ? localTime(time, true) : '', str(raw.program), str(raw.object)].filter(Boolean).join(', ')} untrusted />
        </div>
        <Space size={2} className="fw-ev-steps">
          <Tooltip title={stepTitle(prev)}>
            <Button size="small" icon={<UpOutlined />} aria-label={t('log.line.prev')} disabled={!prev} onClick={() => step(prev)} data-testid="log-line-prev" />
          </Tooltip>
          <Tooltip title={stepTitle(next)}>
            <Button size="small" icon={<DownOutlined />} aria-label={t('log.line.next')} disabled={!next} onClick={() => step(next)} data-testid="log-line-next" />
          </Tooltip>
          <Tooltip title={t('log.line.copy')}>
            <Button
              size="small"
              icon={<CopyOutlined />}
              aria-label={t('log.line.copy')}
              data-testid="log-line-copy"
              onClick={() =>
                void navigator.clipboard
                  ?.writeText(lineText(raw))
                  .then(() => message.success(t('cli.copied')))
                  .catch(() => message.error(t('fw.ev.copy-failed')))
              }
            />
          </Tooltip>
        </Space>
      </header>
      <div className="fw-logline-body">
        {str(raw.message) && (
          <section className="fw-card">
            <header className="fw-card-head">
              <h3>{t('log.col.message')}</h3>
            </header>
            <div className="fw-card-body">
              <p className="fw-logline-msg" data-testid="log-line-message">
                <Text value={str(raw.message)} untrusted />
              </p>
            </div>
          </section>
        )}
        <div className="fw-cards">
          <section className="fw-card">
            <header className="fw-card-head">
              <h3>{t('log.line.entry')}</h3>
            </header>
            <div className="fw-card-body">
              <dl className="fw-dl" data-testid="log-line-details">
                {Object.entries(raw)
                  .filter(([k, v]) => !shownKeys.includes(k) && v !== undefined && v !== null && v !== '')
                  .map(([k, v]) => (
                    <div key={k} className="fw-dl-row">
                      <dt>{k}</dt>
                      <dd>{k === 'severity' ? <StatusValue type={sev} value={v} cell /> : k === 'time' ? <span className="fw-mono">{localTime(str(v), true)}</span> : <Text value={v} untrusted />}</dd>
                    </div>
                  ))}
              </dl>
            </div>
          </section>
          {Object.keys(fields).length > 0 && (
            <section className="fw-card">
              <header className="fw-card-head">
                <h3>{t('log.line.fields')}</h3>
              </header>
              <div className="fw-card-body">
                <dl className="fw-dl" data-testid="log-line-fields">
                  {Object.entries(fields).map(([k, v]) => (
                    <div key={k} className="fw-dl-row">
                      <dt className="fw-mono">{k}</dt>
                      <dd>
                        <Text value={v} untrusted mono />
                      </dd>
                    </div>
                  ))}
                </dl>
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}

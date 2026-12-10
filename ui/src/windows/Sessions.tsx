import { useEffect, useState } from 'react';
import { Alert } from 'antd';
import { get } from '../api/client';
import { formatStatus } from '../schema/status';
import type { ObjectMeta } from '../schema/types';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { ResizableTh, useColWidths } from '../data/colresize';

// A PPPoE or L2TP client's session history, one row a session: when it started and ended, why, and how long the
// link was down before it (06-webui.md, Session history). The columns and their units are the session view's own
// status fields, from the schema.

const SHOWN = ['started', 'ended', 'duration', 'down-before', 'end-reason', 'local-address', 'remote-address', 'prefix', 'rx-byte', 'tx-byte', 'attempts-before', 'first-failure-reason'];

export function SessionsTab({ o, client, on }: { o: ObjectMeta; client: string; on: boolean }) {
  const cw = useColWidths('sessions');
  const [rows, setRows] = useState<Record<string, unknown>[] | null>(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    if (!on || !client) return;
    let stop = false;
    const tick = async () => {
      try {
        const q = new URLSearchParams({ client, limit: '200', sort: '-started' });
        const out = await get<{ rows?: Record<string, unknown>[] }>(`/rest${o.path}?${q}`, { background: true });
        if (!stop) {
          setRows(out.rows ?? []);
          setErr('');
        }
      } catch (e) {
        if (!stop) setErr(e instanceof Error ? e.message : String(e));
      }
    };
    void tick();
    const id = setInterval(() => void tick(), 5000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [o.path, client, on]);
  const cols = SHOWN.map((n) => o.status?.find((s) => s.name === n)).filter((s): s is NonNullable<typeof s> => !!s);
  return (
    <div className="fw-sessions" data-testid="sessions-tab">
      {o.help && <p className="fw-note">{o.help}</p>}
      {err && <Alert type="warning" showIcon title={err} />}
      {rows && rows.length === 0 && <div className="fw-empty">{t('sessions.none')}</div>}
      {rows && rows.length > 0 && (
        <div className="fw-answer-table">
          <table ref={cw.tableRef} className={cw.table.className} style={cw.table.style}>
            <thead>
              <tr>
                {cols.map((c) => (
                  <ResizableTh key={c.name} cw={cw} id={c.name} title={c.help}>
                    {c.name}
                  </ResizableTh>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={String(r.id ?? i)} data-testid="session-row" className={r.ended ? '' : 'fw-session-now'}>
                  {cols.map((c) => {
                    const v = r[c.name];
                    const s = formatStatus(c.type, v);
                    return (
                      <td key={c.name} title={s?.raw}>
                        {c.name === 'ended' && !v ? <span className="fw-chip">{t('sessions.current')}</span> : <Text value={s?.text ?? ''} untrusted={c.type.untrusted} mono={s?.mono} />}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** The Firewall window's search for what an object window shows: a rule, a zone, an interface. */
export function firewallTerm(path: string, name: string): string {
  if (!name) return '';
  const q = /[\s,"]/.test(name) ? `"${name.replace(/"/g, '')}"` : name;
  if (path === '/firewall/rule') return `rule:${q}`;
  if (path === '/firewall/zone') return `zone:${q}`;
  if (path === '/interface' || path.startsWith('/interface/')) return path.endsWith('/session') ? '' : `interface:${q}`;
  return '';
}

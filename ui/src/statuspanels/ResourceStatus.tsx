import { useEffect, useState } from 'react';
import { Alert } from 'antd';
import { get } from '../api/client';
import { scaled } from '../schema/status';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { Meter } from '../data/bits';
import { sensorOf } from '../special/dash/sensor';
import { formatUptime, tempRows } from '../topbar/model';
import { Card, Facts } from './cards';
import type { PanelProps } from './panels';

// The resources window's status (A-5163): the box as cards, as the processor and disk windows are. An overview, the
// processor with a bar for the whole and one for each core, the memory as a bar, each pool with its state, and each
// temperature sensor a row, with the level the sensors window and the top bar give it. A field the box has nothing
// to say of is left out, not shown as "not set".

const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const str = (v: unknown): string => (typeof v === 'string' ? v : '');
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x !== '') : []);

/** A pool as the box words it, "zroot: 118G, 118G free, ONLINE", as a name, a size, the free room and a state. */
export function poolOf(line: string): { name: string; size: string; free: string; state: string } | null {
  const m = /^(.+?):\s*(\S+),\s*(\S+)\s+free,\s*(\S+)$/.exec(line.trim());
  return m ? { name: m[1], size: m[2], free: m[3], state: m[4] } : null;
}

/** The tone a pool's state word carries: online is well, degraded is a warning, anything else is not. */
export function poolTone(state: string): 'ok' | 'warning' | 'error' {
  const s = state.toLowerCase();
  return s === 'online' ? 'ok' : s === 'degraded' ? 'warning' : 'error';
}

/** The 1, 5 and 15 minute load averages the box words as three numbers. */
export function loadsOf(s: string): string[] {
  const p = s.trim().split(/\s+/);
  return p.length >= 3 && p.slice(0, 3).every((x) => /^\d+(\.\d+)?$/.test(x)) ? p.slice(0, 3) : [];
}

/** Each sensor's level and limits, read from the sensors' own view, as the top bar reads them; read now and again every few seconds. */
function useLevels(on: boolean): Map<string, { level: string; warn?: number; crit?: number }> {
  const [m, setM] = useState(new Map<string, { level: string; warn?: number; crit?: number }>());
  useEffect(() => {
    if (!on) return;
    let stop = false;
    const tick = () =>
      get<{ rows?: Record<string, unknown>[] }>('/rest/system/health/sensor-reading?limit=1000', { background: true })
        .then((o) => !stop && setM(new Map(tempRows(o.rows ?? []).map((x) => [x.sensor, { level: x.level, warn: x.warn, crit: x.crit }]))))
        .catch(() => {});
    void tick();
    const id = setInterval(() => void tick(), 5000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [on]);
  return m;
}

export default function ResourceStatus({ st }: PanelProps) {
  const up = num(st.uptime);
  const cpu = num(st['cpu-usage']);
  const cores = (Array.isArray(st['cpu-core-usage']) ? st['cpu-core-usage'] : []).map(num).filter((x): x is number => x !== undefined);
  const loads = loadsOf(str(st['cpu-load']));
  const total = num(st['memory-total']);
  const free = num(st['memory-free']);
  const used = total !== undefined && free !== undefined && total > 0 && free >= 0 && free <= total ? total - free : undefined;
  const pools = strs(st.storage);
  const temps = strs(st.temperatures);
  const problem = str(st['core-state']);
  const levels = useLevels(temps.length > 0);
  return (
    <div className="fw-stat fw-cards" data-testid="resource-status">
      {problem && <Alert type="warning" showIcon className="fw-card-wide" data-testid="res-problem" title={t('res.core-state')} description={<Text value={problem} />} />}
      <Card title={t('res.overview')} testid="res-overview">
        <Facts
          rows={[
            [t('res.uptime'), <span title={up === undefined ? undefined : `${Math.floor(up)} s`}>{up === undefined ? '' : formatUptime(up)}</span>, up],
            [t('res.version'), <Text value={st.version} />, st.version],
            [t('res.kernel'), <Text value={st.kernel} />, st.kernel],
          ]}
        />
      </Card>
      <Card title={t('res.processor')} testid="res-processor">
        <Facts
          rows={[
            [t('res.cpu.count'), String(num(st['cpu-count']) ?? ''), num(st['cpu-count'])],
            [t('res.cpu.usage'), cpu === undefined ? '' : <Meter part={cpu} whole={100} testid="res-cpu" text={`${cpu.toFixed(1)} %`} warn={80} bad={95} />, cpu],
            ...loads.map((v, i): [string, string, string] => [`${t('res.cpu.load')}, ${t(`res.cpu.load.${[1, 5, 15][i]}` as 'res.cpu.load.1')}`, v, v]),
          ]}
        />
        {cores.length > 0 && (
          <div className="fw-res-cores" data-testid="res-cores">
            <h4>{t('res.cpu.cores')}</h4>
            {cores.map((c, i) => (
              <div key={i} className="fw-res-core" data-testid="res-core" data-core={i}>
                <span className="fw-res-core-name">{t('res.cpu.core', { n: i })}</span>
                <Meter part={c} whole={100} text={`${c.toFixed(1)} %`} warn={80} bad={95} />
              </div>
            ))}
          </div>
        )}
      </Card>
      {used !== undefined && total !== undefined && (
        <Card title={t('res.memory')} testid="res-memory">
          <Facts
            rows={[
              [t('res.mem.used'), <Meter part={used} whole={total} testid="res-mem" text={t('res.mem.of', { used: scaled('bytes', used, 1), total: scaled('bytes', total, 1) })} warn={80} bad={95} />, used],
              [t('res.mem.free'), scaled('bytes', free ?? 0, 1), free],
              [t('res.mem.total'), scaled('bytes', total, 1), total],
            ]}
          />
        </Card>
      )}
      {pools.length > 0 && (
        <Card title={t('res.storage')} testid="res-storage">
          <div className="fw-data-table">
            <table>
              <thead>
                <tr>
                  <th scope="col">{t('res.pool')}</th>
                  <th scope="col" className="fw-stat-num">{t('res.pool.size')}</th>
                  <th scope="col" className="fw-stat-num">{t('res.pool.free')}</th>
                  <th scope="col">{t('res.pool.state')}</th>
                </tr>
              </thead>
              <tbody>
                {pools.map((l) => {
                  const p = poolOf(l);
                  if (!p)
                    return (
                      <tr key={l} data-testid="res-pool">
                        <td colSpan={4}>
                          <Text value={l} />
                        </td>
                      </tr>
                    );
                  return (
                    <tr key={l} data-testid="res-pool" data-pool={p.name}>
                      <td>
                        <Text value={p.name} />
                      </td>
                      <td className="fw-stat-num">{p.size}</td>
                      <td className="fw-stat-num">{p.free}</td>
                      <td>
                        <span className={`fw-tone fw-tone-${poolTone(p.state)}`} data-tone={poolTone(p.state)}>
                          <span className="fw-tone-dot" aria-hidden="true" />
                          <Text value={p.state.toLowerCase()} />
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}
      {temps.length > 0 && (
        <Card title={t('res.temps')} testid="res-temps">
          <div className="fw-data-table">
            <table>
              <thead>
                <tr>
                  <th scope="col">{t('res.temp.sensor')}</th>
                  <th scope="col" className="fw-stat-num">{t('res.temp.value')}</th>
                </tr>
              </thead>
              <tbody>
                {temps.map((l, i) => {
                  const s = sensorOf(l);
                  const lv = s ? levels.get(s.name) : undefined;
                  const tone = lv?.level === 'error' ? 'error' : lv?.level === 'warning' ? 'warning' : lv?.level === 'ok' ? 'ok' : '';
                  return (
                    <tr key={i} data-testid="res-temp" data-sensor={s?.name} data-level={lv?.level ?? ''}>
                      <td>
                        <Text value={s ? s.name : l} />
                      </td>
                      {s ? (
                        <td className="fw-stat-num">
                          <span className={tone ? `fw-tone fw-tone-${tone}` : undefined}>
                            {tone && tone !== 'ok' && <span className="fw-tone-dot" aria-hidden="true" />}
                            <span className="fw-mono">{s.value}</span>
                            {tone === 'warning' && <span className="fw-res-word"> {t('res.temp.high')}</span>}
                            {tone === 'error' && <span className="fw-res-word"> {t('res.temp.critical')}</span>}
                          </span>
                        </td>
                      ) : (
                        <td />
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}

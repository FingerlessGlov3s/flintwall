import { useLive, usePushed } from '../../api/useLive';
import { createContext, useContext, useEffect, useRef, useState } from 'react';
import { Alert, Button, Dropdown, Input, Space } from 'antd';
import { ArrowDownOutlined, ArrowUpOutlined, CloseOutlined, ColumnWidthOutlined, PlusOutlined } from '@ant-design/icons';
import { get, patch } from '../../api/client';
import { statusReply } from '../../api/statusreply';
import { events } from '../../api/events';
import { useCandidate, useSchema } from '../../api/stores';
import { scaled } from '../../schema/status';
import { t } from '../../i18n';
import { useSize } from '../../shell/Desktop';
import { chipSeverity } from '../../shell/alarms';
import { Text } from '../../text/Text';
import { wm } from '../../wm/store';
import { useSeen, useCadence } from '../../windows/live';
import { openFirewall } from '../../windows/open';
import { useLiveNet, wans, windowPathOf, type Iface } from '../net/model';
import { openTraffic } from '../open';
import { TrafficPanel } from '../traffic/TrafficPanel';
import { addWidget, DEFAULT_LAYOUT, encodeLayout, moveWidget, parseLayout, removeWidget, resizeWidget, topTalkers, WIDGET_TYPES, type Layout, type Widget, type WidgetType } from './layout';
import { labelOfSegment } from '../../schema/words';
import { formatUptime, pctLevel, resourceOf, type Level } from '../../topbar/model';
import { sensorOf } from './sensor';

// The Dashboard (06-webui.md, Special windows): a start window of widgets the user picks and orders, kept per user
// in ui-state's dashboard field. Each widget reads what it shows only while the dashboard is seen, as every live
// window does (A-4268).

// The dashboard's polling factor: slower while another window is in front (A-4376).
const Cadence = createContext(1);

function usePoll<T>(on: boolean, ms0: number, fn: () => Promise<T>, key = 0): { v: T | null; err: string } {
  const ms = ms0 * useContext(Cadence);
  const [v, setV] = useState<T | null>(null);
  const [err, setErr] = useState('');
  const f = useRef(fn);
  f.current = fn;
  useEffect(() => {
    if (!on) return;
    let stop = false;
    const tick = async () => {
      try {
        const x = await f.current();
        if (!stop) {
          setV(x);
          setErr('');
        }
      } catch (e) {
        if (!stop) setErr(e instanceof Error ? e.message : String(e));
      }
    };
    void tick();
    const id = setInterval(() => void tick(), ms);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [on, ms, key]);
  return { v, err };
}

export { sensorOf };

/** A gauge: a meter with a name and a value for a screen reader, drawn as a thin bar (never colour alone: the number is beside it). */
export function Gauge({ pct, label, valueText, level, testid }: { pct: number; label: string; valueText: string; level: Level; testid?: string }) {
  const v = Math.min(100, Math.max(0, pct));
  return (
    <span className={`fw-gauge fw-gauge-${level}`} role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(v)} aria-valuetext={valueText} data-testid={testid} data-pct={Math.round(v)}>
      <span className="fw-gauge-fill" style={{ width: `${v}%` }} />
    </span>
  );
}

/** The temperatures as a small table, a sensor a row with its value (a header names the two columns). */
function Temperatures({ list }: { list: unknown }) {
  const lines = Array.isArray(list) ? list.map(String) : [];
  if (!lines.length) return null;
  return (
    <table className="fw-dash-table fw-dash-temps" data-testid="dash-temps">
      <caption>{t('dash.temps')}</caption>
      <thead>
        <tr>
          <th scope="col">{t('dash.temps.sensor')}</th>
          <th scope="col" className="fw-num">
            {t('dash.temps.value')}
          </th>
        </tr>
      </thead>
      <tbody>
        {lines.map((l, i) => {
          const s = sensorOf(l);
          return (
            <tr key={i}>
              <td>
                <Text value={s ? s.name : l} />
              </td>
              {s && <td className="fw-mono fw-num">{s.value}</td>}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** What the system card shows as words and gauges, from the status reply: the same readings the top bar has. */
function SystemFacts({ st }: { st: Record<string, unknown> }) {
  const r = resourceOf(st);
  const cpuDetail = r.cpu
    ? r.cpu.source === 'usage'
      ? t('dash.sys.cpu.usage', { pct: Math.round(r.cpu.pct) })
      : t(r.cpu.count === 1 ? 'dash.sys.cpu.load.one' : 'dash.sys.cpu.load', { load: (r.cpu.loads?.[0] ?? 0).toFixed(2), n: r.cpu.count })
    : '';
  const memDetail = r.mem ? t('dash.sys.mem.of', { used: scaled('bytes', r.mem.used, 1), total: scaled('bytes', r.mem.total, 1) }) : '';
  return (
    <div className="fw-sys" data-testid="dash-sys">
      <dl className="fw-dash-kv">
        {typeof st.version === 'string' && st.version && (
          <>
            <dt>{t('dash.sys.version')}</dt>
            <dd data-testid="dash-sys-version">
              <Text value={st.version} />
            </dd>
          </>
        )}
        {r.uptime !== undefined && (
          <>
            <dt>{t('dash.sys.uptime')}</dt>
            <dd data-testid="dash-sys-uptime" title={`${Math.floor(r.uptime)} s`}>
              {formatUptime(r.uptime)}
            </dd>
          </>
        )}
        {typeof st['cpu-load'] === 'string' && st['cpu-load'] && (
          <>
            <dt>{t('dash.sys.load')}</dt>
            <dd className="fw-mono" data-testid="dash-sys-load">
              <Text value={st['cpu-load'] as string} mono />
            </dd>
          </>
        )}
        <dt>{t('dash.sys.cpu')}</dt>
        <dd className="fw-gauge-row" data-testid="dash-sys-cpu">
          {r.cpu ? (
            <>
              <Gauge pct={r.cpu.pct} label={t('dash.sys.cpu')} valueText={t('dash.sys.gauge.cpu', { pct: Math.round(r.cpu.pct), detail: cpuDetail })} level={pctLevel(r.cpu.pct)} testid="dash-gauge-cpu" />
              <span className="fw-gauge-num fw-mono">{Math.round(r.cpu.pct)} %</span>
              <span className="fw-gauge-note">{cpuDetail}</span>
            </>
          ) : (
            <span className="fw-gauge-note">{t('dash.sys.cpu.none')}</span>
          )}
        </dd>
        {r.mem && (
          <>
            <dt>{t('dash.sys.mem')}</dt>
            <dd className="fw-gauge-row" data-testid="dash-sys-mem">
              <Gauge pct={r.mem.pct} label={t('dash.sys.mem')} valueText={t('dash.sys.gauge.mem', { pct: Math.round(r.mem.pct), detail: memDetail })} level={pctLevel(r.mem.pct)} testid="dash-gauge-mem" />
              <span className="fw-gauge-num fw-mono">{Math.round(r.mem.pct)} %</span>
              <span className="fw-gauge-note">{memDetail}</span>
            </dd>
          </>
        )}
      </dl>
      <Temperatures list={st.temperatures} />
    </div>
  );
}

function SystemWidget({ on }: { on: boolean }) {
  const { byPath } = useSchema();
  const o = byPath.get('/system/resource');
  const r = useLive<Record<string, unknown>>(o ? '/rest/system/resource/status' : null, on && !!o, 2000 * useContext(Cadence));
  if (!o) return <div className="fw-empty">{t('dash.none', { path: '/system/resource' })}</div>;
  const st = r.v ? statusReply(r.v) : null;
  return (
    <>
      {r.err && <Alert type="warning" showIcon title={r.err} />}
      {st && <SystemFacts st={st} />}
    </>
  );
}

function useNet(on: boolean) {
  // Pushed over the event socket while it is open, polled while not (A-4737); the top bar shares the same read.
  return useLiveNet(on, 1000 * useContext(Cadence));
}

function WanWidget({ on }: { on: boolean }) {
  const net = useNet(on);
  const { byPath } = useSchema();
  const list = net.v ? wans(net.v.zones, net.v.ifaces) : [];
  return (
    <>
      {net.err && <Alert type="warning" showIcon title={net.err} />}
      {net.v && list.length === 0 && <div className="fw-empty">{t('dash.wan.none')}</div>}
      {list.length > 0 && (
        <table className="fw-dash-table" data-testid="dash-wan">
          <thead>
            <tr>
              <th scope="col">{t('dash.col.interface')}</th>
              <th scope="col">{t('dash.col.state')}</th>
              <th scope="col" className="fw-num">
                {t('dash.col.rx')}
              </th>
              <th scope="col" className="fw-num">
                {t('dash.col.tx')}
              </th>
            </tr>
          </thead>
          <tbody>
            {list.map((i) => (
              <tr key={i.name} data-name={i.name}>
                <td>
                  <button type="button" className="fw-link" onClick={() => wm.open({ kind: 'object', path: windowPathOf(i, (p) => byPath.has(p)), row: i.name })}>
                    <Text value={i.name} />
                  </button>
                </td>
                <td className={i.running ? 'fw-tone-ok' : 'fw-tone-error'}>{i.running ? t('dash.up') : t('dash.down')}</td>
                <td className="fw-mono fw-num">{scaled('bit/s', i.rx, 1)}</td>
                <td className="fw-mono fw-num">{scaled('bit/s', i.tx, 1)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

function InterfacesWidget({ on }: { on: boolean }) {
  const net = useNet(on);
  const top = (net.v?.ifaces ?? []).slice().sort((a, b) => b.rx + b.tx - (a.rx + a.tx)).slice(0, 8);
  return (
    <table className="fw-dash-table" data-testid="dash-interfaces">
      <thead>
        <tr>
          <th scope="col">{t('dash.col.interface')}</th>
          <th scope="col">{t('dash.col.type')}</th>
          <th scope="col" className="fw-num">
            {t('dash.col.rx')}
          </th>
          <th scope="col" className="fw-num">
            {t('dash.col.tx')}
          </th>
        </tr>
      </thead>
      <tbody>
        {top.map((i: Iface) => (
          <tr key={i.name}>
            <td>
              <Text value={i.name} />
            </td>
            <td>
              <Text value={i.type} />
            </td>
            <td className="fw-mono fw-num">{scaled('bit/s', i.rx, 1)}</td>
            <td className="fw-mono fw-num">{scaled('bit/s', i.tx, 1)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

interface AlarmRow {
  kind?: string;
  severity?: string;
  detail?: string;
  time?: string;
}

/** An alarm's kind in words, where the core gave no sentence: the part before a colon, dashes as spaces. */
export function kindWords(kind?: string): string {
  const head = (kind ?? '').split(':')[0].trim();
  return head ? labelOfSegment(head) : '';
}

function AlarmsWidget({ on }: { on: boolean }) {
  const [bump, setBump] = useState(0);
  useEffect(() => events.on((m) => m.type === 'alarm' && setBump((n) => n + 1)), []);
  // Pushed, the alarms are the core's own list in memory: computed every second, sent when they change. Polled, read
  // every 5 seconds, and at once when the event socket says an alarm changed.
  const pushed = usePushed('/rest/alarm');
  const live = useLive<{ alarms?: AlarmRow[] }>('/rest/alarm', on && pushed, 1000);
  const polled = usePoll(on && !pushed, 5000, () => get<{ alarms?: AlarmRow[] }>('/rest/alarm', { background: true }), bump);
  const r = pushed ? live : polled;
  const list = r.v?.alarms ?? [];
  return (
    <>
      {r.err && <Alert type="warning" showIcon title={r.err} />}
      {r.v && list.length === 0 && <div className="fw-empty" data-testid="dash-alarms-none">{t('dash.alarms.none')}</div>}
      <ul className="fw-dash-list" data-testid="dash-alarms">
        {list.slice(0, 10).map((a, i) => {
          const sev = chipSeverity(a.severity);
          return (
            <li key={i} data-severity={sev} data-kind={a.kind ?? ''}>
              {/* A chip with the severity on every line, then the sentence; the alarm's code is not shown (A-5005). */}
              <span className={`fw-sev fw-sev-${sev}`} data-testid="dash-alarm-sev">
                {t(`dash.sev.${sev}` as 'dash.sev.error')}
              </span>{' '}
              <button type="button" className="fw-linkbtn" onClick={() => wm.open({ kind: 'list', path: '/system/health' })} title={t('dash.alarms.open')}>
                <Text value={a.detail || kindWords(a.kind)} untrusted />
              </button>
            </li>
          );
        })}
      </ul>
    </>
  );
}

function PendingWidget() {
  const c = useCandidate();
  return (
    <div data-testid="dash-pending" data-pending={c.pending}>
      <p className="fw-dash-big">{c.pending}</p>
      <p className="fw-note">{c.pending ? t('dash.pending.some') : t('dash.pending.none')}</p>
    </div>
  );
}

function TalkersWidget({ on }: { on: boolean }) {
  const { byPath } = useSchema();
  const has = byPath.has('/firewall/connection');
  // A thousand connections a read: every 5 s is enough for a top-talkers list (A-4376).
  const r = useLive<{ rows?: Record<string, unknown>[] }>(has ? '/rest/firewall/connection?limit=1000' : null, on && has, 5000 * useContext(Cadence));
  if (!has) return <div className="fw-empty">{t('dash.none', { path: '/firewall/connection' })}</div>;
  const top = topTalkers(r.v?.rows ?? []);
  const busiest = Math.max(0, ...top.map((x) => x.bps));
  return (
    <>
      {r.err && <Alert type="warning" showIcon title={r.err} />}
      <p className="fw-note">{t('dash.talkers.about')}</p>
      <table className="fw-dash-table" data-testid="dash-talkers">
        <thead>
          <tr>
            <th scope="col">{t('dash.col.source')}</th>
            <th scope="col" className="fw-num">
              {t('dash.col.conns')}
            </th>
            <th scope="col" colSpan={2}>
              {t('dash.col.rate')}
            </th>
          </tr>
        </thead>
        <tbody>
          {top.map((x) => {
            const pct = busiest > 0 ? (x.bps / busiest) * 100 : 0;
            const rate = scaled('bit/s', x.bps, 1);
            return (
              <tr key={x.src} data-src={x.src}>
                <td className="fw-mono">
                  <button type="button" className="fw-link" onClick={() => openFirewall({ tab: 'conn', query: `src:${x.src}` })}>
                    <Text value={x.src} mono />
                  </button>
                </td>
                <td className="fw-num" title={x.conns === 1 ? t('dash.talkers.conn') : t('dash.talkers.conns', { n: x.conns })}>
                  {x.conns}
                </td>
                <td className="fw-mono fw-num fw-rate-num">{rate}</td>
                <td className="fw-rate-bar">
                  <Gauge pct={pct} label={t('dash.col.rate')} valueText={t('dash.talkers.bar', { src: x.src, rate, pct: Math.round(pct) })} level="none" testid="dash-talker-bar" />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </>
  );
}

function TrafficWidget({ name, on, width }: { name: string; on: boolean; width: number }) {
  return (
    <div onDoubleClick={() => openTraffic({ path: '/interface', name, sel: name })}>
      <TrafficPanel path="/interface" sel={name} name={name} on={on} width={width} height={220} />
    </div>
  );
}

function WidgetBody({ w, on, width }: { w: Widget; on: boolean; width: number }) {
  switch (w.type) {
    case 'system':
      return <SystemWidget on={on} />;
    case 'wan':
      return <WanWidget on={on} />;
    case 'alarms':
      return <AlarmsWidget on={on} />;
    case 'pending':
      return <PendingWidget />;
    case 'talkers':
      return <TalkersWidget on={on} />;
    case 'interfaces':
      return <InterfacesWidget on={on} />;
    case 'traffic':
      return <TrafficWidget name={w.name ?? ''} on={on} width={width} />;
  }
}

/** The user's stored layout, read once, saved after each change. */
function useLayout() {
  const [layout, setLayout] = useState<Layout | null>(null);
  const [note, setNote] = useState('');
  const [err, setErr] = useState('');
  useEffect(() => {
    get<{ dashboard?: string }>('/rest/system/user/ui-state')
      .then((s) => {
        const p = parseLayout(s.dashboard);
        if (s.dashboard && !p) setNote(t('dash.layout.unread'));
        else if (p && p.dropped) setNote(t('dash.layout.dropped', { n: p.dropped }));
        setLayout(p?.layout ?? DEFAULT_LAYOUT);
      })
      .catch((e: unknown) => {
        setErr(e instanceof Error ? e.message : String(e));
        setLayout(DEFAULT_LAYOUT);
      });
  }, []);
  const save = (l: Layout) => {
    setLayout(l);
    patch('/rest/system/user/ui-state', { dashboard: encodeLayout(l) }, { background: true })
      .then(() => setErr(''))
      .catch((e: unknown) => setErr(t('dash.layout.unsaved', { error: e instanceof Error ? e.message : String(e) })));
  };
  return { layout, save, note, err };
}

export function Dashboard({ winId, width }: { winId: number; width: number }) {
  const seen = useSeen(winId);
  const cadence = useCadence(winId);
  const { layout, save, note, err } = useLayout();
  const [editing, setEditing] = useState(false);
  const [trafficName, setTrafficName] = useState('');
  const grid = useRef<HTMLDivElement>(null);
  const { width: gw } = useSize(grid);
  const colW = Math.max(240, Math.floor(((gw || width) - 24) / 2));
  if (!layout) return <div className="fw-empty">{t('app.loading')}</div>;
  const add = (type: WidgetType) => save(addWidget(layout, type, type === 'traffic' ? trafficName.trim() : undefined));
  return (
    <Cadence.Provider value={cadence}>
    <div className="fw-dash" data-testid="dashboard" data-widgets={layout.widgets.length}>
      <div className="fw-toolbar">
        <span className="fw-grow" />
        {editing && (
          <Space>
            <Input size="small" placeholder={t('dash.traffic.name')} value={trafficName} onChange={(e) => setTrafficName(e.target.value)} className="fw-dash-name" data-testid="dash-traffic-name" />
            <Dropdown trigger={['click']} menu={{ items: WIDGET_TYPES.map((x) => ({ key: x, label: t(`dash.w.${x}` as 'dash.w.system'), disabled: x === 'traffic' && !trafficName.trim() })), onClick: ({ key }) => add(key as WidgetType) }}>
              <Button size="small" icon={<PlusOutlined />} data-testid="dash-add">
                {t('dash.add')}
              </Button>
            </Dropdown>
            <Button size="small" onClick={() => save(DEFAULT_LAYOUT)} data-testid="dash-reset">
              {t('dash.reset')}
            </Button>
          </Space>
        )}
        <Button size="small" type={editing ? 'primary' : 'default'} onClick={() => setEditing(!editing)} data-testid="dash-edit">
          {editing ? t('dash.done') : t('dash.edit')}
        </Button>
      </div>
      {note && <Alert type="warning" showIcon title={note} data-testid="dash-note" />}
      {err && <Alert type="error" showIcon title={err} data-testid="dash-error" />}
      <div className="fw-dash-grid" ref={grid}>
        {layout.widgets.map((w) => (
          <section key={w.id} className={`fw-dash-card${w.w === 2 ? ' fw-dash-wide' : ''}`} data-testid="dash-widget" data-type={w.type} data-id={w.id}>
            <header className="fw-dash-head">
              <span>{w.type === 'traffic' ? t('dash.w.traffic.of', { name: w.name ?? '' }) : t(`dash.w.${w.type}` as 'dash.w.system')}</span>
              {editing && (
                <span className="fw-dash-tools">
                  <Button size="small" type="text" icon={<ArrowUpOutlined />} aria-label={t('dash.up-one')} onClick={() => save(moveWidget(layout, w.id, -1))} />
                  <Button size="small" type="text" icon={<ArrowDownOutlined />} aria-label={t('dash.down-one')} onClick={() => save(moveWidget(layout, w.id, 1))} />
                  <Button size="small" type="text" icon={<ColumnWidthOutlined />} aria-label={t('dash.width')} onClick={() => save(resizeWidget(layout, w.id))} />
                  <Button size="small" type="text" danger icon={<CloseOutlined />} aria-label={t('dash.remove')} onClick={() => save(removeWidget(layout, w.id))} data-testid="dash-remove" />
                </span>
              )}
            </header>
            <div className="fw-dash-body" data-fw-scroll-stop="">
              <WidgetBody w={w} on={seen} width={w.w === 2 ? colW * 2 : colW - 16} />
            </div>
          </section>
        ))}
      </div>
    </div>
    </Cadence.Provider>
  );
}


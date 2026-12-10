import { useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from 'react';
import { Button, Popover, Tooltip } from 'antd';
import { CloseCircleFilled, InfoCircleOutlined, WarningFilled } from '@ant-design/icons';
import { schemaStore, useSchema } from '../api/stores';
import { t } from '../i18n';
import { scaled } from '../schema/status';
import { windowPathOf } from '../special/net/model';
import { Text } from '../text/Text';
import { wm } from '../wm/store';
import { livePause } from '../windows/live';
import { Tip, type TipRow } from './Tip';
import { acquireFeed, useTopFeed } from './feed';
import { fitParts, formatPct, formatUptime, MORE_W, pctLevel, type Level, type Part, type Wan } from './model';

// The top bar's live readings (06-webui.md, Top bar; A-4570 to A-4579): version and uptime, the load and memory
// meters, the hottest temperature, and each WAN with its state and rates. Each is a button that opens the window
// that holds more (Resources, or the interface), has its exact numbers in its tooltip, and says a high or critical
// level in words as well as colour. A part the box did not give is not drawn. What does not fit the bar's free room
// goes to a popover that holds all of them, and a phone shows only that.

const openResources = () => {
  if (schemaStore.get().byPath.has('/system/resource')) wm.open({ kind: 'object', path: '/system/resource', row: '' });
};

const bytes = (n: number) => scaled('bytes', n, 1);

function LevelMark({ level }: { level: Level }) {
  if (level === 'warning') return <WarningFilled className="fw-meter-mark" aria-hidden />;
  if (level === 'error') return <CloseCircleFilled className="fw-meter-mark" aria-hidden />;
  return null;
}

const levelWord = (l: Level) => (l === 'warning' ? ` ${t('top.level.warning')}` : l === 'error' ? ` ${t('top.level.error')}` : '');

function Meter(p: { id: string; name: string; value: string; pct?: number; level: Level; label: string; help: ReactNode; onClick: () => void }) {
  return (
    <Tooltip title={p.help}>
      <button type="button" className={`fw-meter fw-meter-${p.level}`} aria-label={`${p.label}${levelWord(p.level)}`} onClick={p.onClick} data-testid={p.id} data-value={p.value} data-level={p.level}>
        <span className="fw-meter-name">{p.name}</span>{' '}
        {p.pct !== undefined && (
          <span className="fw-meter-bar" aria-hidden>
            <span className="fw-meter-fill" style={{ width: `${Math.min(100, Math.max(0, p.pct))}%` }} />
          </span>
        )}
        <span className="fw-meter-value">{p.value}</span>
        <LevelMark level={p.level} />
      </button>
    </Tooltip>
  );
}

function WanChip({ w, id }: { w: Wan; id: string }) {
  const { byPath } = useSchema();
  const state = t(`top.wan.${w.state}` as 'top.wan.up');
  const rates = w.rx !== undefined && w.tx !== undefined ? { rx: scaled('bit/s', w.rx, 1), tx: scaled('bit/s', w.tx, 1) } : null;
  const label = `${w.name} ${state}${rates ? ` ↓${rates.rx} ↑${rates.tx}` : ''}`;
  return (
    <Tooltip title={<Tip head={t('tip.wan.head', { name: w.name, state })} rows={rates ? [{ name: t('tip.wan.rx'), value: rates.rx }, { name: t('tip.wan.tx'), value: rates.tx }] : undefined} hint={t('tip.wan.open')} />}>
      <button
        type="button"
        className={`fw-meter fw-wan fw-wan-${w.state}`}
        aria-label={label}
        data-testid={id}
        data-name={w.name}
        data-state={w.state}
        data-rx={w.rx ?? ''}
        data-tx={w.tx ?? ''}
        onClick={() => wm.open({ kind: 'object', path: windowPathOf({ type: w.type ?? '', owner: w.owner }, (p) => byPath.has(p)), row: w.name })}
      >
        <span className="fw-wan-dot" aria-hidden />
        <span className="fw-meter-name">
          <Text value={w.name} />
        </span>{' '}
        <span className="fw-wan-state">{state}</span>{' '}
        {rates && (
          <span className="fw-meter-value fw-mono">
            <span>↓</span>
            {rates.rx} <span>↑</span>
            {rates.tx}
          </span>
        )}
      </button>
    </Tooltip>
  );
}

interface Built {
  /** Display order. */
  order: string[];
  nodes: Record<string, ReactNode>;
  /** Importance order with the room each needs. */
  parts: Part[];
}

function useBuilt(prefix: string): Built {
  const d = useTopFeed();
  const nodes: Record<string, ReactNode> = {};
  const order: string[] = [];
  const parts: Part[] = [];
  const res = d.res;
  const push = (id: string, node: ReactNode) => {
    order.push(id);
    nodes[id] = node;
  };
  if (res?.version || res?.uptime !== undefined) {
    push(
      'vu',
      <span className="fw-vu" data-testid={`${prefix}vu`}>
        {res.version && (
          <span className="fw-vu-v" data-testid={`${prefix}version`}>
            <Text value={t('top.version', { v: res.version })} />
          </span>
        )}
        {res.uptime !== undefined && (
          <Tooltip title={t('top.uptime.help', { v: formatUptime(res.uptime) })}>
            <span className="fw-vu-up" data-testid={`${prefix}uptime`} data-seconds={Math.floor(res.uptime)} tabIndex={0}>
              {t('top.uptime', { v: formatUptime(res.uptime) })}
            </span>
          </Tooltip>
        )}
      </span>,
    );
  }
  if (res?.cpu) {
    const { cpu } = res;
    const n = formatPct(cpu.pct);
    const loadRows: TipRow[] = cpu.loads
      ? [
          { name: t('tip.cpu.load1'), value: cpu.loads[0].toFixed(2) },
          { name: t('tip.cpu.load5'), value: cpu.loads[1].toFixed(2) },
          { name: t('tip.cpu.load15'), value: cpu.loads[2].toFixed(2) },
        ]
      : [];
    const CORES = 16;
    const coreRows: TipRow[] = cpu.source === 'usage' && cpu.cores && cpu.cores.length > 1 ? cpu.cores.slice(0, CORES).map((c, i) => ({ name: t('tip.cpu.core', { i }), value: `${c.toFixed(1)} %` })) : [];
    const moreCores = cpu.source === 'usage' && cpu.cores && cpu.cores.length > CORES ? t('tip.cpu.more', { n: cpu.cores.length - CORES }) : '';
    const help = (
      <Tip
        head={t(cpu.source === 'usage' ? 'tip.cpu.usage' : 'tip.cpu.load', { n, count: cpu.count })}
        notes={[moreCores]}
        rows={[...coreRows, ...loadRows]}
        hint={t('tip.open.resources')}
      />
    );
    push(
      'cpu',
      <Meter
        id={`${prefix}cpu`}
        name={t('top.cpu')}
        value={`${n} %`}
        pct={cpu.pct}
        level={pctLevel(cpu.pct)}
        label={t(cpu.source === 'usage' ? 'top.cpu.label.usage' : 'top.cpu.label', { n })}
        help={help}
        onClick={openResources}
      />,
    );
  }
  if (res?.mem) {
    const { mem } = res;
    const n = formatPct(mem.pct);
    push(
      'mem',
      <Meter
        id={`${prefix}mem`}
        name={t('top.mem')}
        value={`${n} %`}
        pct={mem.pct}
        level={pctLevel(mem.pct)}
        label={t('top.mem.label', { n })}
        help={<Tip head={t('tip.mem.head', { n })} rows={[{ name: t('tip.mem.used'), value: bytes(mem.used) }, { name: t('tip.mem.total'), value: bytes(mem.total) }]} hint={t('tip.open.resources')} />}
        onClick={openResources}
      />,
    );
  }
  if (d.temp) {
    const tp = d.temp;
    const n = tp.value.toFixed(0);
    const limits = tp.warn !== undefined && tp.crit !== undefined ? t('top.temp.limits', { warn: tp.warn, crit: tp.crit }) : tp.warn !== undefined ? t('top.temp.limit.warn', { warn: tp.warn }) : tp.crit !== undefined ? t('top.temp.limit.crit', { crit: tp.crit }) : '';
    const sensors: TipRow[] = tp.all.slice(0, 12).map((x) => ({ name: x.sensor, value: `${x.value.toFixed(0)} °C`, mark: x.sensor === tp.sensor ? t('tip.temp.hottest') : undefined }));
    push(
      'temp',
      <Meter
        id={`${prefix}temp`}
        name={t('top.temp')}
        value={`${n} °C`}
        level={tp.level === 'none' ? 'ok' : tp.level}
        label={t('top.temp.label', { n })}
        help={<Tip head={t('tip.temp.head', { sensor: tp.sensor, n })} notes={[limits.trim()]} rows={sensors} hint={t('tip.open.resources')} />}
        onClick={openResources}
      />,
    );
  }
  const wans = d.wans ?? [];
  wans.forEach((w, i) => push(`wan${i}`, <WanChip key={w.name} w={w} id={`${prefix}wan`} />));

  // Importance: the load and memory, then the first WAN, the temperature, the other WANs, and last the version.
  const W = { cpu: 100, mem: 100, temp: 76 };
  // Text widths are estimated from the text (about 7 px a character at the bar's size).
  const vuW = 60 + (res?.version ? ('Version ' + res.version).length * 7 : 0);
  const wanW = (w: Wan) => 90 + w.name.length * 7 + (w.rx !== undefined ? 150 : 0);
  const want = ['cpu', 'mem', 'wan0', 'temp', ...wans.slice(1).map((_, i) => `wan${i + 1}`), 'vu'];
  for (const id of want) {
    if (!nodes[id]) continue;
    const w = id.startsWith('wan') ? wanW(wans[Number(id.slice(3))]) : id === 'vu' ? vuW : W[id as keyof typeof W];
    parts.push({ id, w: w + 8 });
  }
  return { order, nodes, parts };
}

/** The bar's free room, measured: it changes with the window, the density and what the other controls need. */
function useRoom(ref: React.RefObject<HTMLElement | null>): number {
  const [w, setW] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => setW(el.clientWidth));
    ro.observe(el);
    setW(el.clientWidth);
    return () => ro.disconnect();
  }, [ref]);
  return w;
}

/** The parts of the box's state in the top bar. It fills the bar's free space, so the controls after it stay put. */
export function TopStatus() {
  const ref = useRef<HTMLDivElement>(null);
  const room = useRoom(ref);
  const built = useBuilt('top-');
  const full = useBuilt('pop-');
  const [open, setOpen] = useState(false);
  const { byPath } = useSchema();
  const paused = useSyncExternalStore(livePause.subscribe, livePause.get);
  const fit = fitParts(room, built.parts);
  const shown = built.order.filter((id) => fit.shown.has(id));
  // The overflow button is there whenever a part is left out; with nothing yet read it is still there, closed.
  const overflow = fit.overflow || (built.order.length === 0 && room >= MORE_W);

  // Asked only while something is on show or the popover is open: a phone with the popover closed asks nothing.
  const have = { iface: byPath.has('/interface'), res: byPath.has('/system/resource'), sensors: byPath.has('/system/health/sensor-reading') };
  // The smallest part needs about 100 px: with less room than that, and the popover closed, there is nothing to draw.
  const wanted = (room === 0 || room >= 100 || open) && (have.iface || have.res || have.sensors);
  useEffect(() => {
    if (!wanted) return;
    return acquireFeed(have);
    // have's three flags are what change
  }, [wanted, have.iface, have.res, have.sensors]);

  return (
    <div className="fw-topstat" ref={ref} data-testid="top-status" data-shown={shown.join(' ')} data-room={room} data-paused={paused ? 'yes' : 'no'}>
      {shown.map((id) => (
        <span key={id} className="fw-topstat-item">
          {built.nodes[id]}
        </span>
      ))}
      {overflow && (
        <Popover
          trigger="click"
          open={open}
          onOpenChange={setOpen}
          placement="bottomRight"
          styles={{ root: { maxWidth: 'calc(100vw - 16px)' } }}
          classNames={{ root: 'fw-topstat-popover' }}
          title={t('top.more.title')}
          content={
            <div className="fw-topstat-pop" data-testid="top-more-pop">
              {full.order.length === 0 ? <p className="fw-note">{t('top.more.none')}</p> : full.order.map((id) => <div key={id}>{full.nodes[id]}</div>)}
              {paused && <p className="fw-note">{t('top.frozen')}</p>}
            </div>
          }
        >
          <Tooltip title={open ? undefined : t('top.more.help')}>
            <Button size="small" icon={<InfoCircleOutlined />} aria-label={t('top.more')} aria-expanded={open} aria-haspopup="dialog" data-testid="top-more" className="fw-topstat-more" />
          </Tooltip>
        </Popover>
      )}
    </div>
  );
}

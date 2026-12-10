import { useEffect, useMemo, useRef, useState } from 'react';
import { useSize } from '../../shell/Desktop';
import { Alert, Segmented } from 'antd';
import { rowPath } from '../../api/client';
import { useLive } from '../../api/useLive';
import { statusReply } from '../../api/statusreply';
import { useSession } from '../../api/session';
import { scaled } from '../../schema/status';
import { t } from '../../i18n';
import { Text } from '../../text/Text';
import { fetchHistory, historyPath, liveCols, RANGES, summary, type Cols, type RangeName } from './history';
import { TrafficGraph } from './TrafficGraph';
import { choice, rememberChoice } from '../../wm/viewopts';

// One interface's graph with its ranges: the Traffic tab of its window, and the Traffic graph window.

/** The row's own status, once a second, for its 5 minutes of rate-history, when no one passes it in. */
function useLiveHistory(path: string, sel: string, on: boolean) {
  const want = on && !!sel;
  // Pushed over the event socket while it is open (computed once a second for every window that shows it), polled
  // once a second while not (A-4737).
  const live = useLive<Record<string, unknown>>(want ? (path === '/interface' ? rowPath(path, sel) : `${rowPath(path, sel)}/status`) : null, want, 1000);
  const hist = useMemo(() => (live.v ? (statusReply(live.v)['rate-history'] ?? []) : null), [live.v]);
  return { hist, err: live.err };
}

export function TrafficPanel(p: { path: string; sel: string; name: string; live?: unknown; on: boolean; width: number; height: number; range?: RangeName; onRange?: (r: RangeName) => void }) {
  // An embedded panel opens at the range its user last chose in one (A-4891); a window gives its own.
  const [range, setRange] = useState<RangeName>(() => p.range ?? ((RANGES as readonly string[]).includes(choice<string>('panel', 'range')) ? choice<RangeName>('panel', 'range') : '5m'));
  const access = useSession().self?.access;
  const own = useLiveHistory(p.path, p.sel, p.on && range === '5m' && p.live === undefined);
  const [hist, setHist] = useState<Cols | null>(null);
  const [err, setErr] = useState('');
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    if (range !== '5m') return;
    setNow(Date.now());
  }, [range, p.live, own.hist]);

  useEffect(() => {
    if (!p.on || range === '5m' || !p.name) return;
    let stop = false;
    const load = async () => {
      try {
        const c = await fetchHistory(historyPath(p.path, access), p.name, range);
        if (!stop) {
          setHist(c);
          setErr('');
        }
      } catch (e) {
        if (!stop) setErr(e instanceof Error ? e.message : String(e));
      }
    };
    setHist(null);
    void load();
    // Each new interval is a new point: read again once one has passed.
    const id = setInterval(() => void load(), range === '1h' || range === '24h' ? 60_000 : 300_000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [p.on, p.path, p.name, range, access]);

  const cols = useMemo<Cols>(() => (range === '5m' ? liveCols(p.live !== undefined ? p.live : own.hist, now) : hist ?? { time: [], rx: [], tx: [], resolution: 60 }), [range, p.live, own.hist, hist, now]);
  const rx = summary(range === '5m' ? cols.rx : cols.rxMax ?? cols.rx);
  const tx = summary(range === '5m' ? cols.tx : cols.txMax ?? cols.tx);
  const pick = (r: RangeName) => {
    setRange(r);
    if (p.range === undefined) rememberChoice('panel', 'range', r);
    p.onRange?.(r);
  };
  const error = range === '5m' ? own.err : err;
  // The footnote's own height, measured: it wraps to more lines in a narrow window, and the graph gives way so the
  // note is never cut off at the bottom (M8-METAL-TRAFFICCLIP).
  const noteRef = useRef<HTMLDivElement>(null);
  const noteH = useSize(noteRef).height || 19;
  return (
    <div className="fw-traffic-panel" data-testid="traffic-panel" data-range={range}>
      <div className="fw-toolbar">
        <Segmented size="small" value={range} onChange={(v) => pick(v as RangeName)} options={RANGES.map((r) => ({ value: r, label: t(`traffic.range.${r}` as 'traffic.range.5m') }))} data-testid="traffic-range" />
        <span className="fw-grow" />
        <span className="fw-note fw-mono" data-testid="traffic-peaks">
          {t('traffic.peaks', { rx: scaled('bit/s', rx.peak, 1), tx: scaled('bit/s', tx.peak, 1) })}
        </span>
      </div>
      {error && <Alert type="warning" showIcon title={error} />}
      <TrafficGraph cols={cols} width={p.width} height={Math.max(100, p.height - 51 - noteH - (error ? 44 : 0))} />
      <div className="fw-note" data-testid="traffic-source" ref={noteRef}>
        {range === '5m' ? t('traffic.src.live') : t('traffic.src.history', { res: cols.resolution === 60 ? t('traffic.res.minute') : t('traffic.res.5min'), kept: cols.kept === 'disk' ? t('traffic.kept.disk') : cols.kept === 'memory' ? t('traffic.kept.memory') : '' })}
        {cols.note && (
          <span className="fw-warn-text" data-testid="traffic-note">
            {' '}
            <Text value={cols.note} />
          </span>
        )}
      </div>
    </div>
  );
}

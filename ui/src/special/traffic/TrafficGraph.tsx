import { useEffect, useRef } from 'react';
import { effectiveZone } from '../../tz/time';
import { useZone } from '../../tz/zonepref';
import uPlot from 'uplot';
import 'uplot/dist/uPlot.min.css';
import { scaled } from '../../schema/status';
import type { Cols } from './history';

// The full graph (06-webui.md: "rate over 5 minutes, 1 hour, 24 hours, 7 days or 30 days, with hover for exact
// values"): uPlot, RX and TX as two lines, a gap drawn as a gap. Colours come from the theme's tokens, so the
// lines read in light and dark; RX and TX also differ by dash, so neither is told by colour alone.

const fmt = (v: number | null | undefined) => (v === null || v === undefined ? '–' : scaled('bit/s', v, 1));

function token(el: HTMLElement, name: string, fallback: string) {
  return getComputedStyle(el).getPropertyValue(name).trim() || fallback;
}

export function TrafficGraph({ cols, width, height, testid = 'traffic-graph' }: { cols: Cols; width: number; height: number; testid?: string }) {
  const box = useRef<HTMLDivElement>(null);
  const plot = useRef<uPlot | null>(null);
  const zone = effectiveZone();
  useZone();

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const axis = token(el, '--fw-graph-axis', '#888');
    const grid = token(el, '--fw-graph-grid', 'rgba(128,128,128,0.2)');
    const opts: uPlot.Options = {
      width: Math.max(120, width),
      height: Math.max(80, height),
      tzDate: (ts) => uPlot.tzDate(new Date(ts * 1e3), zone),
      scales: { x: { time: true }, y: { range: (_u, _min, max) => [0, Math.max(1, max * 1.1)] } },
      series: [
        {},
        { label: 'RX', stroke: token(el, '--fw-graph-rx', '#2f7ed8'), width: 1.5, value: (_u, v) => fmt(v), spanGaps: false },
        { label: 'TX', stroke: token(el, '--fw-graph-tx', '#d9822b'), width: 1.5, dash: [6, 3], value: (_u, v) => fmt(v), spanGaps: false },
      ],
      axes: [
        { stroke: axis, grid: { stroke: grid, width: 1 }, ticks: { stroke: grid } },
        { stroke: axis, grid: { stroke: grid, width: 1 }, ticks: { stroke: grid }, size: 78, values: (_u, vals) => vals.map((v) => fmt(v)) },
      ],
      cursor: { drag: { x: false, y: false } },
      legend: { show: true, live: true },
    };
    plot.current = new uPlot(opts, [cols.time, cols.rx, cols.tx] as uPlot.AlignedData, el);
    return () => {
      plot.current?.destroy();
      plot.current = null;
    };
    // The plot is made again when the display zone changes, as its axis is drawn in it; data and size are given below.
  }, [zone]);

  useEffect(() => {
    plot.current?.setData([cols.time, cols.rx, cols.tx] as uPlot.AlignedData);
  }, [cols]);
  useEffect(() => {
    plot.current?.setSize({ width: Math.max(120, width), height: Math.max(80, height) });
  }, [width, height]);

  return <div className="fw-graph" ref={box} data-testid={testid} data-points={cols.time.length} data-known={cols.rx.filter((v) => v !== null).length} />;
}

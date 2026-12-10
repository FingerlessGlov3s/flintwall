import { useEffect, useRef } from 'react';
import uPlot from 'uplot';
import 'uplot/dist/uPlot.min.css';
import { store } from './data';
import { usePrefs } from './prefs';
import { useSize } from './useSize';

const POINTS = 300;
const LEGEND = 30;

export default function GraphWindow() {
  const [wrap, size] = useSize<HTMLDivElement>();
  const host = useRef<HTMLDivElement>(null);
  const plot = useRef<uPlot | null>(null);
  const { theme } = usePrefs();
  const data = useRef<[number[], number[], number[]] | null>(null);
  if (!data.current) {
    const now = Math.floor(Date.now() / 1000);
    const xs: number[] = [];
    const a: number[] = [];
    const b: number[] = [];
    for (let i = 0; i < POINTS; i++) {
      xs.push(now - POINTS + i);
      a.push(500 + 300 * Math.sin(i / 17) + 90 * Math.sin(i / 3));
      b.push(90 + 50 * Math.cos(i / 23) + 20 * Math.sin(i / 5));
    }
    data.current = [xs, a, b];
  }

  // Recreated on a theme change, since uPlot's axis colours are canvas state.
  useEffect(() => {
    const dark = theme === 'dark';
    const line = dark ? '#252c34' : '#e7eaee';
    const axis = { stroke: dark ? '#a4b0bc' : '#515d69', grid: { stroke: line, width: 1 }, ticks: { stroke: line, width: 1 } };
    const u = new uPlot(
      {
        width: Math.max(size.width, 100),
        height: Math.max(size.height - LEGEND, 60),
        series: [
          {},
          { label: 'RX Mb/s', stroke: dark ? '#62aef5' : '#0f5fb8', width: 1.25, fill: dark ? 'rgba(98,174,245,0.12)' : 'rgba(15,95,184,0.08)' },
          { label: 'TX Mb/s', stroke: dark ? '#ff9a4d' : '#b0480b', width: 1.25, dash: [4, 3] },
        ],
        axes: [axis, axis],
        cursor: { drag: { x: true, y: false } },
      },
      data.current!,
      host.current!,
    );
    plot.current = u;
    return () => {
      u.destroy();
      plot.current = null;
    };
    // Size is applied by the effect below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [theme]);

  useEffect(() => {
    if (size.width > 0 && size.height > 0) plot.current?.setSize({ width: size.width, height: Math.max(size.height - LEGEND, 60) });
  }, [size]);

  // At most once a second, like every other live view.
  useEffect(
    () =>
      store.subscribe(() => {
        const d = data.current!;
        const rows = store.getRows();
        const sample = rows[store.getTick() % rows.length];
        d[0].push(d[0][d[0].length - 1] + 1);
        d[1].push(sample.rx / 1e6);
        d[2].push(sample.tx / 1e6);
        if (d[0].length > POINTS) d.forEach((s) => s.shift());
        plot.current?.setData(d);
      }),
    [],
  );

  return (
    <div ref={wrap} className="fw-fill" data-testid="graph-window">
      <div ref={host} />
    </div>
  );
}

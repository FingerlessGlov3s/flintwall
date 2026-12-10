import { useEffect, useMemo, useRef } from 'react';

// Small graphs (06-webui.md, Live throughput): a software canvas each (willReadFrequently, the UI spike's largest
// speedup), RX and TX as two lines, redrawn only when their points change, which is at most once a second, and
// only while drawn: a list's rows are virtual, so a row out of sight has no canvas.

export interface Pair {
  rx: number[];
  tx: number[];
}

/** rate-history's points as two series; anything not a number is left out. */
export function pairOf(hist: unknown): Pair {
  const h = Array.isArray(hist) ? (hist as { rx?: unknown; tx?: unknown }[]) : [];
  return { rx: h.map((p) => (typeof p?.rx === 'number' ? p.rx : 0)), tx: h.map((p) => (typeof p?.tx === 'number' ? p.tx : 0)) };
}

export function Spark2({ pair, width = 120, height = 20, testid = 'spark2' }: { pair: Pair; width?: number; height?: number; testid?: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const c = ref.current;
    const g = c?.getContext('2d', { willReadFrequently: true });
    if (!c || !g) return;
    g.clearRect(0, 0, c.width, c.height);
    const n = Math.max(pair.rx.length, pair.tx.length);
    if (n < 2) return;
    const max = Math.max(1, ...pair.rx, ...pair.tx);
    const cs = getComputedStyle(c);
    const line = (pts: number[], colour: string, dash: number[]) => {
      g.strokeStyle = colour;
      g.setLineDash(dash);
      g.lineWidth = 1;
      g.beginPath();
      pts.forEach((p, i) => {
        const x = (i / (n - 1)) * (c.width - 1);
        const y = c.height - 1 - (p / max) * (c.height - 2);
        if (i === 0) g.moveTo(x, y);
        else g.lineTo(x, y);
      });
      g.stroke();
    };
    line(pair.rx, cs.getPropertyValue('--fw-graph-rx').trim() || cs.color, []);
    line(pair.tx, cs.getPropertyValue('--fw-graph-tx').trim() || cs.color, [3, 2]);
  }, [pair, width, height]);
  return <canvas ref={ref} width={width} height={height} className="fw-spark2" data-testid={testid} data-points={Math.max(pair.rx.length, pair.tx.length)} role="img" aria-label={`RX and TX, ${pair.rx.length} samples`} />;
}

// A long list's rows come without rate-history (the core leaves it out past a few rows, A-4113), so their graph is
// the rates the list polls, kept here by row for as long as the page is open: 5 minutes of them.
const KEEP = 300;
const byRow = new Map<string, { rx: number[]; tx: number[]; at: number }>();

/** The row's graph: its own rate-history when the core sent it, else what the list's polls gathered. */
export function rowPair(key: string, hist: unknown, rx: unknown, tx: unknown, now = Date.now()): Pair {
  if (Array.isArray(hist) && hist.length) return pairOf(hist);
  let r = byRow.get(key);
  if (!r) {
    r = { rx: [], tx: [], at: 0 };
    byRow.set(key, r);
  }
  // Once a second at most: a row drawn twice for one poll does not add a point twice.
  if (typeof rx === 'number' && typeof tx === 'number' && now - r.at >= 900) {
    r.rx = [...r.rx.slice(-(KEEP - 1)), rx];
    r.tx = [...r.tx.slice(-(KEEP - 1)), tx];
    r.at = now;
  }
  return { rx: r.rx, tx: r.tx };
}

/** A list row's small graph, from the row's status as the list last polled it. */
export function RowGraph({ k, st }: { k: string; st?: Record<string, unknown> }) {
  const pair = useMemo(() => rowPair(k, st?.['rate-history'], st?.['rx-rate'], st?.['tx-rate']), [k, st]);
  return <Spark2 pair={pair} testid="row-graph" />;
}
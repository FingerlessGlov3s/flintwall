import { useEffect, useRef } from 'react';
import { scaled } from '../schema/status';
import type { StatusMeta } from '../schema/types';

// Live rates from counters: a counter of bytes, bits or packets read twice is a rate (06-webui.md, Live
// throughput). The window keeps what it has polled since it opened; a graph of the last hour or day needs the
// on-box history, which the core does not serve yet (M8-2-HISTORY).

export interface Sample {
  at: number;
  values: Record<string, unknown>;
}

export interface Series {
  label: string;
  unit: string;
  /** Rates per second, oldest first. */
  points: number[];
  now: string;
}

const RATE_UNIT: Record<string, string> = { bytes: 'bit/s', bits: 'bit/s', packets: 'packet/s' };

/** The counters a rate can be made of, and their rates over the samples. A counter that went down was reset. */
export function trafficSeries(status: StatusMeta[], samples: Sample[]): Series[] {
  const out: Series[] = [];
  for (const s of status) {
    if (s.type.kind !== 'counter' || !RATE_UNIT[s.type.unit ?? '']) continue;
    const points: number[] = [];
    for (let i = 1; i < samples.length; i++) {
      const a = samples[i - 1].values[s.name];
      const b = samples[i].values[s.name];
      const dt = (samples[i].at - samples[i - 1].at) / 1000;
      if (typeof a !== 'number' || typeof b !== 'number' || dt <= 0 || b < a) continue;
      points.push(((b - a) * (s.type.unit === 'bytes' ? 8 : 1)) / dt);
    }
    const unit = RATE_UNIT[s.type.unit ?? ''];
    out.push({ label: s.name, unit, points, now: points.length ? scaled(unit, points[points.length - 1]) : '–' });
  }
  return out;
}

/**
 * A small graph on a canvas, as the UI spike found fastest (willReadFrequently software canvas). It draws only
 * when its points change, which is at most once a second.
 */
export function Spark({ points, unit, width = 220, height = 28 }: { points: number[]; unit: string; width?: number; height?: number }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const c = ref.current;
    const g = c?.getContext('2d', { willReadFrequently: true });
    if (!c || !g) return;
    g.clearRect(0, 0, c.width, c.height);
    if (points.length < 2) return;
    const max = Math.max(...points, 1);
    g.strokeStyle = getComputedStyle(c).color;
    g.lineWidth = 1;
    g.beginPath();
    points.forEach((p, i) => {
      const x = (i / (points.length - 1)) * (c.width - 1);
      const y = c.height - 1 - (p / max) * (c.height - 2);
      if (i === 0) g.moveTo(x, y);
      else g.lineTo(x, y);
    });
    g.stroke();
  }, [points]);
  return <canvas ref={ref} width={width} height={height} className="fw-spark" role="img" aria-label={`${points.length} samples, ${unit}`} />;
}

import { memo, useLayoutEffect, useRef } from 'react';
import { HISTORY, store, type Row } from './data';
import { usePrefs } from './prefs';

const flags = new URLSearchParams(location.search);
// Virtual rows mount constantly, and each GPU-backed canvas is costly to create and
// composite. Software canvases took a 4x throttled scroll from 25 to 125 fps, so they
// are the default here. gpucanvas brings the old way back, for RESULTS.md's comparison.
const SOFT = !flags.has('gpucanvas');
const NO_SPARK = flags.has('nospark');

const buf = new Float32Array(HISTORY);
const CSS_W = 80;

// Canvas: the spec says small graphs draw to canvas, at most once a second,
// and only while visible. A virtual table only mounts visible rows, and this
// effect only runs when the row object changes, so it costs nothing otherwise.
export const Spark = memo(function Spark({ row }: { row: Row }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const { theme, density } = usePrefs();
  const h = density === 'compact' ? 16 : 20;
  useLayoutEffect(() => {
    const cv = ref.current;
    if (!cv) return;
    const dpr = window.devicePixelRatio || 1;
    const pw = Math.round(CSS_W * dpr);
    const ph = Math.round(h * dpr);
    if (cv.width !== pw) cv.width = pw;
    if (cv.height !== ph) cv.height = ph;
    const c = (SOFT ? cv.getContext('2d', { willReadFrequently: true }) : cv.getContext('2d'))!;
    c.clearRect(0, 0, pw, ph);
    store.history(row.id, buf);
    c.beginPath();
    for (let i = 0; i < HISTORY; i++) {
      const x = (i / (HISTORY - 1)) * (pw - 1);
      const y = ph - 1 - buf[i] * (ph - 2);
      if (i === 0) c.moveTo(x, y);
      else c.lineTo(x, y);
    }
    const colour = theme === 'dark' ? '#62aef5' : '#0f5fb8';
    c.strokeStyle = colour;
    c.lineWidth = dpr;
    c.stroke();
    c.lineTo(pw - 1, ph);
    c.lineTo(0, ph);
    c.closePath();
    c.fillStyle = colour;
    c.globalAlpha = 0.16;
    c.fill();
    c.globalAlpha = 1;
  }, [row, theme, h]);
  if (NO_SPARK) return null;
  return <canvas ref={ref} className="fw-spark" aria-hidden="true" />;
});

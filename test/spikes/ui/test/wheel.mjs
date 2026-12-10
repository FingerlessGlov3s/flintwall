// A real mouse wheel, not a scrollTop assignment. Each frame checks that rows cover
// the viewport, because a virtual list can scroll ahead of its rows and show blanks.
// This sees what the main thread has rendered. It can't see a compositor that has
// scrolled further than that, so a clean result here doesn't rule that out.
import { mkdirSync, writeFileSync } from 'node:fs';
import { open, setMode, start } from './lib.mjs';

const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd', 'antd-tanstack', 'mantine'];
mkdirSync('test/results', { recursive: true });
const env = await start();
const out = [];

const watch = (ms) => new Promise((done) => {
  const win = document.querySelector('[data-kind="conn"]');
  const holder = win.querySelector('.ant-table-tbody-virtual-holder, .fw-grid');
  const antd = holder.matches('.ant-table-tbody-virtual-holder');
  const head = win.querySelector(antd ? '.ant-table-thead tr' : '.fw-grid-head').getBoundingClientRect();
  const hr = holder.getBoundingClientRect();
  const top = Math.max(hr.top, head.bottom);
  const bottom = hr.top + holder.clientHeight;
  const stamps = [];
  let frames = 0;
  let blank = 0;
  let worstGap = 0;
  const startTop = holder.scrollTop;
  const begin = performance.now();
  const frame = (t) => {
    stamps.push(t);
    frames++;
    const rows = [...win.querySelectorAll(antd ? '.ant-table-row' : '.fw-grid-row')].map((r) => r.getBoundingClientRect());
    const first = Math.min(...rows.map((r) => r.top));
    const last = Math.max(...rows.map((r) => r.bottom));
    const gap = Math.max(first - top, bottom - last, 0);
    if (gap > 1 && holder.scrollTop + holder.clientHeight < holder.scrollHeight - 2) {
      blank++;
      worstGap = Math.max(worstGap, gap);
    }
    if (t - begin < ms) requestAnimationFrame(frame);
    else done({ frames, blank, worstGap: Math.round(worstGap), scrolled: Math.round(holder.scrollTop - startTop), stamps });
  };
  requestAnimationFrame(frame);
});

for (const v of variants) {
  for (const delta of [120, 600]) {
    const results = [];
    for (let run = 1; run <= 3; run++) {
      const s = await open(env, v);
      await setMode(s.page, 'light', 'compact');
      await s.page.waitForSelector('[data-kind="conn"] [data-testid="grid"]');
      await s.page.locator('[data-kind="conn"] [data-testid="win-max"]').click();
      await s.page.waitForTimeout(300);
      const box = await s.page.locator('[data-kind="conn"] [data-testid="grid"]').boundingBox();
      await s.page.mouse.move(box.x + 300, box.y + 300);
      const measuring = s.page.evaluate(watch, 6000);
      const until = Date.now() + 6000;
      while (Date.now() < until) await s.page.mouse.wheel(0, delta);
      const r = await measuring;
      const d = r.stamps.slice(1).map((t, i) => t - r.stamps[i]).slice(3).sort((a, b) => a - b);
      results.push({ medianFps: +(1000 / d[Math.floor(d.length / 2)]).toFixed(1), p5Fps: +(1000 / d[Math.floor(d.length * 0.95)]).toFixed(1), worstMs: +d[d.length - 1].toFixed(1), frames: r.frames, blankFrames: r.blank, worstGapPx: r.worstGap, scrolled: r.scrolled, csp: s.log.csp.length });
      await s.close();
    }
    out.push({ variant: v, deltaPx: delta, results });
    console.log(v.padEnd(14), `wheel ${delta}`.padEnd(10), results.map((x) => `med ${x.medianFps} p5 ${x.p5Fps} worst ${x.worstMs}ms blank ${x.blankFrames}/${x.frames} gap ${x.worstGapPx}px scrolled ${x.scrolled}`).join(' | '));
  }
}
await env.stop();
writeFileSync('test/results/wheel.json', JSON.stringify(out, null, 2));

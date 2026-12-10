// Frame rate: requestAnimationFrame timing inside the page, during a programmatic
// scroll of the 10,000-row table, with the live timer running at 500 rows a second.
//
//   node test/fps.mjs [--runs=3] [--secs=10] [--only=antd,mantine] [--suite=main,fling,windows,sort,throttle,controls]
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { COMBOS, median, open, pct, setMode, settle, start } from './lib.mjs';

const arg = (name, def) => {
  const a = process.argv.find((x) => x.startsWith(`--${name}=`));
  return a ? a.slice(a.indexOf('=') + 1) : def;
};
const RUNS = Number(arg('runs', 3));
const SECS = Number(arg('secs', 10));
const VARIANTS = arg('only', 'antd,antd-tanstack,mantine').split(',');
const SUITES = arg('suite', 'controls,main,fling,windows,sort,throttle').split(',');
// Space-separated, in one argument, for flags such as --disable-gpu-vsync.
const OUT = arg('out', 'test/results/fps.jsonl');
const HEADED = arg('headed', '') === '1';
// Experiments: extra URL flags, a label for them, fewer modes, and main-thread metrics.
const QUERY = arg('query', '');
const TAG = arg('tag', '');
const MODES = COMBOS.slice(0, Number(arg('combos', 4)));
const METRICS = arg('metrics', '') === '1';
const WINDOW_SHAPES = arg('windows', 'both') === '20' ? [[20, 0, '20 live tables']] : [[20, 0, '20 live tables'], [10, 10, '10 tables, 10 graphs']];
const q = (base = '') => [base, QUERY].filter(Boolean).join('&');
const EXTRA_ARGS = arg('chromeargs', '').split(' ').filter(Boolean);
mkdirSync('test/results', { recursive: true });

// Runs in the page. Moves the top grid by `step` px each frame, reversing at the ends.
const benchInPage = async ({ ms, pxPerSec, step, burnMs, blank }) => {
  const stamps = [];
  const spike = window.__spike;
  const wins = [...document.querySelectorAll('[data-kind="conn"]')].sort((a, b) => Number(b.style.zIndex) - Number(a.style.zIndex));
  const holder = blank ? null : wins[0]?.querySelector('.ant-table-tbody-virtual-holder, .fw-grid');
  if (!blank && !holder) throw new Error('no grid');
  const rowsSel = '.ant-table-row, .fw-grid-row';
  const firstText = () => wins[0]?.querySelector(rowsSel)?.textContent ?? '';
  const t0Text = firstText();
  const startTick = spike?.store.getTick() ?? 0;
  const startTop = holder?.scrollTop ?? 0;
  let longTasks = 0;
  let longTaskMs = 0;
  const po = new PerformanceObserver((l) => {
    for (const e of l.getEntries()) {
      longTasks++;
      longTaskMs += e.duration;
    }
  });
  try { po.observe({ type: 'longtask' }); } catch { /* not available */ }
  let distinctFirst = new Set();
  let maxRows = 0;
  let dir = 1;
  let last = 0;
  await new Promise((done) => {
    const begin = performance.now();
    const frame = (t) => {
      const dt = last ? t - last : 16.7;
      last = t;
      stamps.push(t);
      if (burnMs) {
        const end = performance.now() + burnMs;
        while (performance.now() < end);
      }
      if (holder) {
        // Fling: a fixed jump per frame. Otherwise a fixed speed, whatever the refresh rate.
        const move = step ?? (pxPerSec * dt) / 1000;
        let next = holder.scrollTop + move * dir;
        if (next >= holder.scrollHeight - holder.clientHeight - 1) dir = -1;
        if (next <= 0 && dir < 0) dir = 1;
        holder.scrollTop = next;
        if (stamps.length % 15 === 0) {
          distinctFirst.add(firstText());
          maxRows = Math.max(maxRows, wins[0].querySelectorAll(rowsSel).length);
        }
      }
      if (t - begin < ms) requestAnimationFrame(frame);
      else done();
    };
    requestAnimationFrame(frame);
  });
  po.disconnect();
  return {
    stamps,
    ticks: (spike?.store.getTick() ?? 0) - startTick,
    scrolled: Math.abs((holder?.scrollTop ?? 0) - startTop),
    distinctFirst: distinctFirst.size,
    changed: firstText() !== t0Text,
    maxRows,
    longTasks,
    longTaskMs: Math.round(longTaskMs),
  };
};

function stats(res) {
  // Drop the first frames: they include whatever ran before the loop began.
  const d = res.stamps.slice(1).map((t, i) => t - res.stamps[i]).slice(3);
  const sorted = [...d].sort((a, b) => a - b);
  const span = res.stamps[res.stamps.length - 1] - res.stamps[0];
  return {
    frames: d.length,
    avgFps: +((res.stamps.length - 1) / (span / 1000)).toFixed(1),
    medianFps: +(1000 / pct(sorted, 50)).toFixed(1),
    p5Fps: +(1000 / pct(sorted, 95)).toFixed(1),
    p1Fps: +(1000 / pct(sorted, 99)).toFixed(1),
    worstMs: +sorted[sorted.length - 1].toFixed(1),
    over17ms: d.filter((x) => x > 17).length,
    pctOver17ms: +((d.filter((x) => x > 17).length / d.length) * 100).toFixed(2),
    over20ms: d.filter((x) => x > 20).length,
    over33ms: d.filter((x) => x > 33.4).length,
    over50ms: d.filter((x) => x > 50).length,
    ticks: res.ticks,
    scrolled: Math.round(res.scrolled),
    distinctFirst: res.distinctFirst,
    maxRowsInDom: res.maxRows,
    longTasks: res.longTasks,
    longTaskMs: res.longTaskMs,
    perFrame: res.perFrame,
  };
}

function record(row) {
  if (TAG) row.tag = TAG;
  appendFileSync(OUT, `${JSON.stringify(row)}\n`);
  const s = row.stats;
  console.log(`${row.suite.padEnd(9)} ${row.variant.padEnd(14)} ${String(row.label).padEnd(32)} run${row.run}: med ${s.medianFps} p5 ${s.p5Fps} avg ${s.avgFps} worst ${s.worstMs}ms ${s.perFrame ? JSON.stringify(s.perFrame) + ' ' : ''}>17ms:${s.pctOver17ms}% >33ms:${s.over33ms} >50ms:${s.over50ms} ticks:${s.ticks} rows:${s.maxRowsInDom} csp:${row.csp}`);
}

const env = await start({ headless: !HEADED, args: EXTRA_ARGS });
async function bench(page, o) {
  const opts = { ms: SECS * 1000, pxPerSec: 2880, burnMs: 0, blank: false, ...o };
  if (!METRICS) return page.evaluate(benchInPage, opts);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('Performance.enable');
  const read = async () => Object.fromEntries((await cdp.send('Performance.getMetrics')).metrics.map((m) => [m.name, m.value]));
  const a = await read();
  const res = await page.evaluate(benchInPage, opts);
  const b = await read();
  const n = Math.max(1, res.stamps.length);
  const per = (k) => +(((b[k] - a[k]) * 1000) / n).toFixed(2);
  res.perFrame = { scriptMs: per('ScriptDuration'), layoutMs: per('LayoutDuration'), styleMs: per('RecalcStyleDuration'), taskMs: per('TaskDuration'), layers: b.LayerCount ?? null, nodes: b.Nodes };
  return res;
}

async function readyGrid(page) {
  await page.waitForSelector('[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid', { timeout: 30000 });
  await settle(page, 10);
}

/** Opens one maximised grid, the case the spec's 35 rows refers to. */
async function maximised(s) {
  await readyGrid(s.page);
  await s.page.locator('[data-kind="conn"] [data-testid="win-max"]').first().click();
  await s.page.waitForTimeout(300);
}

async function openMany(page, tables, graphs) {
  await page.evaluate(([t, g]) => {
    const { wm } = window.__spike;
    wm.closeAll();
    for (let i = 0; i < g; i++) wm.open('graph', { x: 12 + i * 22, y: 12 + i * 18, w: 420, h: 240 });
    for (let i = 0; i < t; i++) wm.open('conn', { x: 40 + i * 24, y: 30 + i * 20, w: 900, h: 400 });
  }, [tables, graphs]);
  await page.waitForFunction((n) => document.querySelectorAll('[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid').length === n, tables, { timeout: 60000 });
  await page.waitForTimeout(1200);
}

// Controls. Tests must be able to fail: a busy frame must read as a slow one, and an
// idle page shows what this browser's rAF can do at all.
if (SUITES.includes('controls')) {
  for (let run = 1; run <= RUNS; run++) {
    const blank = await open(env, 'antd', { query: 'empty&still' });
    await settle(blank.page, 20);
    record({ suite: 'control', variant: 'antd', label: 'empty webtop, no updates, no scroll', run, csp: blank.log.csp.length, stats: stats(await bench(blank.page, { blank: true })) });
    record({ suite: 'control', variant: 'antd', label: 'empty webtop, 25 ms busy every frame', run, csp: blank.log.csp.length, stats: stats(await bench(blank.page, { blank: true, burnMs: 25 })) });
    await blank.close();
  }
}

for (const variant of VARIANTS) {
  if (SUITES.includes('main')) {
    for (const [theme, density] of MODES) {
      for (let run = 1; run <= RUNS; run++) {
        const s = await open(env, variant, { query: q() });
        await setMode(s.page, theme, density);
        await maximised(s);
        const st = stats(await bench(s.page, {}));
        record({ suite: 'main', variant, theme, density, label: `${theme}/${density} maximised`, run, csp: s.log.csp.length, errors: s.log.console.length + s.log.pageErrors.length, stats: st });
        await s.close();
      }
    }
  }
  if (SUITES.includes('fling')) {
    for (const [theme, density] of [['light', 'compact'], ['dark', 'comfortable']]) {
      for (let run = 1; run <= RUNS; run++) {
        const s = await open(env, variant);
        await setMode(s.page, theme, density);
        await maximised(s);
        // 1,200 px a frame: nearly every row on screen is replaced in every frame.
        const st = stats(await bench(s.page, { step: 1200 }));
        record({ suite: 'fling', variant, theme, density, label: `${theme}/${density} 1200 px/frame`, run, csp: s.log.csp.length, errors: s.log.console.length + s.log.pageErrors.length, stats: st });
        await s.close();
      }
    }
  }
  if (SUITES.includes('windows')) {
    for (const [tables, graphs, name] of WINDOW_SHAPES) {
      for (const [theme, density] of MODES) {
        for (let run = 1; run <= RUNS; run++) {
          const s = await open(env, variant, { query: q('empty') });
          await setMode(s.page, theme, density);
          await openMany(s.page, tables, graphs);
          const st = stats(await bench(s.page, {}));
          record({ suite: 'windows', variant, theme, density, tables, graphs, label: `${name} ${theme}/${density}`, run, csp: s.log.csp.length, errors: s.log.console.length + s.log.pageErrors.length, stats: st });
          await s.close();
        }
      }
    }
  }
  if (SUITES.includes('sort')) {
    for (let run = 1; run <= RUNS; run++) {
      const s = await open(env, variant);
      await maximised(s);
      // Sort by RX, so each update re-sorts 10,000 rows. The spec asks for this.
      await s.page.locator('[data-kind="conn"] .ant-table-thead th, [data-kind="conn"] [role="columnheader"]').filter({ hasText: /^RX/ }).click();
      await s.page.waitForTimeout(1500);
      const st = stats(await bench(s.page, {}));
      record({ suite: 'sort', variant, label: 'sorted by RX, compact', run, csp: s.log.csp.length, stats: st });
      await s.close();
    }
  }
  if (SUITES.includes('throttle')) {
    for (const rate of arg('rates', '4,6').split(',').map(Number)) {
      for (let run = 1; run <= RUNS; run++) {
        const s = await open(env, variant, { query: q() });
        await maximised(s);
        const cdp = await s.ctx.newCDPSession(s.page);
        await cdp.send('Emulation.setCPUThrottlingRate', { rate });
        await s.page.waitForTimeout(500);
        const st = stats(await bench(s.page, {}));
        record({ suite: 'throttle', variant, label: `${rate}x CPU throttle, compact`, run, csp: s.log.csp.length, stats: st });
        await s.close();
      }
    }
  }
}
await env.stop();
writeFileSync('test/results/fps.done', new Date().toISOString());
export { median };

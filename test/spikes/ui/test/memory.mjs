// Memory after an hour-equivalent of updates, with time SPED UP: 3,600 ticks are
// run back to back, one per animation frame, instead of one a second. Every tick
// still goes through React and paints, and the grid scrolls so rows mount and unmount.
//
// What that misses: anything that depends on real elapsed time, such as idle GC.
// `--real=600` runs real-time ticks for that many seconds instead, as a cross-check.
import { execSync } from 'node:child_process';
import { appendFileSync, mkdirSync } from 'node:fs';
import { open, settle, start } from './lib.mjs';

const arg = (name, def) => {
  const a = process.argv.find((x) => x.startsWith(`--${name}=`));
  return a ? a.slice(a.indexOf('=') + 1) : def;
};
const VARIANTS = arg('only', 'antd,antd-tanstack,mantine').split(',');
const TICKS = Number(arg('ticks', 3600));
const REAL = Number(arg('real', 0));
const WINDOWS = Number(arg('windows', 0));
const STEP = Number(arg('sample', 600));
const OUT = arg('out', 'test/results/memory.jsonl');
mkdirSync('test/results', { recursive: true });

const env = await start();

function rendererMemory(pid) {
  try {
    const out = execSync(`powershell -NoProfile -Command "(Get-Process -Id ${pid}).WorkingSet64; (Get-Process -Id ${pid}).PrivateMemorySize64"`, { encoding: 'utf8' }).trim().split(/\s+/).map(Number);
    return { workingSetMB: +(out[0] / 1048576).toFixed(1), privateMB: +(out[1] / 1048576).toFixed(1) };
  } catch {
    return {};
  }
}

for (const variant of VARIANTS) {
  const s = await open(env, variant, { query: REAL ? '' : 'still' });
  const { page } = s;
  await page.waitForSelector('[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid');
  if (WINDOWS) {
    await page.evaluate((n) => {
      const { wm } = window.__spike;
      wm.closeAll();
      for (let i = 0; i < n; i++) wm.open('conn', { x: 40 + i * 24, y: 30 + i * 20, w: 900, h: 400 });
    }, WINDOWS);
    await page.waitForFunction((n) => document.querySelectorAll('[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid').length === n, WINDOWS, { timeout: 60000 });
  }
  await settle(page, 30);
  const cdp = await s.ctx.newCDPSession(page);
  await cdp.send('Performance.enable');
  const browserCdp = await env.browser.newBrowserCDPSession();
  const procs = (await browserCdp.send('SystemInfo.getProcessInfo')).processInfo.filter((p) => p.type === 'renderer').map((p) => p.id);

  const sample = async (label) => {
    await cdp.send('HeapProfiler.collectGarbage');
    await cdp.send('HeapProfiler.collectGarbage');
    const metrics = Object.fromEntries((await cdp.send('Performance.getMetrics')).metrics.map((m) => [m.name, m.value]));
    const proc = procs.map(rendererMemory).filter((p) => p.privateMB).sort((a, b) => b.privateMB - a.privateMB)[0] ?? {};
    const row = {
      variant, mode: REAL ? `real ${REAL}s` : 'sped up', windows: WINDOWS || 2, label,
      tick: await page.evaluate(() => window.__spike.store.getTick()),
      heapMB: +(metrics.JSHeapUsedSize / 1048576).toFixed(1),
      nodes: metrics.Nodes,
      listeners: metrics.JSEventListeners,
      layoutObjects: metrics.LayoutObjects,
      docs: metrics.Documents,
      ...proc,
    };
    appendFileSync(OUT, `${JSON.stringify(row)}\n`);
    console.log(JSON.stringify(row));
    return row;
  };

  await sample('start');
  const started = Date.now();
  if (REAL) {
    for (let elapsed = 0; elapsed < REAL; elapsed += 60) {
      await page.waitForTimeout(60000);
      await page.evaluate(() => {
        const h = document.querySelector('[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid');
        h.scrollTop = (h.scrollTop + 4000) % 100000;
      });
      await sample(`${elapsed + 60}s`);
    }
  } else {
    let done = 0;
    while (done < TICKS) {
      const n = Math.min(STEP, TICKS - done);
      await page.evaluate(async (count) => {
        const { store } = window.__spike;
        const h = document.querySelector('[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid');
        for (let i = 0; i < count; i++) {
          store.tick();
          h.scrollTop = (h.scrollTop + 240) % 100000;
          await new Promise((ok) => requestAnimationFrame(ok));
        }
      }, n);
      done += n;
      await sample(`${done} ticks`);
    }
  }
  console.log(`${variant}: took ${Math.round((Date.now() - started) / 1000)} s for ${REAL ? `${REAL} s real time` : `${TICKS} ticks`}; csp ${s.log.csp.length}, console ${s.log.console.length}, errors ${s.log.pageErrors.length}`);
  appendFileSync(OUT, `${JSON.stringify({ variant, mode: REAL ? `real ${REAL}s` : 'sped up', windows: WINDOWS || 2, label: 'summary', elapsedS: Math.round((Date.now() - started) / 1000), csp: s.log.csp.length, console: s.log.console.length, errors: s.log.pageErrors.length })}\n`);
  await browserCdp.detach();
  await s.close();
}
await env.stop();

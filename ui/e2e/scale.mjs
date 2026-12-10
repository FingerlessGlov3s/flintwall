// T-UI-5 (12-testing.md, Web UI): 10,000 rows updating live, in headless Edge against the real web process and core
// that internal/web/uiscale_test.go starts. Two measures, each with a control that must fail it:
//
//   frame rate  the interfaces' list of 10,000 rows, maximised, scrolled at a fixed 2,880 px/s (120 compact rows a
//               second) for 10 s while its rates update every second, as the UI spike measured it: frame times
//               from requestAnimationFrame inside the page. The target is 60 fps: a median of 55 fps or more and
//               at most 5 % of frames over 17 ms. Control: the same run with 25 ms of work planted in each frame.
//   memory      the page's JavaScript heap, read after a forced collection every 30 s over a soak of live updates
//               with the table scrolled now and then; the trend (least squares, after a minute's warm-up) projected
//               over an hour must stay under 8 MB and 10 % of the heap. Control: the same measure over two minutes
//               with a planted leak of 200 KB a second, which must fail.
//
// Then the Firewall window's connections, 10,000 of them, scrolled through, for T-UI-8's "only what is on screen is
// looked up", which the Go test reads from the stand-in. Prints SCALE PASSED only when all of it passed.
//
//   FLINTWALL_UI_SCALE=1 [FLINTWALL_UI_SOAK=60m] go test ./internal/web -run TestUIScale -v -timeout 90m
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { chromium } from 'playwright-core';

const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
mkdirSync(cfg.out, { recursive: true });
const browser = await chromium.launch({ channel: 'msedge', headless: true });
let failed = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? `: ${detail}` : ''}`);
  if (!ok) failed++;
  return ok;
};

/** Frame times while the grid scrolls at a fixed speed, inside the page. */
const frames = (page, seconds, busyMs = 0) =>
  page.evaluate(
    ([sec, busy]) =>
      new Promise((done) => {
        const el = document.querySelector('[data-testid="list-window"] .fw-grid-body');
        const times = [];
        const t0 = performance.now();
        let last = t0;
        const start = el.scrollTop;
        const step = (now) => {
          if (busy) {
            const until = performance.now() + busy;
            while (performance.now() < until);
          }
          times.push(now - last);
          last = now;
          const top = start + ((now - t0) / 1000) * 2880;
          el.scrollTop = top % Math.max(1, el.scrollHeight - el.clientHeight);
          if (now - t0 < sec * 1000) requestAnimationFrame(step);
          else done(times.slice(2));
        };
        requestAnimationFrame(step);
      }),
    [seconds, busyMs],
  );
const stats = (ts) => {
  const s = [...ts].sort((a, b) => a - b);
  const med = s[Math.floor(s.length / 2)];
  const p95 = s[Math.floor(s.length * 0.95)];
  return { n: ts.length, medianFps: 1000 / med, p5Fps: 1000 / p95, worstMs: s[s.length - 1], over17: (100 * ts.filter((x) => x > 17).length) / ts.length };
};
const meets = (st) => st.medianFps >= 55 && st.over17 <= 5;
const fmt = (st) => `median ${st.medianFps.toFixed(1)} fps, p5 ${st.p5Fps.toFixed(1)} fps, worst ${st.worstMs.toFixed(1)} ms, ${st.over17.toFixed(1)} % over 17 ms, ${st.n} frames`;

/** Least squares over [t seconds, bytes]: bytes a second. */
const slope = (pts) => {
  const n = pts.length;
  const mx = pts.reduce((a, p) => a + p[0], 0) / n;
  const my = pts.reduce((a, p) => a + p[1], 0) / n;
  const sxy = pts.reduce((a, p) => a + (p[0] - mx) * (p[1] - my), 0);
  const sxx = pts.reduce((a, p) => a + (p[0] - mx) ** 2, 0);
  return sxx ? sxy / sxx : 0;
};

async function soak(page, cdp, seconds, every, leak) {
  const pts = [];
  const t0 = Date.now();
  if (leak) await page.evaluate(() => { window.__leak = []; window.__leakTimer = setInterval(() => window.__leak.push(new Array(25000).fill(window.__leak.length)), 1000); });
  while ((Date.now() - t0) / 1000 < seconds) {
    // Now and then the table is scrolled, as a user reads it, then left to update.
    await page.evaluate(() => {
      const el = document.querySelector('[data-testid="list-window"] .fw-grid-body');
      if (el) el.scrollTop = Math.random() * (el.scrollHeight - el.clientHeight);
    });
    await page.waitForTimeout(every * 1000);
    await cdp.send('HeapProfiler.collectGarbage');
    const h = await cdp.send('Runtime.getHeapUsage');
    const nodes = await page.evaluate(() => document.getElementsByTagName('*').length);
    pts.push([(Date.now() - t0) / 1000, h.usedSize, nodes]);
  }
  if (leak) await page.evaluate(() => { clearInterval(window.__leakTimer); window.__leak = null; });
  return pts;
}
const judge = (pts, warm) => {
  const use = pts.filter((p) => p[0] >= warm);
  const s = slope(use.map((p) => [p[0], p[1]]));
  const med = [...use.map((p) => p[1])].sort((a, b) => a - b)[Math.floor(use.length / 2)];
  const hour = s * 3600;
  return { hourMB: hour / 1e6, med, ok: use.length >= 3 && hour < Math.min(8e6, 0.1 * med), nodes: [use[0]?.[2], use[use.length - 1]?.[2]] };
};

const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1920, height: 1080 } });
const page = await ctx.newPage();
const csp = [];
const errors = [];
await page.exposeBinding('__cspReport', (_s, v) => csp.push(v));
await page.addInitScript(() => document.addEventListener('securitypolicyviolation', (e) => window.__cspReport({ d: e.effectiveDirective, b: e.blockedURI })));
page.on('pageerror', (e) => errors.push(String(e).slice(0, 200)));
page.setDefaultTimeout(20000);
const polls = [];
page.on('request', (r) => r.url().includes('/rest/interface') && polls.push(Date.now()));
// The rows' status once a second as the polling path reads it, the heavier for the page (each read is the whole
// list): the status push is off for this page (A-4737; its own checks are in push.mjs).
await page.addInitScript(() => sessionStorage.setItem('fw-push', 'off'));
const cdp = await ctx.newCDPSession(page);
const record = {};
try {
  await page.goto(cfg.urls.IPv4 + '/');
  await page.locator('#fw-name').fill(cfg.user);
  await page.locator('#fw-password').fill(cfg.password);
  await page.getByTestId('login-submit').click();
  await page.getByTestId('shell').waitFor();
  await page.evaluate(() => window.__fw.wm.closeAll());
  const id = await page.evaluate(() => window.__fw.wm.open({ kind: 'list', path: '/interface' }));
  await page.evaluate((i) => window.__fw.wm.setMax(i, true), id);
  const t0 = Date.now();
  await page.waitForFunction((n) => /\b10[,.]?000\b/.test(document.querySelector('[data-testid="list-count"]')?.textContent ?? ''), cfg.rows, { timeout: 60000 });
  record.loadMs = Date.now() - t0;
  check('T-UI-5: the list holds all 10,000 rows', true, `${record.loadMs} ms to load`);
  await page.waitForTimeout(3000);

  // Frame rate, three runs; the median run is judged.
  const runs = [];
  for (let i = 0; i < 3; i++) {
    const p0 = polls.length;
    const st = stats(await frames(page, 10));
    st.polls = polls.length - p0;
    runs.push(st);
    console.log(`frames run ${i + 1}: ${fmt(st)}, ${st.polls} status reads`);
  }
  runs.sort((a, b) => a.medianFps - b.medianFps);
  const mid = runs[1];
  record.frames = runs;
  check('T-UI-5: scrolling 10,000 live rows holds 60 fps (median 55 or more, at most 5 % of frames over 17 ms)', meets(mid), fmt(mid));
  check('T-UI-5: and the rows were updating meanwhile (status read at least 5 times in 10 s)', runs.every((r) => r.polls >= 5), runs.map((r) => r.polls).join(','));
  const ctl = stats(await frames(page, 6, 25));
  record.control = ctl;
  check('T-UI-5: control: 25 ms of work in each frame fails the same measure', !meets(ctl), fmt(ctl));
  // Four times slower a CPU, as the spike did: said, not judged (the reference hardware is not this PC).
  await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 });
  const slow = stats(await frames(page, 10));
  await cdp.send('Emulation.setCPUThrottlingRate', { rate: 1 });
  record.throttled4x = slow;
  console.log(`frames at 4x CPU throttle: ${fmt(slow)}`);

  // Memory: the soak, then the leak control.
  const pts = await soak(page, cdp, cfg.soakSeconds, 30, false);
  const j = judge(pts, 60);
  record.soak = { seconds: cfg.soakSeconds, points: pts, ...j };
  console.log(`soak ${cfg.soakSeconds} s: ${pts.map((p) => `${Math.round(p[0])}s ${(p[1] / 1e6).toFixed(1)}MB ${p[2]}n`).join(' | ')}`);
  check(`T-UI-5: over a ${Math.round(cfg.soakSeconds / 60)}-minute soak the heap's trend is flat (under 8 MB and 10 % an hour)`, j.ok, `${j.hourMB.toFixed(2)} MB an hour projected, heap ${(j.med / 1e6).toFixed(1)} MB, DOM nodes ${j.nodes.join(' to ')}`);
  const lp = await soak(page, cdp, 120, 10, true);
  const lj = judge(lp, 20);
  record.leakControl = { points: lp, ...lj };
  check('T-UI-5: control: a planted leak of 200 KB a second is caught by the same measure', !lj.ok, `${lj.hourMB.toFixed(0)} MB an hour projected`);
  await page.screenshot({ path: join(cfg.out, 'scale-list.png') });

  // T-UI-8's part: the connections, scrolled through.
  await page.evaluate(() => window.__fw.wm.closeAll());
  const fwId = await page.evaluate(() => window.__fw.wm.open({ kind: 'firewall', path: '/firewall', arg: JSON.stringify({ tab: 'conn' }) }));
  await page.evaluate((i) => window.__fw.wm.setMax(i, true), fwId);
  await page.locator('[data-testid="ev-row"]').first().waitFor({ timeout: 60000 });
  await page.waitForTimeout(2000);
  for (let i = 0; i < 20; i++) {
    await page.evaluate((k) => {
      const el = document.querySelector('[data-testid="firewall-window"] .fw-grid-body');
      if (el) el.scrollTop = ((k + 1) / 20) * (el.scrollHeight - el.clientHeight);
    }, i);
    await page.waitForTimeout(400);
  }
  const shown = await page.getByTestId('fw-count').innerText().catch(() => '');
  console.log(`connections window: ${shown}`);
  await page.screenshot({ path: join(cfg.out, 'scale-conns.png') });
} catch (e) {
  await page.screenshot({ path: join(cfg.out, 'scale-failed.png') }).catch(() => {});
  check('the scale run ran to the end', false, String(e).slice(0, 400));
}
check('no policy violations', csp.length === 0, JSON.stringify(csp.slice(0, 3)));
check('no page errors', errors.length === 0, errors.slice(0, 3).join(' | '));
writeFileSync(join(cfg.out, 'scale.json'), JSON.stringify(record, null, 1));
await browser.close();
if (failed) {
  console.log(`${failed} failed`);
  process.exit(1);
}
console.log('SCALE PASSED');

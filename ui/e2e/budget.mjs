// The web interface's performance budget (06-webui.md, Performance budget), measured against a real box: the
// compressed bundle, the first usable window on the LAN, 20 open windows, and the box's load for 5 open windows.
//
//   node e2e/budget.mjs <config.json>
//
// The config: url (https://<box>), user, password, out, optionally proxy (http://host:port, a CONNECT relay) and
// cpu, a shell command that prints the box's /proc/stat "cpu" line (for example ssh to the box through the lab's
// runner). Each measure prints a line; a measure over its budget fails. The box is not the reference hardware unless
// it is: the run says what it ran on, the caller records it.
import { execSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright-core';

export async function logoutOf(page) {
  try {
    await page.evaluate(async () => {
      const s = await fetch('/rest/session', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json());
      await fetch('/logout', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ csrf: s.csrf ?? '' }).toString(), credentials: 'same-origin', cache: 'no-store' });
    });
  } catch {
    /* a page that never logged in, or is gone, has no session to end */
  }
}
export async function runBudget(cfg, opt = {}) {
mkdirSync(cfg.out, { recursive: true });
const browser = await chromium.launch({ channel: 'msedge', headless: true, ...(cfg.proxy ? { proxy: { server: cfg.proxy } } : {}), ...(opt.launch ?? {}) });
let failed = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? `: ${detail}` : ''}`);
  if (!ok) failed++;
};
const record = { url: cfg.url };

// Every session opened is a web session on the box, which allows a limited number: closing the browser context does
// not end it. So a context's close logs the page out first, and a run that ends any other way (an error, a check that
// failed) ends the ones still open (A-4836). opt.leak keeps the old behaviour, for the test that counts the difference.
const open = new Set();
async function endAll() {
  for (const end of [...open]) await end().catch(() => {});
}
async function session(width = 1600, height = 900) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width, height } });
  const page = await ctx.newPage();
  const close = ctx.close.bind(ctx);
  const end = async () => {
    open.delete(end);
    if (!opt.leak) await logoutOf(page);
    await close().catch(() => {});
  };
  ctx.close = end;
  open.add(end);
  const csp = [];
  await page.exposeBinding('__cspReport', (_s, v) => csp.push(v));
  await page.addInitScript(() => document.addEventListener('securitypolicyviolation', (e) => window.__cspReport({ d: e.effectiveDirective, b: e.blockedURI })));
  page.setDefaultTimeout(30000);
  return { ctx, page, csp };
}
// The shell is visible before the session's loads (the schema, the preferences, the saved layout) have finished.
// A window opened in that gap is dropped by the layout load, and a list opened before the schema has none to
// draw from. The session is whole when the window manager takes saves again (App.tsx's enterSession sets onSave
// last), so wait for that, with a long limit for a relayed schema.
async function shellReady(page) {
  await page.getByTestId('shell').waitFor();
  await page.waitForFunction(() => window.__fw && window.__fw.wm.onSave != null, null, { timeout: 60000 });
}

async function login(page) {
  await page.locator('#fw-name').fill(cfg.user);
  await page.locator('#fw-password').fill(cfg.password);
  const t0 = Date.now();
  await page.getByTestId('login-submit').click();
  return t0;
}

try {
// 1. The bundle as it comes over the wire, cold: every response that is not the API, its encoded size from the
// network layer (what was sent, compressed or not), and the API's schema apart, as it is not the bundle.
{
  const { ctx, page } = await session();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('Network.enable');
  await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
  const sizes = new Map();
  const urls = new Map();
  cdp.on('Network.responseReceived', (e) => urls.set(e.requestId, { url: e.response.url, enc: e.response.headers['content-encoding'] || e.response.headers['Content-Encoding'] || '' }));
  cdp.on('Network.loadingFinished', (e) => sizes.set(e.requestId, e.encodedDataLength));
  await page.goto(cfg.url + '/', { waitUntil: 'load' });
  await login(page);
  await shellReady(page);
  await page.waitForTimeout(4000);
  let bundle = 0;
  let api = 0;
  let schema = 0;
  const parts = [];
  for (const [id, n] of sizes) {
    const u = urls.get(id);
    if (!u) continue;
    const p = new URL(u.url).pathname;
    if (p.startsWith('/rest/')) {
      api += n;
      if (p === '/rest/schema') schema = n;
    } else {
      bundle += n;
      parts.push(`${p} ${(n / 1024).toFixed(0)} KB ${u.enc}`);
    }
  }
  record.bundle = { bytes: bundle, api, schema, parts };
  console.log(`bundle parts: ${parts.join(' | ')}`);
  check('the UI bundle as sent is under 1.5 MB compressed, loaded in stages', bundle < 1.5e6, `${(bundle / 1e6).toFixed(3)} MB in ${parts.length} responses; the API ${(api / 1e6).toFixed(3)} MB, of it /rest/schema ${(schema / 1e6).toFixed(3)} MB`);
  await ctx.close();
}

// 2. The first usable window: from the login click to the restored window with its rows, cold, five times; and
// from a reload with the bundle cached. A list window is left open first, so the login restores it.
{
  const { ctx, page } = await session();
  await page.goto(cfg.url + '/');
  await login(page);
  await shellReady(page);
  await page.evaluate(() => {
    window.__fw.wm.closeAll();
    window.__fw.wm.open({ kind: 'list', path: '/firewall/alias-list' });
  });
  // The layout is written a moment after it changes: a reload shows it was kept, before the timed logins.
  await page.waitForResponse((r) => r.url().includes('/rest/system/user/ui-state') && r.request().method() === 'PATCH', { timeout: 20000 }).catch(() => {});
  await page.waitForTimeout(1000);
  await page.reload();
  await shellReady(page);
  await page.locator('[data-testid="list-window"] [data-testid="list-row"]').first().waitFor({ timeout: 15000 });
  await ctx.close();
  const cold = [];
  for (let i = 0; i < 5; i++) {
    const s = await session();
    const cdp = await s.ctx.newCDPSession(s.page);
    await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await s.page.goto(cfg.url + '/');
    const t0 = await login(s.page);
    await s.page.locator('[data-testid="list-window"] [data-testid="list-row"]').first().waitFor();
    cold.push(Date.now() - t0);
    if (i === 4) {
      const r0 = Date.now();
      await cdp.send('Network.setCacheDisabled', { cacheDisabled: false });
      await s.page.reload();
      await s.page.locator('[data-testid="list-window"] [data-testid="list-row"]').first().waitFor();
      record.reloadMs = Date.now() - r0;
    }
    await s.ctx.close();
  }
  cold.sort((a, b) => a - b);
  record.firstWindowMs = cold;
  check('the first usable window on the LAN is under 1 s (median of 5, cold, from the login click to a list with its rows)', cold[2] < 1000, `${cold.join(', ')} ms; from a reload with the bundle cached ${record.reloadMs} ms`);
}

// 3. 20 open windows: drawn, then the search, a window brought forward and the frame rate at idle, with no long
// task over 200 ms.
{
  const { ctx, page, csp } = await session(1920, 1080);
  await page.goto(cfg.url + '/');
  await login(page);
  await shellReady(page);
  const paths = await page.evaluate(() => fetch('/rest/schema', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()).then((d) => d.objects.filter((o) => o.kind !== 'singleton' && !o.view).map((o) => o.path)));
  await page.evaluate(() => {
    window.__longTasks = [];
    new PerformanceObserver((l) => l.getEntries().forEach((e) => window.__longTasks.push(e.duration))).observe({ type: 'longtask', buffered: false });
  });
  const t0 = Date.now();
  await page.evaluate((ps) => {
    window.__fw.wm.closeAll();
    const kinds = [{ kind: 'dashboard', path: '/dashboard' }, { kind: 'firewall', path: '/firewall', arg: '{}' }, { kind: 'log', path: '/log', arg: '{}' }, { kind: 'traffic', path: '/interface', arg: '{"path":"/interface/ethernet","name":"eth0","sel":"eth0"}' }];
    for (const k of kinds) window.__fw.wm.open(k);
    for (const p of ps.slice(0, 16)) window.__fw.wm.open({ kind: 'list', path: p });
  }, paths);
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="window"]').length >= 20 && !document.querySelector('[data-testid="window"] .ant-spin-spinning'), null, { timeout: 60000 }).catch(() => {});
  const drawn = Date.now() - t0;
  await page.waitForTimeout(3000);
  const s0 = Date.now();
  await page.keyboard.press('Control+K');
  await page.getByTestId('palette-input').waitFor();
  const searchOpen = Date.now() - s0;
  await page.getByTestId('palette-input').fill('mtu');
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="palette-list"] [role="option"], [data-testid="palette-list"] li').length > 0);
  const searchAnswer = Date.now() - s0 - searchOpen;
  await page.keyboard.press('Escape');
  const ids = await page.evaluate(() => window.__fw.wm.get().map((w) => w.id));
  const f0 = Date.now();
  await page.evaluate((i) => window.__fw.wm.focus(i), ids[0]);
  await page.waitForFunction((i) => document.querySelector(`[data-testid="window"][data-winid="${i}"]`)?.classList.contains('fw-win-active'), ids[0]);
  const forward = Date.now() - f0;
  const fps = await page.evaluate(() => new Promise((done) => {
    let n = 0;
    const t = performance.now();
    const f = () => (performance.now() - t < 3000 ? (n++, requestAnimationFrame(f)) : done(n / 3));
    requestAnimationFrame(f);
  }));
  const longest = await page.evaluate(() => Math.max(0, ...window.__longTasks));
  const heap = await page.evaluate(() => performance.memory?.usedJSHeapSize ?? 0);
  record.twenty = { windows: ids.length, drawnMs: drawn, searchOpen, searchAnswer, forward, fps, longest, heapMB: heap / 1e6, csp: csp.length };
  check('20 open windows stay responsive (search opens and answers in under 300 ms, a window comes forward in under 300 ms, idle at 30 fps or more, no task over 200 ms after drawing)', ids.length >= 20 && searchOpen < 300 && searchAnswer < 300 && forward < 300 && fps >= 30 && longest < 200, JSON.stringify(record.twenty));
  check('and no policy violation with 20 windows', csp.length === 0);
  await page.screenshot({ path: join(cfg.out, 'twenty.png') });
  await ctx.close();
}

// 4. The box's load for 5 open windows: its CPU time over 30 s with only the shell open, then over 30 s with two
// lists, the dashboard, a traffic graph and the Firewall window's events, read from the box's own /proc/stat.
if (cfg.cpu) {
  const ticks = () => {
    const f = execSync(cfg.cpu).toString().trim().split(/\s+/).slice(1).map(Number);
    return { busy: f[0] + f[1] + f[2] + f[5] + f[6] + f[7], all: f.reduce((a, b) => a + b, 0) };
  };
  const hz = cfg.hz ?? 100;
  const sample = async (page, s) => {
    const a = ticks();
    const t = Date.now();
    await page.waitForTimeout(s * 1000);
    const b = ticks();
    return (100 * (b.busy - a.busy)) / hz / ((Date.now() - t) / 1000);
  };
  const { ctx, page } = await session();
  await page.goto(cfg.url + '/');
  await login(page);
  await shellReady(page);
  await page.evaluate(() => window.__fw.wm.closeAll());
  await page.waitForTimeout(5000);
  const runs = [];
  for (let i = 0; i < 2; i++) {
    await page.evaluate(() => window.__fw.wm.closeAll());
    await page.waitForTimeout(3000);
    const idle = await sample(page, 30);
    await page.evaluate(() => {
      const wm = window.__fw.wm;
      wm.open({ kind: 'list', path: '/interface' });
      wm.open({ kind: 'list', path: '/firewall/rule' });
      wm.open({ kind: 'dashboard', path: '/dashboard' });
      wm.open({ kind: 'traffic', path: '/interface', arg: JSON.stringify({ path: '/interface/ethernet', name: 'eth0', sel: 'eth0' }) });
      wm.open({ kind: 'firewall', path: '/firewall', arg: '{}' });
      wm.resetPositions();
    });
    await page.waitForTimeout(5000);
    const five = await sample(page, 30);
    runs.push({ idle, five, over: five - idle });
  }
  record.load = runs;
  check('the box\'s load for 5 open windows is under 1 % of a core over idle', runs.every((r) => r.over < 1), runs.map((r) => `idle ${r.idle.toFixed(2)} %, 5 windows ${r.five.toFixed(2)} %, over idle ${r.over.toFixed(2)} %`).join('; '));
  await ctx.close();
}

writeFileSync(join(cfg.out, 'budget.json'), JSON.stringify(record, null, 1));
return { failed, record };
} finally {
  await endAll();
  await browser.close().catch(() => {});
}
}

/** How many web sessions the box holds, counted by a session of its own that is ended again, and not counted. */
export async function countSessions(cfg, browser) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await ctx.newPage();
  try {
    await page.goto(cfg.url + '/');
    await page.locator('#fw-name').fill(cfg.user);
    await page.locator('#fw-password').fill(cfg.password);
    await page.getByTestId('login-submit').click();
    await page.getByTestId('shell').waitFor({ timeout: 30000 });
    const n = await page.evaluate(() => fetch('/rest/system/user/session', { headers: { Accept: 'application/json', 'X-Flintwall-Background': '1' } }).then((r) => r.json()).then((d) => (d.rows ?? []).length));
    return n - 1;
  } finally {
    await logoutOf(page);
    await ctx.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
  const probe = await chromium.launch({ channel: 'msedge', headless: true, ...(cfg.proxy ? { proxy: { server: cfg.proxy } } : {}) });
  const before = await countSessions(cfg, probe).catch(() => -1);
  let code = 1;
  try {
    const r = await runBudget(cfg);
    code = r.failed ? 1 : 0;
    console.log(r.failed ? `${r.failed} over budget` : 'BUDGET MET');
  } catch (e) {
    console.error(e);
  }
  const after = await countSessions(cfg, probe).catch(() => -1);
  console.log(`web sessions on the box: ${before} before, ${after} after`);
  await probe.close();
  process.exit(code);
}

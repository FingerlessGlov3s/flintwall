// What the budget's five windows cost a real box, and why: the same five windows as budget.mjs (the interface list,
// the rule list, the dashboard, the traffic graph of eth0, the Firewall window, the last in front), held open for a
// sample, with only the shell open for the same time before; per process (the core with its reaped children, the web
// process, the log worker) and for the whole box, from the box's own /proc; and every request the page made, by
// method, path and query, with its count, the bytes as sent (compressed or not) and as read, and the median time; and
// the event socket's frames by direction and type (the status push's, A-4737).
//
//   node e2e/loadprobe.mjs <config.json>
//
// The config: url, user, password, out, proxy (optional, a CONNECT relay), seconds (default 120), and ticks, a shell
// command that prints six numbers: the box's busy and total ticks from /proc/stat, then the ticks (utime+stime+
// cutime+cstime) of flintwalld, flintwall-web and flintwall-logd, and the box's clock ticks a second. Nothing is
// changed on the box. The numbers are this box's: the caller says what it is.
import { execSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { chromium } from 'playwright-core';

const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
mkdirSync(cfg.out, { recursive: true });
const seconds = cfg.seconds ?? 120;
const browser = await chromium.launch({ channel: 'msedge', headless: true, ...(cfg.proxy ? { proxy: { server: cfg.proxy } } : {}) });
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1600, height: 900 } });
const page = await ctx.newPage();
page.setDefaultTimeout(60000);

const ticks = () => {
  const f = execSync(cfg.ticks).toString().trim().split(/\s+/).map(Number);
  if (f.length !== 6 || f.some((v) => !Number.isFinite(v))) throw new Error(`ticks: ${f.join(' ')}`);
  return { busy: f[0], all: f[1], core: f[2], web: f[3], logd: f[4], hz: f[5], at: Date.now() };
};
const pct = (a, b, k) => (100 * (b[k] - a[k])) / a.hz / ((b.at - a.at) / 1000);

// The request log: by method and URL (path and query), the bytes as sent from the network layer, and the time.
const cdp = await ctx.newCDPSession(page);
await cdp.send('Network.enable');
let log = null;
const open = new Map();
cdp.on('Network.requestWillBeSent', (e) => {
  const u = new URL(e.request.url);
  if (log && u.pathname.startsWith('/rest/')) open.set(e.requestId, { key: `${e.request.method} ${u.pathname}${u.search}`, t: e.timestamp });
});
cdp.on('Network.responseReceived', (e) => {
  const o = open.get(e.requestId);
  if (o) o.status = e.response.status;
});
// The event socket's frames (A-4737): pushed status and log lines, and the page's subscriptions, by type.
let frames = null;
const frame = (dir) => (e) => {
  if (!frames) return;
  let type = '?';
  try {
    type = JSON.parse(e.response.payloadData).type ?? '?';
  } catch {
    /* not JSON */
  }
  const k = `${dir} ${type}`;
  const r = frames.get(k) ?? { n: 0, bytes: 0 };
  r.n++;
  r.bytes += e.response.payloadData.length;
  frames.set(k, r);
};
cdp.on('Network.webSocketFrameReceived', frame('in'));
cdp.on('Network.webSocketFrameSent', frame('out'));
cdp.on('Network.loadingFinished', (e) => {
  const o = open.get(e.requestId);
  if (!o || !log) return;
  open.delete(e.requestId);
  const r = log.get(o.key) ?? { n: 0, sent: 0, ms: [], status: {} };
  r.n++;
  r.sent += e.encodedDataLength;
  r.ms.push((e.timestamp - o.t) * 1000);
  r.status[o.status] = (r.status[o.status] ?? 0) + 1;
  log.set(o.key, r);
});

await page.goto(cfg.url + '/');
await page.locator('#fw-name').fill(cfg.user);
await page.locator('#fw-password').fill(cfg.password);
await page.getByTestId('login-submit').click();
await page.getByTestId('shell').waitFor();
await page.waitForFunction(() => window.__fw && window.__fw.wm.onSave != null, null, { timeout: 60000 });
await page.evaluate(() => window.__fw.wm.closeAll());
await page.waitForTimeout(5000);

const sample = async () => {
  log = new Map();
  frames = new Map();
  const a = ticks();
  await page.waitForTimeout(seconds * 1000);
  const b = ticks();
  const reqs = [...log.entries()].map(([k, r]) => ({ req: k, n: r.n, perSecond: r.n / seconds, sentPerReq: Math.round(r.sent / r.n), msMedian: r.ms.sort((x, y) => x - y)[Math.floor(r.ms.length / 2)], status: r.status })).sort((x, y) => y.n - x.n);
  log = null;
  const ws = [...frames.entries()].map(([k, r]) => ({ frame: k, n: r.n, bytes: r.bytes })).sort((x, y) => y.n - x.n);
  frames = null;
  return { box: pct(a, b, 'busy'), core: pct(a, b, 'core'), web: pct(a, b, 'web'), logd: pct(a, b, 'logd'), seconds: (b.at - a.at) / 1000, requests: reqs.reduce((s, r) => s + r.n, 0), reqs, frames: ws };
};

// The fixed cost of one request, whatever it asks: n reads of a small config row (no kernel read, about 100 bytes),
// from the page, over what the box spends at rest in the same time.
if (cfg.fixed) {
  const a = ticks();
  const n = cfg.fixed;
  // Four at a time, so the reads outweigh what the box does anyway in the time they take.
  await page.evaluate(async (k) => {
    let left = k;
    const one = async () => {
      while (left-- > 0) await fetch('/rest/system/identity', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.text());
    };
    await Promise.all([one(), one(), one(), one()]);
  }, n);
  const b = ticks();
  await page.waitForTimeout(b.at - a.at);
  const c = ticks();
  const per = (k) => ((b[k] - a[k] - (c[k] - b[k])) * 1000) / a.hz / n;
  console.log(`fixed cost of a request (${n} small reads in ${((b.at - a.at) / 1000).toFixed(1)} s): box ${per('busy').toFixed(2)} ms, core ${per('core').toFixed(2)} ms, web ${per('web').toFixed(2)} ms of CPU each`);
}

const idle = await sample();
await page.evaluate(() => {
  const wm = window.__fw.wm;
  wm.open({ kind: 'list', path: '/interface' });
  wm.open({ kind: 'list', path: '/firewall/rule' });
  wm.open({ kind: 'dashboard', path: '/dashboard' });
  wm.open({ kind: 'traffic', path: '/interface', arg: JSON.stringify({ path: '/interface/ethernet', name: 'eth0', sel: 'eth0' }) });
  wm.open({ kind: 'firewall', path: '/firewall', arg: '{}' });
  wm.resetPositions();
});
await page.waitForTimeout(10000);
const five = await sample();
const out = { url: cfg.url, seconds, idle, five, over: { box: five.box - idle.box, core: five.core - idle.core, web: five.web - idle.web, logd: five.logd - idle.logd } };
writeFileSync(join(cfg.out, 'loadprobe.json'), JSON.stringify(out, null, 1));
const f = (v) => v.toFixed(2);
console.log(`idle: box ${f(idle.box)} %, core ${f(idle.core)}, web ${f(idle.web)}, logd ${f(idle.logd)}; ${idle.requests} requests`);
console.log(`five: box ${f(five.box)} %, core ${f(five.core)}, web ${f(five.web)}, logd ${f(five.logd)}; ${five.requests} requests in ${f(five.seconds)} s`);
console.log(`over idle: box ${f(out.over.box)} %, core ${f(out.over.core)}, web ${f(out.over.web)}, logd ${f(out.over.logd)} (per cent of one core)`);
for (const r of five.reqs) console.log(`  ${String(r.n).padStart(4)} ${f(r.perSecond)}/s ${String(r.sentPerReq).padStart(7)} B ${r.msMedian.toFixed(1).padStart(6)} ms  ${r.req}`);
for (const r of five.frames) console.log(`  ${String(r.n).padStart(4)} frames ${String(Math.round(r.bytes / r.n)).padStart(7)} B each  socket ${r.frame}`);
await browser.close();

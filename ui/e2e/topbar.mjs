// The top bar's live readings (A-4570 to A-4579): version, uptime, load, memory, temperature and each WAN, in the
// bar and in the overflow popover. The page is the built bundle against the real web process and core; the four
// reads the bar makes are answered here, by a stand-in whose values the checks know independently of the page's
// own formatting, and can change between checks.
//
//   node e2e/topbar.mjs <config.json>     (url, family, user, password, out, full)
//
// With "full" it also measures what the bar costs (reads over a minute; the page's CPU with the bar reading and
// with live updates paused) and checks pause-all. It prints TOPBAR PASSED when every check held.
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as pw from 'playwright-core';

const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
mkdirSync(cfg.out, { recursive: true });
const fam = cfg.family;
const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');
const browser = await pw.chromium.launch({ channel: cfg.channel ?? 'msedge', headless: true });
let failed = 0;
function check(name, ok, detail = '') {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${fam}: ${name}${detail !== '' ? `: ${detail}` : ''}`);
  if (!ok) failed++;
  return ok;
}
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1920, height: 1080 }, colorScheme: 'light' });
const page = await ctx.newPage();
// The bar's own reads are stood in for below, which needs them to be REST reads: the status push is off for this
// page (A-4737), and push.mjs checks the bar's subscriptions.
await page.addInitScript(() => sessionStorage.setItem('fw-push', 'off'));
const csp = [];
const errors = [];
await page.exposeBinding('__cspReport', (_s, v) => csp.push(v));
await page.addInitScript(() => {
  document.addEventListener('securitypolicyviolation', (e) => window.__cspReport({ directive: e.effectiveDirective, blocked: e.blockedURI, sample: (e.sample || '').slice(0, 80) }));
});
page.on('pageerror', (e) => errors.push(String(e).slice(0, 300)));
page.on('console', (m) => m.type() === 'error' && !/Failed to load resource|status of 40[134]|status of 409|status of 422|status of 50[0-9]/.test(m.text()) && errors.push(m.text().slice(0, 300)));
page.setDefaultTimeout(15000);

// ---------------------------------------------------------------- the stand-in's values
const GIB = 1024 ** 3;
const base = () => ({
  res: { version: '0.9.1-test', uptime: 93784, 'cpu-load': '2.00 1.00 0.50', 'cpu-count': 4, 'memory-total': 8 * GIB, 'memory-free': 2 * GIB },
  sensors: [
    { sensor: 'coretemp/coretemp.0/Package', type: 'temp', label: 'Package', value: '48', unit: 'C', warn: '85 (driver)', crit: '100 (driver)', alarm: false, judged: true },
    { sensor: 'coretemp/coretemp.0/Core 1', type: 'temp', label: 'Core 1', value: '61', unit: 'C', warn: '85 (driver)', crit: '100 (driver)', alarm: false, judged: true },
    { sensor: 'it8786/it8786.552/temp3', type: 'temp', label: 'temp3', value: '-70', unit: 'C', warn: 'none', crit: 'none', alarm: false, judged: false },
    { sensor: 'it8786/it8786.552/fan1', type: 'fan', label: 'fan1', value: '0', unit: 'RPM', warn: 'none', crit: 'none', alarm: false, judged: false },
  ],
  ifaces: [
    { name: 'eth0', type: 'ethernet', running: true, 'rx-rate': 5_000_000, 'tx-rate': 4_000_000 },
    { name: 'eth1', type: 'ethernet', running: true, 'rx-rate': 12_000_000, 'tx-rate': 800_000 },
    { name: 'ppp0', type: 'pppoe', running: false, 'rx-rate': 777, 'tx-rate': 777 },
  ],
  zones: [
    { id: 'z1', name: 'internet', role: 'wan', interfaces: ['eth1', 'ppp0'] },
    { id: 'z2', name: 'lan', role: 'lan', interfaces: ['eth0'] },
  ],
});
let S = base();
const hits = { res: 0, sensors: 0, ifaces: 0, zones: 0 };
let failReads = false;
await page.route(/\/rest\/(system\/resource\/status|system\/health\/sensor-reading|interface\?|firewall\/zone)/, (route) => {
  const u = route.request().url();
  const json = (b) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(b) });
  if (route.request().method() !== 'GET') return route.continue();
  const kind = u.includes('system/resource/status') ? 'res' : u.includes('sensor-reading') ? 'sensors' : u.includes('/rest/interface?') ? 'ifaces' : 'zones';
  hits[kind]++;
  if (failReads) return route.fulfill({ status: 500, contentType: 'application/json', body: '{"problems":[{"code":"E-TEST","message":"no"}]}' });
  if (kind === 'res') return json(S.res);
  if (kind === 'sensors') return json({ rows: S.sensors });
  if (kind === 'ifaces') return json({ rows: S.ifaces });
  return json({ rows: S.zones });
});
const total = () => hits.res + hits.sensors + hits.ifaces + hits.zones;

const wait = (ms) => page.waitForTimeout(ms);
const shot = (name) => page.screenshot({ path: join(cfg.out, `${fam}-${name}.png`) });
const bar = page.locator('[data-testid="top-bar"]');
const val = (id) => page.locator(`[data-testid="${id}"]`).first().getAttribute('data-value').catch(() => null);
const count = (sel) => page.locator(sel).count();

async function load() {
  await page.reload({ waitUntil: 'load' });
  await page.waitForFunction(() => document.querySelector('[data-testid="socket-state"]')?.getAttribute('data-state') === 'open', null, { timeout: 30000 });
  await page.evaluate(() => window.__fw.wm.closeAll());
  await wait(900);
}

// Our own formatting of what the stand-in holds, written apart from the page's.
const mbit = (bps) => {
  const u = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s'];
  let i = 0;
  let a = bps;
  while (a >= 1000 && i < 3) (a /= 1000), i++;
  return `${i === 0 || a >= 100 ? a.toFixed(0) : a >= 10 ? a.toFixed(1) : a.toFixed(2)} ${u[i]}`;
};

const R = [];
try {
  await page.goto(cfg.url + '/', { waitUntil: 'load' });
  await page.locator('#fw-name').fill(cfg.user);
  await page.locator('#fw-password').fill(cfg.password);
  await page.getByTestId('login-submit').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="socket-state"]')?.getAttribute('data-state') === 'open', null, { timeout: 30000 });
  await page.evaluate(() => window.__fw.wm.closeAll());
  await wait(1500);

  // ------------------------------------------------------------ values equal the stand-in's status
  check('1920 wide: the bar shows every reading', (await page.locator('[data-testid="top-status"]').getAttribute('data-shown')) === 'vu cpu mem temp wan0 wan1', (await page.locator('[data-testid="top-status"]').getAttribute('data-shown')) + ' room ' + (await page.locator('[data-testid="top-status"]').getAttribute('data-room')));
  check('CPU load is the 1 minute load average over the processors: 2.00 / 4 = 50 %', (await val('top-cpu')) === '50 %', String(await val('top-cpu')));
  check('memory in use is (total - free) / total: 75 %', (await val('top-mem')) === '75 %', String(await val('top-mem')));
  check('the temperature is the hottest usable sensor, 61, and not the -70 of a socket with no probe', (await val('top-temp')) === '61 °C', String(await val('top-temp')));
  check('no -70 anywhere in the bar (the control for the line above is the stand-in holding it)', !(await bar.innerText()).includes('-70') && S.sensors.some((s) => s.value === '-70'));
  check('the version is the box\'s', (await page.getByTestId('top-version').innerText()) === 'Version 0.9.1-test', await page.getByTestId('top-version').innerText());
  check('the uptime is 93784 s as 1d 2h, its seconds kept for the tooltip', (await page.getByTestId('top-uptime').innerText()) === 'Up 1d 2h' && (await page.getByTestId('top-uptime').getAttribute('data-seconds')) === '93784');
  const w1 = page.locator('[data-testid="top-wan"][data-name="eth1"]');
  const w2 = page.locator('[data-testid="top-wan"][data-name="ppp0"]');
  check('the WAN that is up shows up, and the stand-in\'s rates exactly (data and words)', (await w1.getAttribute('data-state')) === 'up' && (await w1.getAttribute('data-rx')) === '12000000' && (await w1.getAttribute('data-tx')) === '800000' && (await w1.innerText()).includes(mbit(12e6)) && (await w1.innerText()).includes(mbit(8e5)), (await w1.innerText()).replace(/\s+/g, ' '));
  check('the WAN that is down shows down, with no rate (its stale 777 is not shown)', (await w2.getAttribute('data-state')) === 'down' && !(await w2.innerText()).includes('777') && (await w2.getAttribute('data-rx')) === '', (await w2.innerText()).replace(/\s+/g, ' '));
  check('the LAN interface is not a WAN (the control: the stand-in gives it rates)', (await count('[data-testid="top-wan"][data-name="eth0"]')) === 0);
  check('the state is said in words, not colour alone', (await w1.innerText()).includes('up') && (await w2.innerText()).includes('down'));
  check('each reading has a name that says what it is', (await page.locator('[data-testid="top-cpu"]').getAttribute('aria-label')) === 'CPU 50 % load' && (await w1.getAttribute('aria-label')).startsWith('eth1 up ↓'), await w1.getAttribute('aria-label'));

  // ------------------------------------------------------------ tooltips and clicks
  await page.locator('[data-testid="top-cpu"]').hover();
  await page.waitForSelector('.ant-tooltip:not(.ant-tooltip-hidden)');
  const tip = await page.locator('.ant-tooltip:not(.ant-tooltip-hidden)').first().innerText();
  check('the CPU tooltip has the exact numbers: 2.00, 1.00, 0.50 and 4 processors', tip.includes('2.00') && tip.includes('1.00') && tip.includes('0.50') && tip.includes('4 processors'), tip);
  await page.locator('[data-testid="top-mem"]').hover();
  await wait(500);
  const tip2 = await page.locator('.ant-tooltip:not(.ant-tooltip-hidden)').last().innerText();
  check('the memory tooltip has used and total: 6.00 GiB of 8.00 GiB', tip2.includes('6.00 GiB') && tip2.includes('8.00 GiB'), tip2);
  await page.locator('[data-testid="top-temp"]').hover();
  await wait(500);
  const tip3 = await page.locator('.ant-tooltip:not(.ant-tooltip-hidden)').last().innerText();
  check('the temperature tooltip names the sensor and its limits from the sensor view', tip3.includes('Core 1') && tip3.includes('85') && tip3.includes('100') && !tip3.includes('temp3'), tip3);
  // The menu button sits at the window's left edge, so its tooltip must open from the button's left, not centred on it.
  const inside = (r) => r.left >= 0 && r.right <= (page.viewportSize()?.width ?? 1500);
  await page.mouse.move(5, 500);
  await wait(300);
  await page.locator('[data-testid="menu-toggle"]').hover();
  await page.waitForSelector('.ant-tooltip:not(.ant-tooltip-hidden)');
  await wait(300);
  const mt = await page.locator('.ant-tooltip:not(.ant-tooltip-hidden)').last().evaluate((e) => { const r = e.getBoundingClientRect(); return { left: r.left, right: r.right, text: e.innerText }; });
  check('the menu button tooltip is whole inside the window: from its left edge, "Hide the menu" in full', inside(mt) && mt.text.trim() === 'Hide the menu', JSON.stringify(mt));
  check('control: the same test fails a tooltip centred on the button (left -10)', !inside({ left: -10, right: 77 }));
  await page.mouse.move(5, 500);
  await page.locator('[data-testid="top-cpu"]').click();
  await wait(500);
  const opened = await page.evaluate(() => window.__fw.wm.get().map((w) => `${w.kind}:${w.path}`));
  check('selecting a meter opens the Resources window', opened.includes('object:/system/resource'), opened.join(','));
  await page.evaluate(() => window.__fw.wm.closeAll());
  await w1.click();
  await wait(500);
  const opened2 = await page.evaluate(() => window.__fw.wm.get().map((w) => `${w.kind}:${w.path}:${w.row ?? ''}`));
  check('selecting a WAN opens that interface', opened2.some((s) => s.endsWith(':eth1')), opened2.join(','));
  await page.evaluate(() => window.__fw.wm.closeAll());

  // ------------------------------------------------------------ looks: screenshots, targets, axe
  await shot('wide-light');
  const boxes = await page.locator('[data-testid="top-status"] button').evaluateAll((els) => els.map((e) => { const r = e.getBoundingClientRect(); return [Math.round(r.width), Math.round(r.height)]; }));
  check('every reading is a target of at least 24 by 24 px', boxes.length >= 5 && boxes.every(([w, h]) => w >= 24 && h >= 24), JSON.stringify(boxes));
  const axeRun = () =>
    page.evaluate(async () => {
      const r = await window.axe.run(document.querySelector('[data-testid="top-bar"]'), { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
      return r.violations.map((v) => ({ id: v.id, impact: v.impact, at: v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(' ; ') }));
    });
  await page.evaluate(AXE);
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.evaluate((s) => document.documentElement.setAttribute('data-theme', s), scheme);
    await wait(300);
    // The control: a planted nameless button is found in the same run.
    await page.evaluate(() => {
      const b = document.createElement('button');
      b.id = 'fw-axe-control';
      document.querySelector('[data-testid="top-bar"]').append(b);
    });
    const ctl = await axeRun();
    await page.evaluate(() => document.getElementById('fw-axe-control')?.remove());
    check(`axe ${scheme}: control: a planted nameless button is found`, ctl.some((v) => v.id === 'button-name' && v.at.includes('fw-axe-control')));
    const vs = await axeRun();
    check(`axe ${scheme}: the top bar with every reading has no violation (contrast included)`, vs.length === 0, JSON.stringify(vs));
    await shot(`wide-${scheme}`);
  }
  await page.emulateMedia({ colorScheme: 'light' });
  await page.evaluate(() => document.documentElement.setAttribute('data-theme', 'light'));

  // ------------------------------------------------------------ narrow: it gives way, and the important parts stay
  const shownAt = {};
  for (const [w, h] of [[1920, 1080], [1366, 768], [1100, 800], [900, 800], [700, 800], [420, 900], [360, 740]]) {
    await page.setViewportSize({ width: w, height: h });
    await wait(500);
    const shown = (await page.locator('[data-testid="top-status"]').getAttribute('data-shown')).split(' ').filter(Boolean);
    shownAt[w] = shown;
    const fit = await page.evaluate(() => {
      const edge = (q) => { const e = document.querySelector(q); return e ? Math.round(e.getBoundingClientRect().right - innerWidth) : 0; };
      const top = document.querySelector('[data-testid="top-bar"]');
      const st = document.querySelector('[data-testid="top-status"]');
      return { userEdge: edge('[data-testid="user-menu"]'), barOver: 0, statusOver: st.scrollWidth - st.clientWidth, page: document.documentElement.scrollWidth - innerWidth };
    });
    const base0 = await page.evaluate(() => { const st = document.querySelector('[data-testid="top-status"]'); const u = document.querySelector('[data-testid="user-menu"]'); st.style.display = 'none'; const e = Math.round(u.getBoundingClientRect().right - innerWidth); st.style.display = ''; return e; });
    fit.baseline = base0;
    check(`${w} wide: the readings are not clipped, the last control is inside the window, and the page does not scroll sideways`, fit.userEdge <= 0 && fit.statusOver <= 0 && fit.page <= 0, JSON.stringify(fit));
    const more = await count('[data-testid="top-more"]');
    check(`${w} wide: shown ${shown.join(',') || 'none'}; the overflow button is there exactly when a reading is left out`, (more > 0) === (shown.length < 6), `more=${more}`);
    const safe = await page.locator('[data-testid="safe-mode"]').first().isVisible();
    const pend = await page.locator('[data-testid="pending"]').first().isVisible();
    check(`${w} wide: safe mode and the commit's pending count stay reachable`, safe && pend, `safe=${safe} pending=${pend}`);
    if (w === 420 || w === 900) await shot(`w${w}-light`);
    if (more > 0) {
      const mb = await page.locator('[data-testid="top-more"]').boundingBox();
      check(`${w} wide: the overflow button is a target of at least 24 by 24 px`, mb && mb.width >= 24 && mb.height >= 24, JSON.stringify(mb));
    }
  }
  check('wide shows everything; narrower never shows a reading the wider hid (it gives way in order)', shownAt[1920].length === 6 && [1366, 1100, 900, 700, 420, 360].every((w, i, a) => shownAt[w].every((id) => shownAt[i === 0 ? 1920 : a[i - 1]].includes(id))), JSON.stringify(shownAt));
  check('at 420 the bar shows no more than the popover button and at most one reading', shownAt[420].length <= 1, JSON.stringify(shownAt[420]));

  // The popover holds every reading, with the same values.
  await page.setViewportSize({ width: 420, height: 900 });
  await wait(400);
  await page.locator('[data-testid="top-more"]').click();
  await page.waitForSelector('[data-testid="top-more-pop"]');
  await wait(300);
  check('the popover says it is open, and holds all six readings with the stand-in\'s values', (await page.locator('[data-testid="top-more"]').getAttribute('aria-expanded')) === 'true' && (await val('pop-cpu')) === '50 %' && (await val('pop-mem')) === '75 %' && (await val('pop-temp')) === '61 °C' && (await count('[data-testid="pop-wan"]')) === 2 && (await count('[data-testid="pop-version"]')) === 1);
  await shot('popover-420-light');
  const pop = await page.locator('[data-testid="top-more-pop"]').boundingBox();
  check('the popover is inside the window', pop && pop.x >= 0 && pop.x + pop.width <= 420, JSON.stringify(pop));
  const vsPop = await axeRun();
  await page.evaluate(() => 0);
  const axePop = await page.evaluate(async () => {
    const r = await window.axe.run(document.querySelector('.ant-popover:not(.ant-popover-hidden)'), { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
    return r.violations.map((v) => `${v.id}@${v.nodes.slice(0, 2).map((n) => n.target.join(' ')).join(';')}`);
  });
  check('axe: the open popover and the bar at phone width have no violation', vsPop.length === 0 && axePop.length === 0, JSON.stringify([vsPop, axePop]));
  await page.keyboard.press('Escape');
  await wait(300);
  check('Esc closes the popover, and the button says so', (await count('[data-testid="top-more-pop"]:visible')) === 0 && (await page.locator('[data-testid="top-more"]').getAttribute('aria-expanded')) === 'false');
  await page.setViewportSize({ width: 1920, height: 1080 });

  // ------------------------------------------------------------ a reading the box did not give is not drawn, not drawn as zero
  S = base();
  delete S.res['memory-total'];
  delete S.res['memory-free'];
  S.res['cpu-load'] = '';
  delete S.res.version;
  delete S.res.uptime;
  S.sensors = S.sensors.filter((s) => s.value === '-70' || s.type === 'fan');
  S.zones = [{ id: 'z2', name: 'lan', role: 'lan', interfaces: ['eth0'] }];
  await load();
  const shown0 = await page.locator('[data-testid="top-status"]').getAttribute('data-shown');
  check('with no load, memory, temperature (only a -70), version, uptime or WAN zone, nothing is drawn', shown0 === '', JSON.stringify(shown0));
  const t0 = await bar.innerText();
  check('and no "0 %" or "0 °C" stands in for a missing value (the control: the earlier run drew 50 % and 75 %)', !/\b0 ?%|\b0 °C/.test(t0), t0.replace(/\s+/g, ' '));
  check('the page asked for each of them (they were missing, not unasked)', hits.res > 0 && hits.sensors > 0 && hits.ifaces > 0);
  // Partial: memory only.
  S = base();
  delete S.res['cpu-load'];
  S.sensors = [];
  await load();
  check('a part missing leaves the others: memory is shown, load and temperature are not', (await page.locator('[data-testid="top-status"]').getAttribute('data-shown')) === 'vu mem wan0 wan1');
  // A read that fails: the part goes, it is not kept as a number the box did not give.
  S = base();
  await load();
  check('before the failing reads the bar has its readings', (await count('[data-testid="top-cpu"]')) === 1);
  failReads = true;
  await load();
  check('when the box refuses the reads, no reading is drawn', (await page.locator('[data-testid="top-status"]').getAttribute('data-shown')) === '', await page.locator('[data-testid="top-status"]').getAttribute('data-shown'));
  failReads = false;
  // A hot box: warning and critical, in words.
  S = base();
  S.res['cpu-load'] = '3.40 3 3';
  S.res['memory-free'] = 0.03 * 8 * GIB;
  S.sensors[1].value = '88';
  await load();
  check('80 % load is a warning in words and level, 97 % memory critical, 88 °C past warn 85 a warning', (await page.locator('[data-testid="top-cpu"]').getAttribute('data-level')) === 'warning' && (await page.locator('[data-testid="top-mem"]').getAttribute('data-level')) === 'error' && (await page.locator('[data-testid="top-temp"]').getAttribute('data-level')) === 'warning' && (await page.locator('[data-testid="top-mem"]').getAttribute('aria-label')).endsWith('critical') && (await page.locator('[data-testid="top-cpu"]').getAttribute('aria-label')).endsWith('high'), `${await val('top-cpu')} ${await val('top-mem')} ${await val('top-temp')}`);
  await shot('hot-light');
  S.sensors[1].value = '101';
  await load();
  check('101 °C past crit 100 is critical', (await page.locator('[data-testid="top-temp"]').getAttribute('data-level')) === 'error');
  S = base();
  await load();
  check('the control for the levels: a cool box has none (48 and 61 °C, 50 % and 75 %)', (await page.locator('[data-testid="top-cpu"]').getAttribute('data-level')) === 'ok' && (await page.locator('[data-testid="top-mem"]').getAttribute('data-level')) === 'ok' && (await page.locator('[data-testid="top-temp"]').getAttribute('data-level')) === 'ok');
  // CPU usage (the core's cpu-usage and cpu-core-usage): the meter shows the busy share, the tooltip each processor and the load, labelled.
  S = base();
  S.res['cpu-usage'] = 12.5;
  S.res['cpu-core-usage'] = [25, 0, 0, 25];
  await load();
  check('with usage given, the meter shows it (12.5 -> 13 %), not the 50 % the load would give', (await val('top-cpu')) === '13 %' && (await page.locator('[data-testid="top-cpu"]').getAttribute('aria-label')) === 'CPU 13 % in use', String(await val('top-cpu')));
  await page.locator('[data-testid="top-cpu"]').hover();
  await page.waitForSelector('.ant-tooltip:not(.ant-tooltip-hidden)');
  const utip = await page.locator('.ant-tooltip:not(.ant-tooltip-hidden)').last().innerText();
  check('the usage tooltip has every processor exact figure and the load average, labelled', /Processor 0\s+25\.0 %/.test(utip) && /Processor 1\s+0\.0 %/.test(utip) && /Processor 3\s+25\.0 %/.test(utip) && utip.includes('Load average') && utip.includes('2.00') && utip.includes('0.50'), utip);
  await page.mouse.move(5, 500);
  S.res['cpu-usage'] = 0;
  S.res['cpu-core-usage'] = [0, 0, 0, 0];
  await load();
  check('an idle box is 0 %, drawn, not missing', (await val('top-cpu')) === '0 %');
  S.res['cpu-usage'] = 97.3;
  await load();
  check('97 % usage is critical in words and level', (await page.locator('[data-testid="top-cpu"]').getAttribute('data-level')) === 'error' && (await page.locator('[data-testid="top-cpu"]').getAttribute('aria-label')).endsWith('critical'));
  S = base();
  await load();
  check('control: an older box with no usage falls back to the load (50 % load)', (await val('top-cpu')) === '50 %' && (await page.locator('[data-testid="top-cpu"]').getAttribute('aria-label')) === 'CPU 50 % load');
  // IPv6 address in a WAN's name or an interface that the kernel view lacks.
  S = base();
  S.ifaces = S.ifaces.filter((i) => i.name !== 'ppp0');
  await load();
  check('a WAN interface the kernel view does not list is unknown, not down', (await page.locator('[data-testid="top-wan"][data-name="ppp0"]').getAttribute('data-state')) === 'unknown');
  S = base();

  if (cfg.full) {
    // ---------------------------------------------------------- pause-all freezes them
    await load();
    await wait(1500);
    const before = await val('top-cpu');
    await page.getByTestId('live-pause').click();
    await wait(300);
    S.res['cpu-load'] = '4.00 4 4';
    S.ifaces[1]['rx-rate'] = 1_000_000_000;
    const n0 = total();
    await wait(11000);
    check('paused: nothing is read for 11 s (two turns would have been)', total() === n0, `${total() - n0} reads`);
    check('paused: the readings keep what they last showed (50 %, 12.0 Mbit/s)', (await val('top-cpu')) === before && (await page.locator('[data-testid="top-wan"][data-name="eth1"]').getAttribute('data-rx')) === '12000000');
    check('paused: the bar says its readings are frozen', (await page.locator('[data-testid="top-status"]').getAttribute('data-paused')) === 'yes');
    await page.getByTestId('live-pause').click();
    await page.waitForFunction(() => document.querySelector('[data-testid="top-cpu"]')?.getAttribute('data-value') === '100 %', null, { timeout: 8000 }).catch(() => {});
    check('resumed: the readings catch up at once (100 %, and the new rate)', (await val('top-cpu')) === '100 %' && (await page.locator('[data-testid="top-wan"][data-name="eth1"]').getAttribute('data-rx')) === '1000000000');
    S = base();

    // ---------------------------------------------------------- cost
    await load();
    await wait(7000);
    const cdp = await ctx.newCDPSession(page);
    await cdp.send('Performance.enable');
    const cpuMs = async () => {
      const m = (await cdp.send('Performance.getMetrics')).metrics;
      return ['TaskDuration'].reduce((s, k) => s + (m.find((x) => x.name === k)?.value ?? 0), 0) * 1000;
    };
    const SPAN = 60000;
    const a0 = total();
    const k0 = { ...hits };
    const c0 = await cpuMs();
    await wait(SPAN);
    const on = { reads: total() - a0, cpu: (await cpuMs()) - c0 };
    check(`reading for a minute: at most 13 reads (one every 5 s, 12 a minute, and one commit-free zones read)`, on.reads <= 13, `${on.reads} reads, ${(on.reads / (SPAN / 1000)).toFixed(3)} per second`);
    const dk = Object.fromEntries(Object.keys(hits).map((k) => [k, hits[k] - k0[k]]));
    check('the reads came in turn: interfaces 4 to 6, resource status 2 to 4, sensors 1 to 3, and no zones read without a commit', dk.ifaces >= 4 && dk.ifaces <= 6 && dk.res >= 2 && dk.res <= 4 && dk.sensors >= 1 && dk.sensors <= 3 && dk.zones === 0, JSON.stringify(dk));
    await page.getByTestId('live-pause').click();
    await wait(500);
    const a1 = total();
    const c1 = await cpuMs();
    await wait(SPAN);
    const off = { reads: total() - a1, cpu: (await cpuMs()) - c1 };
    check('paused for a minute: no reads (the page without the bar\'s reading)', off.reads === 0, `${off.reads}`);
    console.log(`COST ${fam}: bar reading ${on.reads} reads/min, page task time ${on.cpu.toFixed(0)} ms per minute (${((on.cpu / SPAN) * 100).toFixed(2)} % of a core); live updates paused ${off.reads} reads, ${off.cpu.toFixed(0)} ms per minute (${((off.cpu / SPAN) * 100).toFixed(2)} %); the bar's own: ${(on.cpu - off.cpu).toFixed(0)} ms per minute`);
    check('the bar\'s own cost in the page is under 1 % of a core (10 ms in a second)', (on.cpu - off.cpu) / SPAN < 0.01, `${(on.cpu - off.cpu).toFixed(0)} ms per minute`);
    await page.getByTestId('live-pause').click();
  }
  await page.setViewportSize({ width: 1920, height: 1080 });
} catch (e) {
  await shot('failed').catch(() => {});
  check('the run went to the end', false, String(e?.stack ?? e).slice(0, 700));
}
check('no policy violations', csp.length === 0, csp.slice(0, 3).map((v) => `${v.directive} ${v.blocked} ${v.sample}`).join(' | '));
check('no page errors', errors.length === 0, errors.slice(0, 3).join(' | '));
const miss = await page.evaluate(() => [...window.__fw.missing]).catch(() => []);
check('no string is missing from the catalogue', miss.length === 0, miss.join(','));
await browser.close();
if (failed) {
  console.log(`${failed} failed`);
  process.exit(1);
}
console.log('TOPBAR PASSED');

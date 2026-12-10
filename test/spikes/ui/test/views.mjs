// Views, off-screen protection, and the menu tree's memory.
// Every title bar is checked by bounding box against the workspace, and the saved
// layout is compared byte for byte, so a clamp that leaked into storage would show.
import { mkdirSync, writeFileSync } from 'node:fs';
import { open, settle, start } from './lib.mjs';

const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd', 'mantine'];
mkdirSync('test/results', { recursive: true });
const checks = [];
let current = '';
const check = (name, pass, detail = '') => {
  checks.push({ variant: current, name, pass, detail });
  console.log(`${pass ? 'PASS' : 'FAIL'} ${current}: ${name}${detail ? ` (${detail})` : ''}`);
};

/** Every visible window: its box, and whether its title bar and buttons are inside the workspace. */
const survey = (page) =>
  page.evaluate(() => {
    const ws = document.querySelector('[data-testid="workspace"]').getBoundingClientRect();
    const inside = (r) => r.left >= ws.left - 0.5 && r.top >= ws.top - 0.5 && r.right <= ws.right + 0.5 && r.bottom <= ws.bottom + 0.5;
    const rel = (r) => ({ x: Math.round(r.left - ws.left), y: Math.round(r.top - ws.top), w: Math.round(r.width), h: Math.round(r.height) });
    const wins = [...document.querySelectorAll('[data-winid]')].filter((w) => getComputedStyle(w).display !== 'none');
    return {
      ws: { w: Math.round(ws.width), h: Math.round(ws.height) },
      wins: wins.map((w) => {
        const title = w.querySelector('[data-testid="win-title"]').getBoundingClientRect();
        const close = w.querySelector('[data-testid="win-close"]').getBoundingClientRect();
        return { id: w.dataset.winid, kind: w.dataset.kind, box: rel(w.getBoundingClientRect()), titleInside: inside(title) && title.width > 0, closeInside: inside(close), z: Number(w.style.zIndex) };
      }),
    };
  });

const allReachable = (s) => s.wins.every((w) => w.titleInside && w.closeInside);
const describe = (s) => s.wins.filter((w) => !w.titleInside || !w.closeInside).map((w) => `${w.kind}@${w.box.x},${w.box.y} ${w.box.w}x${w.box.h}`).join('; ') || `${s.wins.length} windows, all inside ${s.ws.w}x${s.ws.h}`;
const sameBoxes = (a, b) => JSON.stringify(a.wins.map((w) => [w.kind, w.box])) === JSON.stringify(b.wins.map((w) => [w.kind, w.box]));
const wait = (page) => page.waitForTimeout(150);

const env = await start();
for (const v of variants) {
  current = v;
  const ctx = await env.browser.newContext({ viewport: { width: 2560, height: 1440 } });
  const page = await ctx.newPage();
  page.setDefaultTimeout(8000);
  const log = { csp: 0, errors: [] };
  page.on('console', (m) => {
    if (m.type() === 'error') log.errors.push(m.text().slice(0, 200));
  });
  page.on('pageerror', (e) => log.errors.push(String(e).slice(0, 200)));
  await page.addInitScript(() => document.addEventListener('securitypolicyviolation', () => { window.__cspCount = (window.__cspCount || 0) + 1; }));
  const url = `http://127.0.0.1:${env.port}/${v}`;
  await page.goto(`${url}?empty`);
  await page.waitForSelector('[data-testid="shell"]');

  // A layout that only fits a big screen, including corners, a minimised and a maximised window.
  await page.evaluate(() => {
    const { wm } = window.__spike;
    wm.open('conn', { x: 60, y: 40, w: 1500, h: 800 });
    wm.open('conn', { x: 1740, y: 960, w: 620, h: 420 });
    wm.open('graph', { x: 1860, y: 30, w: 500, h: 300 });
    wm.open('interfaces', { x: 40, y: 1160, w: 700, h: 240 });
    wm.open('routes', { x: 1100, y: 1180, w: 560, h: 220 });
    const logId = wm.open('log', { x: 900, y: 500, w: 700, h: 300 });
    wm.setMin(logId, true);
  });
  await page.waitForSelector('[data-kind="graph"] canvas');
  await wait(page);
  const big = await survey(page);
  check('big screen layout is drawn as given', big.wins.some((w) => w.box.x === 1740 && w.box.y === 960) && allReachable(big), describe(big));

  // Save through the real UI.
  await page.locator('[data-testid="views-btn"]').click();
  await page.locator('[data-testid="view-name"]').fill('Debug');
  await page.locator('[data-testid="view-save"]').click();
  await page.keyboard.press('Escape');
  const saved = await page.evaluate(() => window.__spike.views.raw('Debug'));
  check('view is saved with its intended geometry', !!saved && JSON.parse(saved).windows.length === 6, `${saved?.length} bytes`);

  // Live resize, in steps, watching every one.
  for (const [w, h] of [[1920, 1080], [1024, 700]]) {
    await page.setViewportSize({ width: w, height: h });
    await wait(page);
    const s = await survey(page);
    check(`live resize to ${w}x${h}: every title bar inside`, allReachable(s), describe(s));
    await page.screenshot({ path: `screenshots/views-${v}-${w}x${h}.png` });
  }
  let stepsOk = true;
  let stepsDetail = '';
  for (let w = 2560, h = 1440; w >= 800; w -= 220, h -= 110) {
    await page.setViewportSize({ width: w, height: h });
    await wait(page);
    const s = await survey(page);
    if (!allReachable(s)) {
      stepsOk = false;
      stepsDetail = `${w}x${h}: ${describe(s)}`;
    }
  }
  check('every step of a slow shrink from 2560x1440 to 800x560', stepsOk, stepsDetail);

  // A plain click on a clamped window must not make the clamp permanent.
  await page.setViewportSize({ width: 1024, height: 700 });
  await wait(page);
  const clicks = (await survey(page)).wins;
  for (const w of clicks) {
    await page.evaluate((id) => window.__spike.wm.focus(Number(id)), w.id);
    await page.locator(`[data-winid="${w.id}"] .fw-win-name`).click({ force: true });
  }
  await wait(page);

  await page.setViewportSize({ width: 2560, height: 1440 });
  await wait(page);
  const back = await survey(page);
  check('back on 2560x1440, the original layout returned exactly', sameBoxes(big, back), JSON.stringify(back.wins.map((w) => w.box)));
  const savedAfter = await page.evaluate(() => window.__spike.views.raw('Debug'));
  check('the saved view is byte for byte unchanged', savedAfter === saved);

  // Opening the view on smaller screens, from a fresh load.
  for (const [w, h] of [[1920, 1080], [1024, 700]]) {
    await page.setViewportSize({ width: w, height: h });
    await page.goto(`${url}?empty`);
    await page.waitForSelector('[data-testid="shell"]');
    await page.locator('[data-testid="views-btn"]').click();
    await page.locator('[data-testid="view-open-Debug"]').click();
    await page.waitForSelector('[data-kind="graph"]');
    await wait(page);
    const s = await survey(page);
    check(`view opened at ${w}x${h}: every title bar inside`, allReachable(s) && s.wins.length === 5, describe(s));
    const stacked = new Set(s.wins.map((x) => `${x.box.x},${x.box.y}`)).size === s.wins.length;
    check(`view opened at ${w}x${h}: no two windows exactly on top of each other`, stacked, s.wins.map((x) => `${x.box.x},${x.box.y}`).join(' '));
  }
  await page.setViewportSize({ width: 2560, height: 1440 });
  await wait(page);
  check('that view, grown back to 2560x1440, is the original', sameBoxes(big, await survey(page)));

  // A reload restores the session, and fits it too, with no damage to it.
  await page.setViewportSize({ width: 1024, height: 700 });
  await page.waitForTimeout(450);
  await page.goto(url);
  await page.waitForSelector('[data-kind="graph"]');
  await wait(page);
  const reloaded = await survey(page);
  check('session reload at 1024x700: every title bar inside', allReachable(reloaded), describe(reloaded));
  await page.setViewportSize({ width: 2560, height: 1440 });
  await wait(page);
  check('that session, grown back to 2560x1440, is the original', sameBoxes(big, await survey(page)));

  // A real move while clamped does count: only that window changes.
  await page.setViewportSize({ width: 1024, height: 700 });
  await wait(page);
  const before = await survey(page);
  const mover = before.wins.find((w) => w.kind === 'routes');
  await page.evaluate((id) => window.__spike.wm.focus(Number(id)), mover.id);
  const t = await page.locator(`[data-winid="${mover.id}"] [data-testid="win-title"]`).boundingBox();
  await page.mouse.move(t.x + 80, t.y + 8);
  await page.mouse.down();
  await page.mouse.move(t.x + 20, t.y - 90, { steps: 6 });
  await page.mouse.up();
  await wait(page);
  await page.setViewportSize({ width: 2560, height: 1440 });
  await wait(page);
  const afterMove = await survey(page);
  const moved = afterMove.wins.find((w) => w.id === mover.id);
  const others = afterMove.wins.filter((w) => w.id !== mover.id);
  const bigOthers = big.wins.filter((w) => w.kind !== 'routes');
  check('dragging a clamped window moves that one for good (control)', moved.box.x !== big.wins.find((w) => w.kind === 'routes').box.x);
  check('and leaves every other window as saved', JSON.stringify(others.map((w) => w.box)) === JSON.stringify(bigOthers.map((w) => w.box)));

  // Negative control: without the fit, the same check must fail, or it proves nothing.
  const off = await ctx.newPage();
  await off.setViewportSize({ width: 1024, height: 700 });
  await off.goto(`${url}?empty&nofit`);
  await off.waitForSelector('[data-testid="shell"]');
  await off.evaluate(() => window.__spike.views.open('Debug'));
  await off.waitForSelector('[data-kind="graph"]', { state: 'attached' });
  await wait(off);
  const unprotected = await survey(off);
  check('with protection off, title bars do leave the workspace (control)', !allReachable(unprotected), describe(unprotected));
  await off.close();

  // Reset window positions
  for (const [w, h, name] of [[1024, 700, 'cascade or tile'], [1920, 1080, 'tile']]) {
    await page.setViewportSize({ width: w, height: h });
    await wait(page);
    await page.locator('[data-testid="views-btn"]').click();
    await page.locator('[data-testid="reset-positions"]').click();
    await wait(page);
    const s = await survey(page);
    const whole = s.wins.every((x) => x.box.x >= 0 && x.box.y >= 0 && x.box.x + x.box.w <= s.ws.w && x.box.y + x.box.h <= s.ws.h);
    const distinct = new Set(s.wins.map((x) => `${x.box.x},${x.box.y}`)).size === s.wins.length;
    check(`reset at ${w}x${h} (${name}): all fit, none stacked`, allReachable(s) && whole && distinct, s.wins.map((x) => `${x.box.x},${x.box.y} ${x.box.w}x${x.box.h}`).join(' | '));
    await page.screenshot({ path: `screenshots/views-${v}-reset-${w}x${h}.png` });
  }
  const savedAfterReset = await page.evaluate(() => window.__spike.views.raw('Debug'));
  check('reset leaves the saved view alone', savedAfterReset === saved);

  // Reset with 20 windows on a small screen: the case most likely to overflow.
  await page.setViewportSize({ width: 1024, height: 700 });
  await wait(page);
  await page.evaluate(() => {
    const { wm } = window.__spike;
    wm.closeAll();
    for (let i = 0; i < 20; i++) wm.open(i % 2 ? 'routes' : 'interfaces', { x: 2000, y: 1200, w: 900, h: 600 });
    wm.resetPositions();
  });
  await page.waitForTimeout(400);
  const crowd = await survey(page);
  check('reset with 20 windows at 1024x700: all inside, none stacked', allReachable(crowd) && new Set(crowd.wins.map((x) => `${x.box.x},${x.box.y}`)).size === 20, describe(crowd));

  // Tiled on a big screen, then the browser shrinks. No reset this time.
  await page.setViewportSize({ width: 2560, height: 1440 });
  await wait(page);
  await page.evaluate(() => {
    const { wm } = window.__spike;
    wm.closeAll();
    for (let i = 0; i < 20; i++) wm.open(i % 2 ? 'routes' : 'interfaces');
    wm.resetPositions();
  });
  await page.waitForTimeout(300);
  await page.setViewportSize({ width: 1024, height: 700 });
  await page.waitForTimeout(400);
  const squeezed = await survey(page);
  check('20 tiled windows squeezed to 1024x700: all inside, none stacked', allReachable(squeezed) && new Set(squeezed.wins.map((x) => `${x.box.x},${x.box.y}`)).size === 20, describe(squeezed));

  // Bringing one back from the taskbar
  await page.evaluate(() => {
    const { wm } = window.__spike;
    wm.closeAll();
    wm.open('interfaces', { x: 20, y: 20, w: 500, h: 300 });
    wm.open('routes', { x: 60, y: 60, w: 500, h: 300 });
  });
  await wait(page);
  const ids = (await survey(page)).wins.map((w) => w.id);
  const [lower, upper] = ids;
  const task = (id) => page.locator(`[data-task="${id}"]`);
  const topAt = (x, y) => page.evaluate(([px, py]) => {
    const ws = document.querySelector('[data-testid="workspace"]').getBoundingClientRect();
    return document.elementFromPoint(ws.x + px, ws.y + py)?.closest('[data-winid]')?.dataset.winid;
  }, [x, y]);
  check('before: the later window is on top', (await topAt(200, 150)) === upper);
  await task(lower).click();
  await wait(page);
  check('clicking a taskbar entry raises that window', (await topAt(200, 150)) === lower);
  await page.locator(`[data-winid="${lower}"] [data-testid="win-min"]`).click();
  await wait(page);
  const hidden = await page.locator(`[data-winid="${lower}"]`).isVisible();
  check('minimise hides the window', !hidden);
  check('its taskbar entry stays, marked as minimised', (await task(lower).getAttribute('class')).includes('min'));
  await task(lower).click();
  await wait(page);
  check('clicking the entry brings it back on top', (await page.locator(`[data-winid="${lower}"]`).isVisible()) && (await topAt(200, 150)) === lower);
  await task(upper).click({ button: 'right' });
  await page.locator('[data-testid="task-bring-back"]').click();
  await wait(page);
  const centred = (await survey(page)).wins.find((w) => w.id === upper);
  const wsNow = (await survey(page)).ws;
  check('"Bring back to centre" centres that window', Math.abs(centred.box.x - (wsNow.w - centred.box.w) / 2) <= 1 && Math.abs(centred.box.y - (wsNow.h - centred.box.h) / 2) <= 1, JSON.stringify(centred.box));

  // Icons: a title bar and its taskbar entry show the same one.
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.evaluate(() => {
    const { wm } = window.__spike;
    wm.closeAll();
    for (const k of ['conn', 'graph', 'interfaces', 'routes', 'log', 'zones']) wm.open(k);
  });
  await page.waitForTimeout(300);
  const icons = await page.evaluate(() => [...document.querySelectorAll('[data-winid]')].map((w) => {
    const title = w.querySelector('[data-testid="win-title"] [data-kind-icon]');
    const task = document.querySelector(`[data-task="${w.dataset.winid}"] [data-kind-icon]`);
    const t = title.getBoundingClientRect();
    const b = task.getBoundingClientRect();
    return { kind: w.dataset.kind, title: title.dataset.kindIcon, task: task.dataset.kindIcon, same: title.querySelector('path').getAttribute('d') === task.querySelector('path').getAttribute('d'), svgs: title.querySelector('svg') && task.querySelector('svg') ? true : false, sizes: [t.width, t.height, b.width, b.height], external: !!document.querySelector('img[src^="http"], link[href^="http"]') };
  }));
  check('title bar and taskbar entry show the same icon, for each window type', icons.every((i) => i.title === i.kind && i.task === i.kind && i.same), icons.map((i) => i.kind).join(','));
  check('those icons are all one size', new Set(icons.flatMap((i) => i.sizes)).size === 1, `${[...new Set(icons.flatMap((i) => i.sizes))]} px`);
  check('each window type has its own icon', new Set(await page.evaluate(() => [...document.querySelectorAll('[data-winid] [data-testid="win-title"] [data-kind-icon] path')].map((p) => p.getAttribute('d')))).size === 6);

  // The phone: one window, always reachable.
  await page.setViewportSize({ width: 390, height: 844 });
  await wait(page);
  const phone = await survey(page);
  check('at phone width there is one full-screen window, inside', phone.wins.length === 1 && allReachable(phone), describe(phone));
  await page.setViewportSize({ width: 1920, height: 1080 });

  // Menu tree memory. Fresh state first, so a default can't pass as a memory.
  const inMenu = (p, text) => p.locator('[data-testid="menu"]').getByText(text, { exact: true });
  const fresh = await env.browser.newContext({ viewport: { width: 1920, height: 1080 } });
  const fp = await fresh.newPage();
  await fp.goto(`${url}?empty`);
  await fp.waitForSelector('[data-testid="menu"]');
  await fp.waitForTimeout(300);
  check('a new user sees Firewall open and IP closed (control)', (await inMenu(fp, 'Zones').isVisible()) && !(await inMenu(fp, 'Addresses').isVisible()));
  await inMenu(fp, 'IP').click();
  await inMenu(fp, 'Firewall').click();
  await fp.waitForTimeout(600);
  check('the tree changes when clicked', (await inMenu(fp, 'Addresses').isVisible()) && !(await inMenu(fp, 'Zones').isVisible()));
  await fp.reload();
  await fp.waitForSelector('[data-testid="menu"]');
  await fp.waitForTimeout(300);
  check('the tree survives a reload', (await inMenu(fp, 'Addresses').isVisible()) && !(await inMenu(fp, 'Zones').isVisible()));
  const fp2 = await fresh.newPage();
  await fp2.goto(`${url}?empty`);
  await fp2.waitForSelector('[data-testid="menu"]');
  await fp2.waitForTimeout(300);
  check('and a new tab', (await inMenu(fp2, 'Addresses').isVisible()) && !(await inMenu(fp2, 'Zones').isVisible()));
  await fresh.close();

  const csp = await page.evaluate(() => window.__cspCount || 0);
  check('no CSP violations on this page', csp === 0, String(csp));
  check('no console or page errors', log.errors.length === 0, log.errors[0] ?? '');
  await settle(page);
  await ctx.close();
}
await env.stop();
writeFileSync('test/results/views.json', JSON.stringify(checks, null, 2));
const failed = checks.filter((c) => !c.pass);
console.log(`\n${checks.length - failed.length}/${checks.length} checks passed`);
failed.forEach((f) => console.log(`FAILED ${f.variant}: ${f.name} (${f.detail})`));

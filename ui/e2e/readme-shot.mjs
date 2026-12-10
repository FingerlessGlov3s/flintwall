// The README's screenshots (assets/readme/desktop.png, desktop-dark.png), taken in headless Edge at 1920 x 1080 against the
// box internal/web/readmeshot_test.go starts (FLINTWALL_UI_SHOT=assets/readme go test ./internal/web -run TestUIScreenshot).
// It logs in, opens the windows and puts them where they read well. The one argument is the JSON file the test writes.
import { readFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import * as pw from 'playwright-core';
import { pickTheme } from './theme.mjs';

const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
mkdirSync(cfg.out, { recursive: true });
const browser = await pw.chromium.launch({ channel: 'msedge', headless: true, ignoreDefaultArgs: ['--hide-scrollbars'] });
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1920, height: 1080 }, colorScheme: 'light' });
const page = await ctx.newPage();
page.on('pageerror', (e) => console.log('pageerror', String(e).slice(0, 200)));
await page.goto(cfg.url + '/', { waitUntil: 'load' });
await page.locator('#fw-name').fill('alice');
await page.locator('#fw-password').fill(cfg.password);
await page.getByTestId('login-submit').click();
await page.locator('[data-testid="shell"]').waitFor({ state: 'visible', timeout: 20000 });
await page.waitForTimeout(1500);
// The tour box's own Test menu (its stand-in objects) is not part of what a box shows.
await page.evaluate(() => {
  for (const t of document.querySelectorAll('[data-testid="menu-submenu-title"], .ant-menu-submenu-title')) if (t.textContent.trim() === 'Test') (t.closest('li') ?? t).style.display = 'none';
});

const ws = await page.evaluate(() => { const r = document.querySelector('[data-testid="desktop"], .fw-desktop')?.getBoundingClientRect(); return r ? [r.x, r.y, r.width, r.height] : null; });
console.log('workspace', JSON.stringify(ws));
const place = (kind, box) => page.evaluate(([k, b]) => { const w = window.__fw.wm.get().filter((x) => x.kind === k).pop(); window.__fw.wm.place(w.id, b); }, [kind, box]);

// Firewall rules, by zone, every pair open so the rules show.
await page.getByTestId('menu-rules').click();
const rules = page.getByTestId('rules-window').last();
await rules.waitFor({ state: 'visible' });
await rules.getByTestId('rules-view').getByText('By zone').click();
await page.waitForTimeout(500);
for (const pair of ['TRUST>INTERNET', 'TRUST>DMZ', 'INTERNET>DMZ']) {
  const p = rules.locator(`[data-testid="rules-pair"][data-pair="${pair}"]`);
  if ((await p.getAttribute('data-open')) === '0') await p.getByTestId('rules-toggle').click();
}

// The dashboard: without the system card (the stand-in has no processor), the pending count and the alarms card.
await page.getByTestId('menu-dashboard').click();
const dash = page.locator('[data-testid="dashboard"]');
await dash.waitFor({ state: 'visible' });
await dash.getByTestId('dash-edit').click();
for (const type of ['system', 'pending', 'alarms']) await dash.locator(`[data-testid="dash-widget"][data-type="${type}"] [data-testid="dash-remove"]`).click();
await dash.getByTestId('dash-edit').click();

// The traffic graph of the WAN port, a day of it, from the box's history.
await page.evaluate(() => window.__fw.wm.open({ kind: 'traffic', path: '/interface/ethernet', arg: JSON.stringify({ path: '/interface/ethernet', name: 'ether1', range: '24h' }) }));
await page.locator('[data-testid="traffic-window"]').waitFor({ state: 'visible' });

// The interfaces, without the columns that only repeat.
await page.evaluate(() => window.__fw.wm.open({ kind: 'list', path: '/interface' }));
const ifaces = page.locator('[data-testid="list-window"][data-path="/interface"]');
await ifaces.waitFor({ state: 'visible' });
await ifaces.getByTestId('list-columns').click();
for (const col of ['default-name', 'mac-address', 'rate-history']) await page.locator('.ant-dropdown:visible .ant-dropdown-menu-item', { hasText: new RegExp(`^${col}\\b`) }).click();
await page.keyboard.press('Escape');
await page.waitForTimeout(3000);
await place('rules', { x: 8, y: 8, w: 1030, h: 1000 });
await place('dashboard', { x: 1046, y: 8, w: 666, h: 360 });
await place('traffic', { x: 1046, y: 376, w: 666, h: 328 });
await place('list', { x: 1046, y: 712, w: 666, h: 296 });
await page.evaluate(() => document.querySelectorAll('[data-testid="rules-window"], [data-testid="rules-window"] *').forEach((e) => { e.scrollTop = 0; }));
await page.waitForTimeout(3000);
const dump = await page.evaluate(() => window.__fw.wm.get().map((w) => `${w.id}:${w.kind}:${w.path}:${w.x},${w.y},${w.w},${w.h}`));
console.log(dump.join('\n'));
await page.screenshot({ path: join(cfg.out, 'desktop.png') });
await pickTheme(page, 'Dark');
await page.waitForTimeout(2500);
await page.screenshot({ path: join(cfg.out, 'desktop-dark.png') });
console.log('SHOTS DONE');
await ctx.request.get(cfg.url + '/rest/session').then(async (r) => { const s = await r.json(); await ctx.request.post(cfg.url + '/logout', { form: { csrf: s.csrf }, maxRedirects: 0 }); }).catch(() => {});
await browser.close();

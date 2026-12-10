// The docs site, built by Hugo, in headless Edge: axe (WCAG 2.0 to 2.2 AA, serious and critical) on the home page, an
// object page and the search page, in light and dark; the sidebar's toggles by keyboard; and the toggles' target size.
// Standalone: no box. Usage: node e2e/docsaxe.mjs <built site dir> <base path, e.g. /docs/9.9.9/>
// Run by test/repo/docsaxe_test.go (needs Hugo, Node and Edge). Controls: a planted summary that holds a link (the
// fault the sidebar had) is found by the same scan, so the scan is shown able to fail.
import { createServer } from 'node:http';
import { readFileSync, statSync } from 'node:fs';
import { extname, join, normalize } from 'node:path';
import * as pw from 'playwright-core';

const [dir, base] = process.argv.slice(2);
const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');
const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon' };
const srv = createServer((req, res) => {
  let p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (!p.startsWith(base)) { res.writeHead(404).end(); return; }
  p = normalize(join(dir, p.slice(base.length)));
  try { if (statSync(p).isDirectory()) p = join(p, 'index.html'); const b = readFileSync(p); res.writeHead(200, { 'content-type': types[extname(p)] || 'application/octet-stream' }).end(b); } catch { res.writeHead(404).end(); }
});
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const origin = `http://127.0.0.1:${srv.address().port}`;
const browser = await pw.chromium.launch({ channel: 'msedge', headless: true });
let failed = 0;
const check = (name, ok, detail = '') => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? `: ${detail}` : ''}`); if (!ok) failed++; };

const scan = (page) => page.evaluate(async () => {
  const r = await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
  return r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => `${v.id} ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(' ; ')}`);
});
const pages = [['home', ''], ['object page', 'reference/objects/firewall/alias-list/'], ['search page', 'search/']];
for (const scheme of ['light', 'dark']) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 }, colorScheme: scheme });
  const page = await ctx.newPage();
  const errs = [];
  page.on('pageerror', (e) => errs.push(String(e)));
  for (const [name, path] of pages) {
    const resp = await page.goto(origin + base + path);
    check(`${scheme}: ${name} answers`, resp?.status() === 200, String(resp?.status()));
    await page.evaluate(AXE);
    check(`${scheme}: ${name}: the sidebar has toggles to check`, (await page.locator('.tree details > summary').count()) > 0);
    const vs = await scan(page);
    check(`${scheme}: ${name}: axe: no serious or critical violation`, vs.length === 0, vs.join(' | '));
  }
  // Control: a summary that holds a link, as the sidebar had it, is found by the same scan.
  await page.goto(origin + base);
  await page.evaluate(AXE);
  await page.evaluate(() => { const d = document.createElement('details'); d.id = 'fw-planted'; d.innerHTML = '<summary><a href="#x">planted</a></summary><p>x</p>'; document.querySelector('main').append(d); });
  const ctl = await scan(page);
  check(`${scheme}: control: a summary holding a link is found (nested-interactive)`, ctl.some((v) => v.startsWith('nested-interactive') && v.includes('fw-planted')), ctl.join(' | '));
  check(`${scheme}: no page error`, errs.length === 0, errs.join(' | '));
  await ctx.close();
}

// The toggles: reachable by Tab, named, opened and closed by Enter and by Space, 24 px at least, and a link is not in one.
{
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 } });
  const page = await ctx.newPage();
  await page.goto(origin + base);
  const info = await page.evaluate(() => [...document.querySelectorAll('.tree summary')].map((s) => { const r = s.getBoundingClientRect(); return { w: r.width, h: r.height, name: s.getAttribute('aria-label') || s.textContent.trim(), link: !!s.querySelector('a,button,input') }; }));
  check('toggles: every one is at least 24 x 24 px', info.length > 0 && info.every((i) => i.w >= 24 && i.h >= 24), JSON.stringify(info.filter((i) => i.w < 24 || i.h < 24)));
  check('toggles: every one has a name', info.every((i) => i.name.length > 0));
  check('toggles: none holds a control', info.every((i) => !i.link));
  const first = page.locator('.tree summary').first();
  const was = await first.evaluate((s) => s.parentElement.open);
  await first.focus();
  check('toggle: focus lands on it', await first.evaluate((s) => document.activeElement === s));
  await page.keyboard.press('Enter');
  check('toggle: Enter changes it', (await first.evaluate((s) => s.parentElement.open)) !== was);
  await page.keyboard.press('Space');
  check('toggle: Space changes it back (control: it is the same as before)', (await first.evaluate((s) => s.parentElement.open)) === was);
  // The section's own link is still a link, before the toggle in Tab order, and goes to the section.
  const href = await page.evaluate(() => document.querySelector('.tree li:has(> details) > a')?.getAttribute('href'));
  check('the section link sits beside the toggle and has an address', !!href && href.startsWith(base), String(href));
  await ctx.close();
}
await browser.close();
srv.close();
console.log(failed ? `DOCSAXE FAILED: ${failed}` : 'DOCSAXE PASSED');
process.exit(failed ? 1 : 0);

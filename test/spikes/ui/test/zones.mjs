// Zone colours: measured contrast for every palette colour, in both themes and
// densities, that the name is always there, and that nothing clips. Plus screenshots
// through simulated colour blindness, since the claim is "not colour alone".
import { mkdirSync, writeFileSync } from 'node:fs';
import { COMBOS, open, setMode } from './lib.mjs';
import { start } from './lib.mjs';

const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd', 'antd-tanstack', 'mantine'];
mkdirSync('test/results', { recursive: true });
mkdirSync('screenshots/zones', { recursive: true });

const lum = ([r, g, b]) => {
  const f = (c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
};
const parse = (s) => s.match(/[\d.]+/g).slice(0, 3).map(Number);
const contrast = (a, b) => {
  const [x, y] = [lum(parse(a)), lum(parse(b))].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

const results = [];
const checks = [];
const check = (name, pass, detail = '') => {
  checks.push({ name, pass, detail });
  console.log(`${pass ? 'PASS' : 'FAIL'} ${name}${detail ? ` (${detail})` : ''}`);
};

// A control for the formula itself: black on white is 21, and white on white is 1.
check('contrast formula: black on white is 21', Math.abs(contrast('rgb(0,0,0)', 'rgb(255,255,255)') - 21) < 0.01);
check('contrast formula: white on white is 1', Math.abs(contrast('rgb(255,255,255)', 'rgb(255,255,255)') - 1) < 0.01);

const env = await start();
for (const v of variants) {
  const s = await open(env, v, { query: 'empty&still' });
  const { page } = s;
  page.setDefaultTimeout(8000);
  await page.evaluate(() => {
    const { wm } = window.__spike;
    wm.open('zones', { x: 10, y: 10, w: 560, h: 420 });
    wm.open('log', { x: 580, y: 10, w: 800, h: 300 });
    wm.open('interfaces', { x: 10, y: 440, w: 660, h: 260 });
    wm.open('routes', { x: 680, y: 320, w: 560, h: 240 });
    wm.open('conn', { x: 10, y: 710, w: 1400, h: 280 });
  });
  await page.waitForSelector('[data-testid="zone-row-INTERNET"] .fw-zone');
  await page.waitForSelector('[data-kind="conn"] .fw-zone');
  for (const [theme, density] of COMBOS) {
    await setMode(page, theme, density);
    await page.waitForTimeout(250);
    const data = await page.evaluate(() => {
      const zoneRows = [...document.querySelectorAll('[data-kind="zones"] .fw-zone')];
      const surface = getComputedStyle(document.querySelector('[data-kind="zones"] .fw-list')).backgroundColor;
      const chips = zoneRows.map((c) => {
        const cs = getComputedStyle(c);
        return { name: c.textContent, colour: c.dataset.c, fg: cs.color, bg: cs.backgroundColor, bar: cs.borderLeftColor, size: cs.fontSize, h: c.getBoundingClientRect().height, clipped: c.scrollWidth > c.clientWidth + 1 };
      });
      const everywhere = [...document.querySelectorAll('.fw-zone')].map((c) => ({ name: c.textContent, ok: c.textContent.length > 0 && /^[A-Z]+$/.test(c.textContent), colour: c.dataset.c, kind: c.closest('[data-kind]').dataset.kind }));
      const pairs = [...document.querySelectorAll('.fw-zones')].map((p) => p.querySelectorAll('.fw-zone').length);
      const cells = [...document.querySelectorAll('[data-kind="conn"] .fw-zones')].map((p) => {
        const cell = p.parentElement;
        const row = p.getBoundingClientRect();
        const box = cell.getBoundingClientRect();
        return { pair: p.textContent, inside: row.right <= box.right + 0.5 && row.top >= box.top - 0.5 && row.bottom <= box.bottom + 0.5 };
      });
      return { surface, chips, everywhere, pairs, cells };
    });
    const rows = data.chips.map((c) => ({ variant: v, theme, density, ...c, textContrast: +contrast(c.fg, c.bg).toFixed(2), barContrast: +contrast(c.bar, data.surface).toFixed(2) }));
    results.push(...rows);
    const low = rows.filter((r) => r.textContrast < 4.5);
    const lowBar = rows.filter((r) => r.barContrast < 3);
    const label = `${v} ${theme}/${density}`;
    check(`${label}: all 10 palette colours in use`, new Set(rows.map((r) => r.colour)).size === 10);
    check(`${label}: chip text at least 4.5:1`, low.length === 0, `lowest ${Math.min(...rows.map((r) => r.textContrast))}${low.length ? `, failing ${low.map((r) => r.colour)}` : ''}`);
    check(`${label}: colour bar at least 3:1 against the window`, lowBar.length === 0, `lowest ${Math.min(...rows.map((r) => r.barContrast))}${lowBar.length ? `, failing ${lowBar.map((r) => r.colour)}` : ''}`);
    check(`${label}: chips show their name everywhere`, data.everywhere.every((e) => e.ok), `${data.everywhere.length} chips in ${[...new Set(data.everywhere.map((e) => e.kind))].join(', ')}`);
    check(`${label}: every pair has both colours`, data.pairs.every((n) => n === 2), `${data.pairs.length} pairs`);
    check(`${label}: no chip is clipped`, rows.every((r) => !r.clipped) && data.cells.every((c) => c.inside), `${data.cells.filter((c) => !c.inside).map((c) => c.pair).slice(0, 3)}`);
    check(`${label}: chip text size`, rows.every((r) => r.size === (density === 'compact' ? '11px' : '12px')), rows[0].size);
    await page.screenshot({ path: `screenshots/zones/${v}-${theme}-${density}.png` });
  }

  // The operator assigns a colour, and it applies everywhere, at once, and stays.
  await setMode(page, 'light', 'compact');
  const before = await page.evaluate(() => document.querySelector('[data-testid="zone-row-LAB"] .fw-zone').dataset.c);
  await page.locator('[data-testid="zone-row-LAB"] .fw-swatch[data-c="green"]').click();
  const after = await page.evaluate(() => [...new Set([...document.querySelectorAll('.fw-zone[data-zone="LAB"]')].map((c) => c.dataset.c))]);
  check(`${v}: assigning a colour updates every chip for that zone`, before !== 'green' && after.length === 1 && after[0] === 'green', `${before} -> ${after}`);
  await page.reload();
  await page.waitForSelector('[data-testid="shell"]');
  await page.waitForTimeout(300);
  const persisted = await page.evaluate(() => {
    const { wm } = window.__spike;
    wm.closeAll();
    wm.open('zones');
    return new Promise((ok) => setTimeout(() => ok(document.querySelector('[data-testid="zone-row-LAB"] .fw-zone')?.dataset.c), 400));
  });
  check(`${v}: the assignment survives a reload`, persisted === 'green', persisted);
  check(`${v}: no CSP violations`, s.log.csp.length === 0, String(s.log.csp.length));
  check(`${v}: no console errors`, s.log.console.length === 0, s.log.console[0] ?? '');
  await s.close();
}

// Simulated colour blindness, to look at by eye.
const cb = await open(env, 'antd', { query: 'empty&still' });
await cb.page.evaluate(() => window.__spike.openDemo());
await cb.page.waitForSelector('[data-kind="conn"] .fw-zone');
await cb.page.waitForTimeout(500);
const cdp = await cb.ctx.newCDPSession(cb.page);
for (const type of ['deuteranopia', 'protanopia', 'achromatopsia']) {
  await cdp.send('Emulation.setEmulatedVisionDeficiency', { type });
  await cb.page.waitForTimeout(200);
  await cb.page.screenshot({ path: `screenshots/zones/vision-${type}.png` });
}
await cb.close();
await env.stop();

writeFileSync('test/results/zones.json', JSON.stringify({ results, checks }, null, 2));
const seen = {};
for (const r of results) {
  const k = `${r.theme} ${r.colour}`;
  seen[k] = seen[k] ?? { text: r.textContrast, bar: r.barContrast };
}
console.log('\ncolour: text contrast / bar contrast');
for (const [k, val] of Object.entries(seen)) console.log(`  ${k.padEnd(16)} ${val.text} / ${val.bar}`);
const failed = checks.filter((c) => !c.pass);
console.log(`\n${checks.length - failed.length}/${checks.length} checks passed`);
failed.forEach((f) => console.log(`FAILED ${f.name} (${f.detail})`));

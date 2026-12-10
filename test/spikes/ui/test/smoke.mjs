// Loads each variant under the strict CSP and says what happened. A quick look, not a measurement.
import { mkdirSync } from 'node:fs';
import { start, open, settle } from './lib.mjs';

const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd-runtime', 'antd-naive', 'antd', 'antd-tanstack', 'mantine'];
const out = process.env.OUT ?? 'screenshots/smoke';
mkdirSync(out, { recursive: true });
const env = await start();
for (const v of variants) {
  const s = await open(env, v);
  await s.page.waitForTimeout(2500);
  await settle(s.page);
  const info = await s.page.evaluate(() => {
    const cell = document.querySelector('.ant-table-cell, .fw-grid-cell');
    const cs = cell && getComputedStyle(cell);
    return {
      styleEls: document.querySelectorAll('style').length,
      styleTextLen: [...document.querySelectorAll('style')].reduce((a, b) => a + b.textContent.length, 0),
      rows: document.querySelectorAll('.ant-table-row, .fw-grid-row').length,
      cell: cs && { font: cs.fontSize, padding: cs.padding, color: cs.color },
      primaryVar: cell && getComputedStyle(cell).getPropertyValue('--ant-color-primary'),
    };
  });
  console.log(v, JSON.stringify({ csp: s.log.csp.length, cspSample: s.log.csp.slice(0, 2), console: s.log.console.slice(0, 3), errs: s.log.pageErrors.slice(0, 3), failed: s.log.failed, info }));
  await s.page.screenshot({ path: `${out}/${v}.png` });
  await s.close();
}
await env.stop();

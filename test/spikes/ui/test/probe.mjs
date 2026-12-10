// Strict CSP, component by component: open each thing, and note what it violates.
// A clean table proves little if a Modal breaks the policy the first time it opens.
import { mkdirSync, writeFileSync } from 'node:fs';
import { open, setMode, settle, start } from './lib.mjs';

const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd', 'mantine', 'antd-naive', 'antd-runtime'];
mkdirSync('test/results', { recursive: true });
mkdirSync('screenshots/probe', { recursive: true });
const env = await start();
const out = {};

for (const v of variants) {
  const s = await open(env, v, { query: 'empty&still' });
  const { page, log } = s;
  page.setDefaultTimeout(6000);
  const result = (out[v] = { steps: [], afterLoad: log.csp.length });
  let last = log.csp.length;
  const step = async (name, fn, { check } = {}) => {
    let error = '';
    let ok = true;
    try {
      await fn();
      await page.waitForTimeout(350);
      if (check) ok = await check();
    } catch (e) {
      error = String(e).split('\n')[0].slice(0, 160);
      ok = false;
    }
    const added = log.csp.length - last;
    last = log.csp.length;
    result.steps.push({ name, violations: added, works: ok, error, sample: log.csp.slice(-Math.max(added, 0)).slice(0, 1).map((c) => c.directive)[0] ?? '' });
    console.log(`${v.padEnd(13)} ${name.padEnd(22)} violations ${added} ${ok ? 'ok' : 'BROKEN'} ${error}`);
  };
  const close = async () => { await page.keyboard.press('Escape'); await page.waitForTimeout(300); };
  const visible = (sel) => () => page.locator(sel).first().isVisible();
  const text = (t) => () => page.getByText(t).first().isVisible();

  await step('load shell', async () => {});
  await step('open probe window', async () => {
    await page.evaluate(() => window.__spike.wm.open('probe', { x: 8, y: 8, w: 1100, h: 620 }));
    await page.waitForSelector('[data-testid="probe"]', { timeout: 20000, state: 'attached' });
  });
  await page.screenshot({ path: `screenshots/probe/${v}-light.png` });
  await step('open table window', async () => {
    await page.evaluate(() => window.__spike.wm.open('conn', { x: 700, y: 400, w: 700, h: 300 }));
    await page.waitForSelector('[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid', { timeout: 20000 });
  });
  await page.evaluate(() => { const { wm } = window.__spike; wm.focus(wm.get()[0].id); });
  await step('modal open', () => page.locator('[data-testid="p-modal"]').click(), { check: text('Commit 3 pending changes?') });
  await page.screenshot({ path: `screenshots/probe/${v}-modal.png` });
  await step('modal close', close);
  await step('drawer open', () => page.locator('[data-testid="p-drawer"]').click(), { check: text('Event details') });
  await step('drawer close', close);
  if (await page.locator('[data-testid="p-message"]').count()) {
    await step('message', () => page.locator('[data-testid="p-message"]').click(), { check: visible('.ant-message-notice') });
    await step('notification', () => page.locator('[data-testid="p-notify"]').click(), { check: visible('.ant-notification-notice') });
  }
  await step('popconfirm', () => page.locator('[data-testid="p-popconfirm"]').click(), { check: text('Kill 12 connections?') });
  await step('popconfirm close', close);
  await step('tooltip', () => page.locator('[data-testid="p-tooltip"]').hover(), { check: visible('.ant-tooltip, .mantine-Tooltip-tooltip') });
  await step('dropdown', () => page.locator('[data-testid="p-dropdown"]').click(), { check: visible('.ant-dropdown, .mantine-Menu-dropdown') });
  await step('dropdown close', close);
  await step('select', async () => {
    const sel = page.locator('[data-testid="p-select"]');
    await sel.click();
  }, { check: visible('.ant-select-dropdown, .mantine-Select-dropdown') });
  await step('select close', close);
  if (await page.locator('[data-testid="p-date"]').count()) {
    await step('date picker', () => page.locator('[data-testid="p-date"]').click(), { check: visible('.ant-picker-dropdown') });
    await step('date picker close', close);
  }
  await step('textarea, fixed rows', () => page.locator('[data-testid="p-textarea"]').fill('line one\nline two\nline three'));
  await step('tabs', () => page.locator('[data-testid="p-tabs"]').getByText('Status', { exact: true }).click());
  await step('collapse', () => page.locator('[data-testid="p-collapse"]').getByText('Advanced').click());
  await step('theme to dark', () => page.locator('[data-testid="theme"]').getByText('Dark', { exact: true }).click());
  await page.screenshot({ path: `screenshots/probe/${v}-dark.png` });
  await step('density to comfy', () => page.locator('[data-testid="density"]').getByText('Comfy', { exact: true }).click());
  await page.screenshot({ path: `screenshots/probe/${v}-dark-comfy.png` });
  await step('modal in dark', () => page.locator('[data-testid="p-modal"]').click(), { check: text('Commit 3 pending changes?') });
  await page.screenshot({ path: `screenshots/probe/${v}-modal-dark.png` });
  await step('modal in dark close', close);
  await step('back to light', () => page.locator('[data-testid="theme"]').getByText('Light', { exact: true }).click());
  await setMode(page, 'light', 'compact');
  // Paths known to break the policy, one at a time, last so they can't hide others.
  result.cleanTotal = log.csp.length;
  if (await page.locator('[data-testid="p-bad-autosize"]').count()) {
    await step('BAD TextArea autoSize', async () => {
      await page.locator('[data-testid="p-bad-autosize"]').click();
      await page.locator('[data-testid="p-autosize"]').fill('line one\nline two\nline three');
    });
    // The refused style attribute is the one that hid the measuring element.
    result.autosizeHelper = await page.evaluate(() => {
      const helpers = [...document.body.children].filter((e) => e.tagName === 'TEXTAREA');
      const real = document.querySelector('[data-testid="p-autosize"]');
      return { strayTextareas: helpers.length, strayBox: helpers[0] ? JSON.stringify(helpers[0].getBoundingClientRect()) : '', realHeight: real?.getBoundingClientRect().height, realScrollHeight: real?.scrollHeight };
    });
    console.log(JSON.stringify(result.autosizeHelper));
  }
  for (const [id, name] of [['p-bad-lock', 'BAD Modal scroll lock'], ['p-bad-responsive', 'BAD responsive layout'], ['p-bad-fixed', 'BAD fixed-span layout']]) {
    if (await page.locator(`[data-testid="${id}"]`).count()) {
      await step(name, () => page.locator(`[data-testid="${id}"]`).click());
      if (id === 'p-bad-lock') await close();
    }
  }
  // Unique style text, to see which sources injected.
  result.total = log.csp.length;
  result.console = log.console.length;
  result.pageErrors = log.pageErrors;
  result.styleElementsLeft = await page.evaluate(() => document.querySelectorAll('style').length);
  result.sources = [...new Set(log.csp.map((c) => `${c.directive} from ${c.source}`))];
  await s.close();
}
await env.stop();
writeFileSync('test/results/probe.json', JSON.stringify(out, null, 2));
for (const [v, r] of Object.entries(out)) console.log(`${v}: ${r.total} violations in total, ${r.console} console errors, ${r.styleElementsLeft} <style> left, sources ${r.sources.join('; ')}`);

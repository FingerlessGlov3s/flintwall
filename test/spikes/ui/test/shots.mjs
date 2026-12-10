// Screenshots to judge by eye. Saved under screenshots/, which git ignores.
import { mkdirSync } from 'node:fs';
import { COMBOS, open, setMode, settle, start } from './lib.mjs';

const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd', 'antd-tanstack', 'mantine'];
const env = await start();
for (const v of variants) {
  const dir = `screenshots/${v}`;
  mkdirSync(dir, { recursive: true });
  for (const [theme, density] of COMBOS) {
    // Desktop: floating windows, then the same grid maximised and scrolled.
    const d = await open(env, v, { query: 'empty' });
    await setMode(d.page, theme, density);
    await d.page.evaluate(() => window.__spike.openDemo());
    await d.page.waitForSelector('[data-kind="conn"] [data-testid="grid"]');
    await d.page.waitForSelector('[data-testid="graph-window"] canvas');
    await d.page.waitForTimeout(1300);
    await d.page.screenshot({ path: `${dir}/desktop-${theme}-${density}.png` });
    await d.page.locator('[data-kind="conn"] [data-testid="win-max"]').click();
    await d.page.waitForTimeout(300);
    await d.page.evaluate(() => {
      const h = document.querySelector('[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid');
      h.scrollTop = 24000;
    });
    await d.page.waitForTimeout(1300);
    await d.page.screenshot({ path: `${dir}/max-${theme}-${density}.png` });
    await d.close();

    // Phone: the spec forces comfortable here, so compact needs the override.
    const p = await open(env, v, { width: 390, height: 844, dsf: 2 });
    await p.page.evaluate(() => window.__spike.prefs.setForcePhoneComfortable(false));
    await setMode(p.page, theme, density);
    await p.page.waitForSelector('[data-testid="graph-window"] canvas, [data-kind="graph"]');
    await p.page.waitForTimeout(800);
    await p.page.screenshot({ path: `${dir}/phone-graph-${theme}-${density}.png` });
    await p.page.evaluate(() => { const { wm } = window.__spike; wm.focus(wm.get()[0].id); });
    await p.page.waitForSelector('[data-kind="conn"] [data-testid="grid"]');
    await p.page.waitForTimeout(1200);
    await p.page.screenshot({ path: `${dir}/phone-table-${theme}-${density}.png` });
    await p.page.evaluate(() => {
      const holder = document.querySelector('[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid');
      const src = [...document.querySelectorAll('[data-kind="conn"] .fw-addr')][0];
      if (holder?.matches('.fw-grid')) holder.scrollLeft = src.getBoundingClientRect().left + holder.scrollLeft - 8;
      else {
        // Ant Design's virtual table scrolls sideways through its own element.
        const x = src.getBoundingClientRect().left - 8;
        holder.dispatchEvent(new WheelEvent('wheel', { deltaX: x, deltaMode: 0, bubbles: true, cancelable: true }));
      }
    });
    await p.page.waitForTimeout(500);
    await p.page.screenshot({ path: `${dir}/phone-table-addresses-${theme}-${density}.png` });
    await p.page.locator('[data-testid="phone-menu"]').click();
    await p.page.waitForTimeout(500);
    await p.page.screenshot({ path: `${dir}/phone-menu-${theme}-${density}.png` });
    const overflow = await p.page.evaluate(() => ({ docW: document.documentElement.scrollWidth, innerW: innerWidth }));
    console.log(v, theme, density, 'phone', JSON.stringify(overflow), 'csp', p.log.csp.length, 'console', p.log.console.length);
    await p.close();
  }
  // 20 windows, once.
  const m = await open(env, v, { query: 'empty' });
  await setMode(m.page, 'dark', 'compact');
  await m.page.evaluate(() => {
    const { wm } = window.__spike;
    for (let i = 0; i < 20; i++) wm.open(i % 2 ? 'graph' : 'conn', { x: 12 + (i % 5) * 340, y: 12 + Math.floor(i / 5) * 240, w: 330, h: 230 });
  });
  await m.page.waitForTimeout(3000);
  await settle(m.page);
  await m.page.screenshot({ path: `${dir}/windows20-dark-compact.png` });
  await m.close();
}
await env.stop();

// Measures: compact geometry from the DOM, window behaviour by bounding box, and
// that a density or theme switch really applies, with no reload.
import { writeFileSync, mkdirSync } from 'node:fs';
import { start, open, setMode, settle } from './lib.mjs';

const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd', 'antd-tanstack', 'mantine'];
mkdirSync('test/results', { recursive: true });
const results = {};
const checks = [];
const check = (variant, name, pass, detail = '') => {
  checks.push({ variant, name, pass, detail });
  console.log(`${pass ? 'PASS' : 'FAIL'} ${variant}: ${name}${detail ? ` (${detail})` : ''}`);
};

// In-page geometry for the grid in one window.
const measureGrid = (page, winSel) =>
  page.evaluate((sel) => {
    const win = document.querySelector(sel);
    const holder = win.querySelector('.ant-table-tbody-virtual-holder, .fw-grid');
    const antd = holder.matches('.ant-table-tbody-virtual-holder');
    const rows = [...win.querySelectorAll(antd ? '.ant-table-row' : '.fw-grid-row')];
    const hr = holder.getBoundingClientRect();
    const head = win.querySelector(antd ? '.ant-table-thead tr' : '.fw-grid-head');
    const headRect = head.getBoundingClientRect();
    const top = Math.max(hr.top, headRect.bottom);
    const scrollbarH = holder.offsetHeight - holder.clientHeight;
    const bottom = hr.bottom - scrollbarH;
    const boxes = rows.map((r) => r.getBoundingClientRect()).sort((a, b) => a.top - b.top);
    const fullyVisible = boxes.filter((b) => b.top >= top - 0.5 && b.bottom <= bottom + 0.5).length;
    const pitches = boxes.slice(1).map((b, i) => +(b.top - boxes[i].top).toFixed(2));
    const firstRow = rows.slice().sort((a, b) => a.getBoundingClientRect().top - b.getBoundingClientRect().top)[0];
    const cells = [...firstRow.children];
    const textCell = cells[1];
    const cs = getComputedStyle(textCell);
    const headCells = [...head.children].filter((c) => c.getBoundingClientRect().width > 0 && !c.classList.contains('ant-table-cell-scrollbar'));
    const dx = headCells.slice(0, cells.length).map((h, i) => {
      const a = h.getBoundingClientRect();
      const b = cells[i].getBoundingClientRect();
      return +(a.left - b.left).toFixed(2);
    });
    const dw = headCells.slice(0, cells.length).map((h, i) => +(h.getBoundingClientRect().width - cells[i].getBoundingClientRect().width).toFixed(2));
    const clippedList = rows.flatMap((r) => [...r.children].filter((c) => c.scrollWidth > c.clientWidth + 1).map((c) => c.textContent));
    const clipped = clippedList.length;
    const clippedV = rows.flatMap((r) => [...r.children].filter((c) => c.scrollHeight > c.clientHeight + 1)).length;
    return {
      rowsInDom: rows.length,
      rowHeights: [...new Set(boxes.map((b) => +b.height.toFixed(2)))],
      pitches: [...new Set(pitches)],
      headerHeight: +headRect.height.toFixed(2),
      fontSize: cs.fontSize,
      lineHeight: cs.lineHeight,
      padding: cs.padding,
      fullyVisible,
      viewportPx: Math.round(bottom - top),
      scrollHeight: holder.scrollHeight,
      clientHeight: holder.clientHeight,
      scrollbarH,
      scrollbarW: holder.offsetWidth - holder.clientWidth,
      headVsBodyLeft: dx,
      headVsBodyWidth: dw,
      clippedCellsH: clipped,
      clippedSample: clippedList.slice(0, 4),
      clippedCellsV: clippedV,
      docOverflow: document.documentElement.scrollWidth > innerWidth || document.documentElement.scrollHeight > innerHeight,
    };
  }, winSel);

const box = (page, id) => page.evaluate((i) => {
  const r = document.querySelector(`[data-winid="${i}"]`).getBoundingClientRect();
  return { x: r.x, y: r.y, w: r.width, h: r.height };
}, id);

const env = await start();
for (const v of variants) {
  const out = (results[v] = {});
  // Geometry at the sizes a real maximised browser sees: 1920x1080 is the whole
  // viewport, about 953 is what's left of a 1080p screen under browser chrome.
  for (const [w, h] of [[1920, 1080], [1920, 953]]) {
    for (const density of ['compact', 'comfortable']) {
      const s = await open(env, v, { width: w, height: h });
      await s.page.waitForSelector('[data-kind="conn"] [data-testid="grid"]');
      await setMode(s.page, 'light', density);
      await s.page.locator('[data-kind="conn"] [data-testid="win-max"]').click();
      await s.page.waitForTimeout(400);
      out[`${density}-max-${w}x${h}`] = await measureGrid(s.page, '[data-kind="conn"]');
      await s.close();
    }
  }
  const m = out['compact-max-1920x1080'];
  check(v, 'compact row height 24 px', m.rowHeights.length === 1 && m.rowHeights[0] === 24, `heights ${m.rowHeights}, pitches ${m.pitches}`);
  check(v, 'compact text 12 px', m.fontSize === '12px', m.fontSize);
  check(v, 'about 35 rows visible at 1920x1080', m.fullyVisible >= 33, `${m.fullyVisible} at full viewport, ${out['compact-max-1920x953'].fullyVisible} at 1920x953`);
  check(v, 'scroll height matches 10,000 rows', Math.abs(m.scrollHeight - 240000) < 200, `${m.scrollHeight}`);
  check(v, 'header lines up with body', m.headVsBodyLeft.every((d) => Math.abs(d) < 1), `dx ${m.headVsBodyLeft}`);
  check(v, 'comfortable row about 32 px', out['compact-max-1920x1080'] && out['comfortable-max-1920x1080'].rowHeights[0] === 32, `${out['comfortable-max-1920x1080'].rowHeights}`);

  // Windows
  const s = await open(env, v, { query: 'still', width: 1920, height: 1080 });
  const { page } = s;
  await page.waitForSelector('[data-kind="conn"] [data-testid="grid"]');
  await page.waitForSelector('[data-testid="graph-window"] canvas');
  const [a, b] = await page.evaluate(() => window.__spike.wm.get().map((w) => w.id));
  const title = (id) => page.locator(`[data-winid="${id}"] [data-testid="win-title"]`);

  // Move b away from a so both have a clear title bar.
  let before = await box(page, a);
  let t = await title(a).boundingBox();
  await page.mouse.move(t.x + 200, t.y + t.height / 2);
  await page.mouse.down();
  await page.mouse.move(t.x + 280, t.y + t.height / 2 + 60, { steps: 8 });
  await page.mouse.up();
  await settle(page);
  let after = await box(page, a);
  check(v, 'drag moves the window by the drag distance', after.x - before.x === 80 && after.y - before.y === 60, `dx ${after.x - before.x}, dy ${after.y - before.y}`);

  // Negative control: pressing in the body must not move it.
  before = after;
  await page.mouse.move(before.x + 300, before.y + 200);
  await page.mouse.down();
  await page.mouse.move(before.x + 400, before.y + 300, { steps: 4 });
  await page.mouse.up();
  await settle(page);
  after = await box(page, a);
  check(v, 'dragging the body does not move the window (control)', after.x === before.x && after.y === before.y);

  // Bounds
  t = await title(a).boundingBox();
  await page.mouse.move(t.x + 200, t.y + t.height / 2);
  await page.mouse.down();
  await page.mouse.move(t.x - 3000, t.y - 3000, { steps: 6 });
  await page.mouse.up();
  await settle(page);
  const work = await page.locator('[data-testid="workspace"]').boundingBox();
  after = await box(page, a);
  check(v, 'a window stays inside the workspace', after.x >= work.x && after.y >= work.y, `at ${after.x},${after.y}, workspace ${work.x},${work.y}`);

  // Resize from the bottom-right corner; the table must follow through the ResizeObserver.
  before = after;
  const heightBefore = await page.evaluate((i) => document.querySelector(`[data-winid="${i}"] .ant-table-tbody-virtual-holder, [data-winid="${i}"] .fw-grid`).clientHeight, a);
  await page.mouse.move(before.x + before.w - 3, before.y + before.h - 3);
  await page.mouse.down();
  await page.mouse.move(before.x + before.w + 97, before.y + before.h + 117, { steps: 8 });
  await page.mouse.up();
  await page.waitForTimeout(200);
  after = await box(page, a);
  check(v, 'resize changes size by the drag distance', Math.round(after.w - before.w) === 100 && Math.round(after.h - before.h) === 120, `dw ${after.w - before.w}, dh ${after.h - before.h}`);
  const heightAfter = await page.evaluate((i) => document.querySelector(`[data-winid="${i}"] .ant-table-tbody-virtual-holder, [data-winid="${i}"] .fw-grid`).clientHeight, a);
  check(v, 'virtual table follows the ResizeObserver', heightAfter - heightBefore === 120, `holder ${heightBefore} -> ${heightAfter}`);
  const fits = await page.evaluate((i) => {
    const w = document.querySelector(`[data-winid="${i}"]`).getBoundingClientRect();
    const g = document.querySelector(`[data-winid="${i}"] .ant-table-tbody-virtual-holder, [data-winid="${i}"] .fw-grid`).getBoundingClientRect();
    return { gridBottom: g.bottom, winBottom: w.bottom };
  }, a);
  check(v, 'table bottom stays inside the window after resize', fits.gridBottom <= fits.winBottom + 1, JSON.stringify(fits));

  // Z-order: put the windows over each other, then click the lower one's title.
  await page.evaluate(([x, y]) => {
    window.__spike.wm.move(x, 40, 40);
    window.__spike.wm.move(y, 200, 120);
    window.__spike.wm.focus(y);
  }, [a, b]);
  await settle(page);
  const stack = () => page.evaluate(() => {
    const ids = [...document.querySelectorAll('[data-winid]')];
    return {
      z: Object.fromEntries(ids.map((e) => [e.dataset.winid, Number(e.style.zIndex)])),
      top: document.elementFromPoint(document.querySelector('[data-testid="workspace"]').getBoundingClientRect().x + 260, document.querySelector('[data-testid="workspace"]').getBoundingClientRect().y + 180)?.closest('[data-winid]')?.dataset.winid,
    };
  });
  const s1 = await stack();
  check(v, 'the later window is on top before the click', s1.top === String(b), `top ${s1.top}, z ${JSON.stringify(s1.z)}`);
  await title(a).click({ position: { x: 60, y: 8 } });
  await settle(page);
  const s2 = await stack();
  check(v, 'clicking a window raises it (elementFromPoint)', s2.top === String(a) && s2.z[a] > s2.z[b], `top ${s2.top}, z ${JSON.stringify(s2.z)}`);

  // Maximise, restore, minimise, close
  await page.locator(`[data-winid="${a}"] [data-testid="win-max"]`).click();
  await page.waitForTimeout(150);
  const mx = await box(page, a);
  const wk = await page.locator('[data-testid="workspace"]').boundingBox();
  check(v, 'maximise fills the workspace', Math.abs(mx.w - wk.width) < 1 && Math.abs(mx.h - wk.height) < 1, `${mx.w}x${mx.h} of ${wk.width}x${wk.height}`);
  await page.locator(`[data-winid="${a}"] [data-testid="win-max"]`).click();
  await page.waitForTimeout(150);
  const rs = await box(page, a);
  check(v, 'restore returns to the earlier size', rs.w === after.w && rs.h === after.h, `${rs.w}x${rs.h}`);

  // A live switch: no navigation, and the styles really change.
  await page.evaluate(() => { window.__marker = 'same-document'; });
  let navigations = 0;
  page.on('framenavigated', () => navigations++);
  const sample = () => page.evaluate((i) => {
    const w = document.querySelector(`[data-winid="${i}"]`);
    const row = w.querySelector('.ant-table-row, .fw-grid-row');
    const cell = row.children[1];
    const inner = w.querySelector('.ant-table, .fw-grid');
    return { h: row.getBoundingClientRect().height, font: getComputedStyle(cell).fontSize, bg: getComputedStyle(inner).backgroundColor, color: getComputedStyle(cell).color };
  }, a);
  const clickSeg = async (testid, label) => {
    await page.locator(`[data-testid="${testid}"]`).getByText(label, { exact: true }).click();
  };
  const time = async (fn) => {
    const t0 = await page.evaluate(() => performance.now());
    await fn();
    await page.evaluate(() => new Promise((ok) => requestAnimationFrame(() => requestAnimationFrame(ok))));
    return Math.round((await page.evaluate(() => performance.now())) - t0);
  };
  const v0 = await sample();
  const msDensity = await time(() => clickSeg('density', 'Comfy'));
  const v1 = await sample();
  const msTheme = await time(() => clickSeg('theme', 'Dark'));
  const v2 = await sample();
  check(v, 'density switch changes rows and text, live', v0.h === 24 && v1.h === 32 && v0.font === '12px' && v1.font === '14px', `${JSON.stringify(v0)} -> ${JSON.stringify(v1)}`);
  check(v, 'theme switch changes colours, live', v1.bg !== v2.bg && v1.color !== v2.color, `${v1.bg}/${v1.color} -> ${v2.bg}/${v2.color}`);
  const marker = await page.evaluate(() => window.__marker);
  check(v, 'no reload on either switch', marker === 'same-document' && navigations === 0, `navigations ${navigations}`);
  out.switchMs = { density: msDensity, theme: msTheme };
  console.log(`   switch ms (click to second frame, includes Playwright): density ${msDensity}, theme ${msTheme}`);

  // Grid must have followed the density switch with no stale numbers.
  const afterSwitch = await measureGrid(page, `[data-winid="${a}"]`);
  check(v, 'scroll height follows the density switch', Math.abs(afterSwitch.scrollHeight - 320000) < 300, `${afterSwitch.scrollHeight}`);

  // Scrolling to the very end must reach the last row.
  await page.evaluate((i) => {
    const h = document.querySelector(`[data-winid="${i}"] .ant-table-tbody-virtual-holder, [data-winid="${i}"] .fw-grid`);
    h.scrollTop = 1e9;
  }, a);
  await page.waitForTimeout(300);
  const last = await page.evaluate((i) => {
    const w = document.querySelector(`[data-winid="${i}"]`);
    const rows = [...w.querySelectorAll('.ant-table-row, .fw-grid-row')];
    return { rows: rows.length, lastIndexed: Math.max(...rows.map((r) => Number(r.getAttribute('aria-rowindex') ?? r.getAttribute('data-row-key') ?? -1))) };
  }, a);
  check(v, 'can scroll to the last row', last.lastIndexed >= 9999, JSON.stringify(last));

  check(v, 'no CSP violations in this session', s.log.csp.length === 0, `${s.log.csp.length}`);
  check(v, 'no console errors or warnings in this session', s.log.console.length === 0, s.log.console[0] ?? '');
  check(v, 'no page errors in this session', s.log.pageErrors.length === 0, s.log.pageErrors[0] ?? '');
  await page.evaluate((i) => window.__spike.wm.close(i), a);
  await settle(page);
  const remaining = await page.evaluate(() => document.querySelectorAll('[data-winid]').length);
  check(v, 'close removes the window', remaining === 1, `${remaining}`);
  await s.close();
}
await env.stop();
writeFileSync('test/results/dom.json', JSON.stringify({ results, checks }, null, 2));
const failed = checks.filter((c) => !c.pass);
console.log(`\n${checks.length - failed.length}/${checks.length} checks passed`);
failed.forEach((f) => console.log(`FAILED ${f.variant}: ${f.name} (${f.detail})`));
for (const v of variants) {
  console.log(v, JSON.stringify(results[v]['compact-max-1920x1080']));
  console.log(v, JSON.stringify(results[v]['comfortable-max-1920x1080']));
}

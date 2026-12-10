// T-UI-34, part of the browser tour: columns a person can drag in every table (a grip on each
// header's edge, arrow keys on the focused grip, a double-click for the automatic width, the widths remembered per
// table), the commit history's columns never breaking a word, no list or table window of the tour breaking a short
// word across lines at 1100 and 1600 px, and a form's label sitting level with its box whether or not the field has a
// (?) icon. Every measure has a control that fails when what it looks for is not there: a planted layout that breaks a
// word, a planted margin that lifts a label.
//
//   FLINTWALL_UI_TOUR_ONLY=uxu1 runs only this part, for working on it; it never prints TOUR PASSED.
import { KINDS } from './views.mjs';

/** The words of a window's tables, lists and cells that a line break splits: a short word (under 14 letters) with two boxes. */
export const brokenWords = (scope) =>
  scope.evaluate((root) => {
    const out = [];
    const cells = root.querySelectorAll('td, th, [role="gridcell"], [role="columnheader"], .fw-hist-table *');
    const seen = new Set();
    for (const cell of cells) {
      for (const n of cell.childNodes) {
        if (n.nodeType !== 3 || seen.has(n)) continue;
        seen.add(n);
        const re = /[A-Za-z][A-Za-z-]{2,13}(?![A-Za-z0-9:.\/-])(?<![0-9:.\/])/g;
        const text = n.textContent ?? '';
        let m;
        while ((m = re.exec(text))) {
          if (m.index > 0 && /[A-Za-z0-9]/.test(text[m.index - 1])) continue;
          const r = document.createRange();
          r.setStart(n, m.index);
          r.setEnd(n, m.index + m[0].length);
          const rects = [...r.getClientRects()].filter((x) => x.width > 0);
          if (rects.length > 1 && rects.some((x) => Math.abs(x.top - rects[0].top) > 4)) out.push(`${m[0]} in ${cell.getAttribute('data-testid') || cell.tagName.toLowerCase()}`);
        }
      }
    }
    return out;
  });

/** For each field drawn with its label beside a one-line box: whether it has a help icon, and how far the label's first line is above (+) or below (-) the box's middle. */
export const alignOf = (w) =>
  w.evaluate((root) => {
    const out = [];
    for (const f of root.querySelectorAll('[data-testid="field"]')) {
      const label = f.querySelector('.fw-field-label');
      const box = [...f.querySelectorAll('.fw-field-control input:not([type=checkbox]):not([type=radio]):not([type=hidden]), .fw-field-control .ant-select, .fw-field-control .ant-input-number')].find((e) => e.getBoundingClientRect().height > 0);
      if (!label || !box) continue;
      const lr = label.getBoundingClientRect();
      const br = (box.closest('.ant-select, .ant-input-number, .ant-input-affix-wrapper') ?? box).getBoundingClientRect();
      if (br.height > 44 || br.left < lr.right - 4) continue; // a tall control, or the label above it: not a line to compare
      const range = document.createRange();
      range.selectNodeContents(label);
      const first = range.getClientRects()[0] ?? lr;
      const icon = !!f.querySelector('.fw-field-docs, .fw-help-btn');
      out.push({ name: f.getAttribute('data-field'), icon, dy: Math.round(((first.top + first.bottom) / 2 - (br.top + br.bottom) / 2) * 10) / 10, h: Math.round(f.getBoundingClientRect().height * 10) / 10 });
    }
    return out;
  });

export async function uxu1Step(t) {
  const { fam, page, check, visible, uiState } = t;
  // Screenshots go to the tour's folder; U1_SHOTS names a kept folder as well, for a look while working on it.
  const shot = async (pg, name) => {
    await t.shot(pg, name);
    if (process.env.U1_SHOTS) await pg.screenshot({ path: `${process.env.U1_SHOTS}/${name}.png` });
  };
  const openAt = (spec, at) => page.evaluate(([s, a]) => window.__fw.wm.open(s, a), [spec, at]);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  const optionOf = async (name) => ((await uiState(page)).options ?? []).find((e) => e.startsWith(`${name}=`));
  await closeAll();

  // ------------------------------------------------------------------ the commit history's columns, at two widths
  for (const vw of [1100, 1600]) {
    await page.setViewportSize({ width: vw, height: 900 });
    await closeAll();
    const id = await openAt({ kind: 'history', path: '/history', arg: '{}' }, { x: 10, y: 10, w: vw - 40, h: 700 });
    const w = win(id);
    check(`${fam}: T-UI-34: the history table is drawn at ${vw} px`, await visible(page, `[data-winid="${id}"] [data-testid="hist-row"]`));
    const rows = await w.locator('[data-testid="hist-row"]').count();
    const cells = await w.locator('[data-testid="hist-row"]').first().evaluate((tr) => {
      const q = (c) => tr.querySelector(c);
      const lines = (e) => Math.round(e.getBoundingClientRect().height / parseFloat(getComputedStyle(e).lineHeight || '18'));
      return { status: q('.fw-hist-status').textContent.trim(), statusLines: lines(q('.fw-hist-status')), source: q('.fw-hist-source').textContent.trim(), sourceLines: lines(q('.fw-hist-source')), authorLines: lines(q('.fw-hist-author')), title: q('.fw-hist-source').title };
    });
    check(`${fam}: T-UI-34: ${vw} px: the status, source and author of a commit are each on one line (${rows} commits)`, rows > 0 && cells.statusLines === 1 && cells.sourceLines === 1 && cells.authorLines === 1, JSON.stringify(cells));
    check(`${fam}: T-UI-34: ${vw} px: the source carries its whole text on hover`, cells.title.length >= cells.source.length && cells.title.length > 0, JSON.stringify(cells));
    const broken = await brokenWords(w);
    check(`${fam}: T-UI-34: ${vw} px: the history breaks no word across lines`, broken.length === 0, broken.slice(0, 6).join(' | '));
    // Control: the old rule (a word may break anywhere) in a narrow column breaks "applied", and the same measure finds it.
    await w.evaluate((root) => {
      for (const td of root.querySelectorAll('td.fw-hist-status, td.fw-hist-source')) {
        td.style.setProperty('display', 'block', 'important');
        td.style.setProperty('white-space', 'normal', 'important');
        td.style.setProperty('overflow-wrap', 'anywhere', 'important');
        td.style.setProperty('width', '22px', 'important');
      }
    });
    const plantedBroken = await brokenWords(w);
    check(`${fam}: T-UI-34: ${vw} px: control: the old wrapping, planted, is found by the same measure`, plantedBroken.length > 0, plantedBroken.join(' | '));
    await closeAll();
  }

  // ------------------------------------------------------------------ every list and table window of the tour: no word broken
  const sweep = KINDS.filter((k) => ['firewall', 'log', 'history', 'firewall rules', 'zone matrix', 'alias lookup', 'the health list', 'web UI settings', 'the disk window', 'the processor window'].includes(k.name));
  sweep.push({ name: 'the aliases list', open: { kind: 'list', path: '/firewall/alias-list' } }, { name: 'the rules list', open: { kind: 'list', path: '/firewall/rule' } }, { name: 'the interfaces list', open: { kind: 'list', path: '/interface/ethernet' } });
  for (const vw of [1100, 1600]) {
    await page.setViewportSize({ width: vw, height: 900 });
    for (const k of sweep) {
      await closeAll();
      const id = await openAt(k.open, { x: 10, y: 10, w: vw - 40, h: 760 });
      await wait(1200);
      const broken = await brokenWords(win(id));
      check(`${fam}: T-UI-34: ${vw} px: ${k.name} breaks no short word across lines`, broken.length === 0, broken.slice(0, 6).join(' | '));
    }
  }
  await closeAll();

  // ------------------------------------------------------------------ dragging a column of the history table
  await page.setViewportSize({ width: 1600, height: 900 });
  const hid = await openAt({ kind: 'history', path: '/history', arg: '{}' }, { x: 10, y: 10, w: 1500, h: 700 });
  await visible(page, `[data-winid="${hid}"] [data-testid="hist-row"]`);
  const hw = win(hid);
  const th = (c) => hw.locator(`thead th[data-colid="${c}"]`);
  const widthOf = async (c) => Math.round((await th(c).boundingBox()).width);
  const all = async () => Object.fromEntries(await Promise.all(['pick', 'rev', 'time', 'author', 'source', 'message', 'status'].map(async (c) => [c, await widthOf(c)])));
  const grip = (c) => th(c).getByTestId('col-resize');
  check(`${fam}: T-UI-34: every history column header has a grip`, (await hw.locator('thead [data-testid="col-resize"]').count()) === 7);
  check(`${fam}: T-UI-34: nothing was dragged yet, so the table has no remembered widths`, (await optionOf('view.widths.history')) === undefined);
  const w0 = await all();
  const g = await grip('source').boundingBox();
  await page.mouse.move(g.x + g.width / 2, g.y + g.height / 2);
  await page.mouse.down();
  await page.mouse.move(g.x + g.width / 2 + 90, g.y + g.height / 2, { steps: 6 });
  await page.mouse.up();
  await wait(300);
  const w1 = await all();
  check(`${fam}: T-UI-34: dragging the Source grip 90 px right widens Source by 90`, Math.abs(w1.source - w0.source - 90) <= 3, `${w0.source} to ${w1.source}`);
  check(`${fam}: T-UI-34: and no other column changed (control: Source did)`, ['pick', 'rev', 'time', 'author', 'status'].every((c) => Math.abs(w1[c] - w0[c]) <= 2), JSON.stringify([w0, w1]));
  const over = await hw.locator('.fw-hist-body').evaluate((e) => ({ sw: e.scrollWidth, cw: e.clientWidth }));
  check(`${fam}: T-UI-34: after the drag the Message column gave up the room and the table still fits its window (no sideways scroll: ${over.sw} in ${over.cw})`, over.sw <= over.cw + 1, JSON.stringify(over));
  await wait(1500);
  const kept = await optionOf('view.widths.history');
  check(`${fam}: T-UI-34: the widths are kept for the user, with the view options`, !!kept && JSON.parse(kept.split('=').slice(1).join('=')).source === w1.source, String(kept));
  // Reopened, the table is as it was left.
  await closeAll();
  const hid2 = await openAt({ kind: 'history', path: '/history', arg: '{}' }, { x: 10, y: 10, w: 1500, h: 700 });
  await visible(page, `[data-winid="${hid2}"] [data-testid="hist-row"]`);
  const hw2 = win(hid2);
  const w2 = Math.round((await hw2.locator('thead th[data-colid="source"]').boundingBox()).width);
  check(`${fam}: T-UI-34: a new history window opens with Source as wide as it was left`, Math.abs(w2 - w1.source) <= 2, `${w1.source} then ${w2}`);
  await shot(page, `${fam}-u1-history-dragged`);
  // Keyboard: the arrows on the focused grip, Shift for a larger step, and the least width.
  const kg = hw2.locator('thead th[data-colid="author"]').getByTestId('col-resize');
  const a0 = Math.round((await hw2.locator('thead th[data-colid="author"]').boundingBox()).width);
  await kg.focus();
  await page.keyboard.press('ArrowRight');
  const a1 = Math.round((await hw2.locator('thead th[data-colid="author"]').boundingBox()).width);
  check(`${fam}: T-UI-34: the right arrow on a focused grip widens the column by 16`, Math.abs(a1 - a0 - 16) <= 2, `${a0} to ${a1}`);
  await page.keyboard.press('Shift+ArrowRight');
  const a2 = Math.round((await hw2.locator('thead th[data-colid="author"]').boundingBox()).width);
  check(`${fam}: T-UI-34: Shift and the right arrow widen it by 64`, Math.abs(a2 - a1 - 64) <= 2, `${a1} to ${a2}`);
  for (let i = 0; i < 40; i++) await page.keyboard.press('ArrowLeft');
  const a3 = Math.round((await hw2.locator('thead th[data-colid="author"]').boundingBox()).width);
  check(`${fam}: T-UI-34: the left arrow stops at the least width (48 px), the grip still there`, a3 >= 47 && a3 <= 52, String(a3));
  // Double-click: the column is automatic again.
  await hw2.locator('thead th[data-colid="author"]').getByTestId('col-resize').dblclick();
  await wait(300);
  const a4 = Math.round((await hw2.locator('thead th[data-colid="author"]').boundingBox()).width);
  const entry = await (async () => { await wait(1500); return optionOf('view.widths.history'); })();
  check(`${fam}: T-UI-34: a double-click on the grip puts the column back to automatic (control: it was ${a3} px, now ${a4})`, a4 > a3 + 20 && !(entry ?? '').includes('"author"'), String(entry));
  // Each of the others the same: a double-click on every grip leaves nothing remembered.
  for (const c of ['pick', 'rev', 'time', 'source', 'message', 'status']) await hw2.locator(`thead th[data-colid="${c}"]`).getByTestId('col-resize').dblclick();
  await wait(1700);
  check(`${fam}: T-UI-34: with every column automatic again nothing is remembered for the table`, (await optionOf('view.widths.history')) === undefined, String(await optionOf('view.widths.history')));
  await closeAll();

  // ------------------------------------------------------------------ the generated list: the same, by the grip's double-click
  const lid = await openAt({ kind: 'list', path: '/firewall/alias-list' }, { x: 10, y: 10, w: 1200, h: 600 });
  await visible(page, `[data-winid="${lid}"] .fw-grid-head`);
  const lw = win(lid);
  const lh = lw.locator('.fw-grid-head [data-column]').nth(1);
  const col = await lh.getAttribute('data-column');
  const l0 = Math.round((await lh.boundingBox()).width);
  const lg = await lh.getByTestId('col-resize').boundingBox();
  check(`${fam}: T-UI-34: a list header's grip is wide enough to catch (8 px) and can be seen`, lg.width >= 8 && (await lh.getByTestId('col-resize').evaluate((e) => getComputedStyle(e).backgroundImage !== 'none')), `${lg.width}`);
  await page.mouse.move(lg.x + lg.width / 2, lg.y + lg.height / 2);
  await page.mouse.down();
  await page.mouse.move(lg.x + 80, lg.y + lg.height / 2, { steps: 5 });
  await page.mouse.up();
  await wait(1200);
  const l1 = Math.round((await lh.boundingBox()).width);
  check(`${fam}: T-UI-34: a list column dragged 80 px right is 80 px wider`, Math.abs(l1 - l0 - 80) <= 4, `${l0} to ${l1}`);
  await lh.getByTestId('col-resize').dblclick();
  await wait(1200);
  const l2 = Math.round((await lh.boundingBox()).width);
  check(`${fam}: T-UI-34: a double-click on a list column's grip puts it back to its automatic width (${col})`, Math.abs(l2 - l0) <= 2, `${l0}, ${l1}, ${l2}`);
  await closeAll();

  // ------------------------------------------------------------------ the Firewall window's events
  const fid = await openAt({ kind: 'firewall', path: '/firewall', arg: '{}' }, { x: 10, y: 10, w: 1500, h: 600 });
  await visible(page, `[data-winid="${fid}"] .fw-grid-head`);
  const fh = win(fid).locator('.fw-grid-head [data-column]').nth(1);
  const f0 = Math.round((await fh.boundingBox()).width);
  const fg = await fh.getByTestId('col-resize').boundingBox();
  await page.mouse.move(fg.x + fg.width / 2, fg.y + fg.height / 2);
  await page.mouse.down();
  await page.mouse.move(fg.x + 60, fg.y + fg.height / 2, { steps: 5 });
  await page.mouse.up();
  await wait(300);
  const f1 = Math.round((await fh.boundingBox()).width);
  check(`${fam}: T-UI-34: the firewall events' column is 60 px wider when dragged`, Math.abs(f1 - f0 - 60) <= 4, `${f0} to ${f1}`);
  await wait(1500);
  check(`${fam}: T-UI-34: and its width is kept with the view options`, !!(await optionOf('view.widths.firewall')), String(await optionOf('view.widths.firewall')));
  await fh.getByTestId('col-resize').dblclick();
  await wait(1700);
  check(`${fam}: T-UI-34: a double-click puts it back and nothing is kept`, Math.abs((await fh.boundingBox()).width - f0) <= 2 && (await optionOf('view.widths.firewall')) === undefined, String(await optionOf('view.widths.firewall')));
  await closeAll();

  // ------------------------------------------------------------------ a form's label and its box on one line
  for (const [vw, ww, label] of [[1600, 1450, 'two columns'], [1100, 900, 'one column']]) {
    await page.setViewportSize({ width: vw, height: 900 });
    for (const [path, arg, name] of [['/firewall/alias-list', '{}', 'New alias'], ['/firewall/rule', JSON.stringify({}), 'rule form'], ['/tool/ping', undefined, 'ping panel']]) {
      await closeAll();
      const id = await openAt(arg === undefined ? { kind: 'object', path, row: '' } : { kind: 'object', path, arg }, { x: 10, y: 10, w: ww, h: 800 });
      await visible(page, `[data-winid="${id}"] [data-testid="field"]`);
      await wait(500);
      const w = win(id);
      // The advanced fields too.
      const adv = w.locator('.fw-adv .ant-switch, [data-testid="show-advanced"]').first();
      if (await adv.count()) await adv.click().catch(() => {});
      await wait(300);
      if (vw === 1600 && name !== 'ping panel') await shot(page, `${fam}-u1-form-${name.replace(/ /g, '-')}`);
      const rows = await alignOf(w);
      const withIcon = rows.filter((r) => r.icon);
      const without = rows.filter((r) => !r.icon);
      const worst = Math.max(...rows.map((r) => Math.abs(r.dy)), 0);
      const mean = (a) => a.reduce((s, r) => s + r.dy, 0) / (a.length || 1);
      check(`${fam}: T-UI-34: ${name} (${label}): there are fields to measure (${withIcon.length} with a (?) icon, ${without.length} without)`, rows.length > 1 && (name !== 'ping panel' || (withIcon.length > 0 && without.length > 0)), JSON.stringify(rows));
      check(`${fam}: T-UI-34: ${name} (${label}): every label is level with its box, within 2 px (the worst is ${worst})`, rows.length > 0 && worst <= 2, JSON.stringify(rows.filter((r) => Math.abs(r.dy) > 2)));
      if (withIcon.length && without.length) {
        check(`${fam}: T-UI-34: ${name} (${label}): a field with the icon is as level as one without (within 1 px: ${mean(withIcon).toFixed(1)} vs ${mean(without).toFixed(1)})`, Math.abs(mean(withIcon) - mean(without)) <= 1, JSON.stringify(rows));
        const least = (a) => Math.min(...a.map((r) => r.h));
        check(`${fam}: T-UI-34: ${name} (${label}): the least row with the icon is no taller than the least row without it (${least(withIcon)} and ${least(without)})`, least(withIcon) <= least(without) + 1.5, JSON.stringify(rows));
      }
      if (name === 'New alias') {
        // The icon changes nothing: the same fields with their icons taken away read the same, and as tall.
        const before = rows;
        await w.evaluate((root) => root.querySelectorAll('.fw-field-docs').forEach((e) => (e.style.display = 'none')));
        const bare = await alignOf(w);
        check(`${fam}: T-UI-34: ${name} (${label}): with the icons taken away each label sits where it did, and each row is as tall`, bare.length === before.length && bare.every((r, i) => Math.abs(r.dy - before[i].dy) <= 1 && Math.abs(r.h - before[i].h) <= 1), JSON.stringify({ before: before.slice(0, 3), bare: bare.slice(0, 3) }));
        await w.evaluate((root) => root.querySelectorAll('.fw-field-docs').forEach((e) => (e.style.display = '')));
        // Control: the old layout, a 6 px margin on the label, is found by the same measure.
        await w.evaluate((root) => root.querySelectorAll('.fw-field-label').forEach((e) => e.style.setProperty('margin-top', '6px', 'important')));
        const lifted = await alignOf(w);
        check(`${fam}: T-UI-34: control: the old 6 px margin above a label, planted, is found by the same measure (${Math.max(...lifted.map((r) => Math.abs(r.dy)))} px)`, Math.max(...lifted.map((r) => Math.abs(r.dy))) > 2, JSON.stringify(lifted.slice(0, 3)));
      }
    }
  }
  await closeAll();
}

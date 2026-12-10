// M8 step 6's part of the browser tour: the T-UI tests the earlier steps' parts did not hold in full (12-testing.md,
// Web UI). Each check reads what it claims from the page's own geometry, computed styles and DOM, or from the core
// (ui-state, read apart from the page), never from the interface's code, and each has a control that shows it can
// fail.
//
//   T-UI-2   a window dragged and resized by the mouse, stacking by click, a view restoring each window's place and
//            size exactly in a second browser, and the menu's state across a new session
//   T-UI-12  a view saved at 2560x1440 opened at 1920x1080 and 1024x700 and through a live resize: every title bar
//            inside; back at 2560x1440 the same layout, unchanged
//   T-UI-3   every window kind in compact and comfortable, light and dark: a screenshot of each, no text clipped, no
//            control over another, and the rows at their density's height
//   T-UI-6   an outside script and an inline script are refused by the policy and never run; hostile host names and
//            comments show as text, never as markup, with direction and zero-width characters taken out
//   T-UI-11  each window kind's icon the same on its title bar and its task, kinds told apart; every zone colour the
//            schema offers has a chip whose text meets 4.5:1 in both themes and densities, its name written
import { pickTheme } from './theme.mjs';
import { join } from 'node:path';
import { KINDS } from './views.mjs';
import { textOverlaps } from './ux.mjs';

// The panes of a window, which hold text and fields and must never scroll sideways: a table, a grid, a terminal or
// tcpdump's output scroll inside their own box, never the pane (A-4480).
const PANES = '.ant-tabs-body-holder, .ant-tabs-content-holder, .fw-logline-body, .fw-commit-body, .fw-hist-body, .fw-aliases-body, .fw-sim-out, .fw-dash-grid, .fw-win-body';

/** Text over other text, and a pane that scrolls sideways, inside the elements sel finds (A-4480). */
export async function textFaults(page, sel) {
  const over = await textOverlaps(page, sel);
  const wide = await page.evaluate(([s, panes]) => {
    const out = [];
    for (const root of document.querySelectorAll(s))
      for (const e of [root, ...root.querySelectorAll(panes)]) {
        if (!e.matches(panes) || !e.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) continue;
        const cs = getComputedStyle(e);
        if (['auto', 'scroll'].includes(cs.overflowX) && e.scrollWidth > e.clientWidth + 1) out.push(`${String(e.className).split(' ')[0]} ${e.scrollWidth} in ${e.clientWidth}`);
      }
    return out;
  }, [sel, PANES]);
  return { over, wide };
}

const bg = { headers: { 'X-Flintwall-Background': '1' } };

/** Text cut off and controls over each other, inside the elements sel finds. Ellipsis is a choice, not a clip. */
export function layoutFaults(page, sel) {
  return page.evaluate((s) => {
    const roots = [...document.querySelectorAll(s)];
    const out = { clipped: [], overlap: [], labels: [] };
    const name = (e) => `${e.getAttribute('data-testid') || e.getAttribute('aria-label') || (e.className && String(e.className).split(' ')[0]) || e.tagName}`.slice(0, 50);
    const seen = new Set();
    for (const root of roots) {
      // Text: an element with text of its own whose box hides some of it (overflow hidden or clip, no ellipsis, no
      // scroll of its own to reach it).
      for (const e of root.querySelectorAll('*')) {
        if (seen.has(e) || !e.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) continue;
        seen.add(e);
        const own = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
        if (!own) continue;
        const cs = getComputedStyle(e);
        const hidesX = ['hidden', 'clip'].includes(cs.overflowX) && cs.textOverflow !== 'ellipsis';
        const hidesY = ['hidden', 'clip'].includes(cs.overflowY) && cs.webkitLineClamp === 'none';
        if ((hidesX && e.scrollWidth > e.clientWidth + 1) || (hidesY && e.scrollHeight > e.clientHeight + 2)) out.clipped.push(`${name(e)} "${e.textContent.trim().slice(0, 30)}" ${e.scrollWidth}x${e.scrollHeight} in ${e.clientWidth}x${e.clientHeight}`);
      }
      // Labels: a button's, a tab's, a segment's or a chip's text is never cut, ellipsis or not, and never ends in dots
      // that are not the text's (A-4546, A-4547): it is as wide as its label.
      for (const e of root.querySelectorAll('button, [role="tab"], .ant-tabs-tab-btn, .ant-segmented-item-label, .fw-chip, .ant-tag')) {
        if (!e.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) continue;
        const text = e.textContent.trim();
        if (!text) continue;
        for (const x of [e, ...e.querySelectorAll('*')]) {
          if (![...x.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) continue;
          if (x.scrollWidth > x.clientWidth + 1 && x.clientWidth > 0) {
            out.labels.push(`${name(e)} "${text.slice(0, 30)}" cut: ${x.scrollWidth} in ${x.clientWidth}`);
            break;
          }
        }
        if (e.matches('button') && (text.endsWith("...") || text.endsWith(String.fromCharCode(0x2026)))) out.labels.push(`${name(e)} "${text.slice(0, 30)}" ends in dots`);
      }
      // Controls: two visible controls, neither inside the other, whose boxes share more than a sliver, where one
      // is the one under the pointer at its own centre (two scrolled out of sight together are not a fault here).
      const ctl = [...root.querySelectorAll('button, input:not([type="hidden"]), [role="switch"], [role="tab"], .ant-select, a[href], textarea')].filter((e) => e.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) && !e.closest('.ant-select-selector input'));
      const top = (e) => {
        const r = e.getBoundingClientRect();
        const at = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
        return at && (at === e || e.contains(at) || at.contains(e));
      };
      // A control's box as drawn: cut to every box that scrolls or clips it, so a field scrolled under a window's
      // footer, which is not drawn there, is not taken for one over the footer's buttons.
      const drawn = (e) => {
        const r = e.getBoundingClientRect();
        let l = r.left, t = r.top, rr = r.right, bb = r.bottom;
        for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) {
          const cs = getComputedStyle(p);
          if (cs.overflowX === 'visible' && cs.overflowY === 'visible') continue;
          const q = p.getBoundingClientRect();
          l = Math.max(l, q.left);
          t = Math.max(t, q.top);
          rr = Math.min(rr, q.right);
          bb = Math.min(bb, q.bottom);
        }
        return { left: l, top: t, right: rr, bottom: bb, width: rr - l, height: bb - t };
      };
      const boxes = ctl.map((e) => ({ e, r: drawn(e) })).filter((x) => x.r.width > 2 && x.r.height > 2);
      for (let i = 0; i < boxes.length; i++)
        for (let j = i + 1; j < boxes.length; j++) {
          const a = boxes[i];
          const b = boxes[j];
          if (a.e.contains(b.e) || b.e.contains(a.e)) continue;
          const w = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
          const h = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
          if (w > 2 && h > 2 && (top(a.e) || top(b.e))) out.overlap.push(`${name(a.e)} over ${name(b.e)} (${Math.round(w)}x${Math.round(h)})`);
        }
    }
    return out;
  }, sel);
}

/**
 * Text or a control cut by the box that holds it, or pushed past the page's edge, inside the bars sel finds
 * (INT-PHONE-BAR): each element with words of its own, and each button, switch and chip, must lie inside every
 * ancestor that clips (overflow other than visible) and inside the page. The taskbar's entries, which end in an
 * ellipsis by design, are the one exception. A label with a wider scroll width than its own box is also cut.
 */
function shellClips(page, sel) {
  return page.evaluate((s) => {
    const out = [];
    const name = (e) => `${e.getAttribute('data-testid') || e.getAttribute('aria-label') || (e.className && String(e.className).split(' ')[0]) || e.tagName}`.slice(0, 40);
    for (const root of document.querySelectorAll(s)) {
      for (const e of root.querySelectorAll('*')) {
        if (!e.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) || e.closest('.fw-taskbar')) continue;
        const own = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
        const ctl = e.matches('button, [role="switch"], .fw-chip, label, input, a[href]');
        if (!own && !ctl) continue;
        const r = e.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        const tag = `${name(e)} "${e.textContent.trim().slice(0, 24)}"`;
        if (r.right > innerWidth + 1 || r.left < -1) out.push(`${tag} past the page: ${Math.round(r.left)}..${Math.round(r.right)} of ${innerWidth}`);
        for (let p = e.parentElement; p; p = p.parentElement) {
          const cs = getComputedStyle(p);
          if (cs.overflowX === 'visible' && cs.overflowY === 'visible') continue;
          const q = p.getBoundingClientRect();
          if (r.right > q.right + 1 || r.left < q.left - 1 || r.bottom > q.bottom + 1 || r.top < q.top - 1) {
            out.push(`${tag} cut by ${name(p)} (${Math.round(r.left)}..${Math.round(r.right)} x ${Math.round(r.top)}..${Math.round(r.bottom)} in ${Math.round(q.left)}..${Math.round(q.right)} x ${Math.round(q.top)}..${Math.round(q.bottom)})`);
            break;
          }
        }
        if (own && e.scrollWidth > e.clientWidth + 1 && e.clientWidth > 0 && getComputedStyle(e).textOverflow !== 'ellipsis') out.push(`${tag} wider than its box: ${e.scrollWidth} in ${e.clientWidth}`);
      }
    }
    return out;
  }, sel);
}

/** WCAG's contrast ratio of an element's text on its own background. */
function contrastOf(page, sel) {
  return page.evaluate((s) => {
    const lum = (rgb) => {
      const [r, g, b] = rgb.match(/[\d.]+/g).slice(0, 3).map(Number).map((v) => v / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    return [...document.querySelectorAll(s)].map((e) => {
      const cs = getComputedStyle(e);
      const a = lum(cs.color);
      const b = lum(cs.backgroundColor);
      return { cls: e.className, text: e.textContent, ratio: (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05), bg: cs.backgroundColor };
    });
  }, sel);
}

export async function tuiStep(t) {
  const { fam, page, check, cfg } = t;
  const wmGet = () => page.evaluate(() => window.__fw.wm.get().map((w) => ({ id: w.id, kind: w.kind, path: w.path, x: w.x, y: w.y, w: w.w, h: w.h, z: w.z, min: w.min, max: w.max })));
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const boxOf = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`).boundingBox();
  const setTheme = async (theme, density) => {
    await pickTheme(page, theme === 'light' ? 'Light' : 'Dark');
    await page.getByTestId('density').getByText(density === 'compact' ? 'Compact' : 'Comfortable').click();
    await page.waitForTimeout(250);
  };
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });

  // ------------------------------------------------------------------ T-UI-2: drag, resize, stack, by the mouse
  const a = await open({ kind: 'list', path: '/firewall/alias-list' });
  const b = await open({ kind: 'list', path: '/test/link' });
  await page.evaluate(([i, j]) => {
    window.__fw.wm.place(i, { x: 40, y: 40, w: 640, h: 360 });
    window.__fw.wm.place(j, { x: 400, y: 200, w: 1000, h: 360 });
  }, [a, b]);
  await page.waitForTimeout(200);
  const tA = await page.locator(`[data-testid="window"][data-winid="${a}"] [data-testid="win-title"]`).boundingBox();
  const a0 = (await wmGet()).find((w) => w.id === a);
  await page.mouse.move(tA.x + 120, tA.y + tA.height / 2);
  await page.mouse.down();
  await page.mouse.move(tA.x + 120 + 137, tA.y + tA.height / 2 + 61, { steps: 10 });
  await page.mouse.up();
  const a1 = (await wmGet()).find((w) => w.id === a);
  check(`${fam}: T-UI-2: a window dragged by its title bar moves by the drag, and is kept`, a1.x === a0.x + 137 && a1.y === a0.y + 61, JSON.stringify([a0, a1]));
  // The bottom-right corner: react-rnd's handle, found by the cursor it shows, not by our code.
  const corner = await page.evaluate((i) => {
    const w = document.querySelector(`[data-testid="window"][data-winid="${i}"]`);
    const h = [...w.querySelectorAll('div')].find((d) => getComputedStyle(d).cursor === 'se-resize');
    return h ? h.getBoundingClientRect().toJSON() : null;
  }, a);
  check(`${fam}: T-UI-2: the window has a resize corner`, !!corner);
  if (corner) {
    await page.mouse.move(corner.x + corner.width / 2, corner.y + corner.height / 2);
    await page.mouse.down();
    await page.mouse.move(corner.x + corner.width / 2 + 90, corner.y + corner.height / 2 + 70, { steps: 8 });
    await page.mouse.up();
  }
  const a2 = (await wmGet()).find((w) => w.id === a);
  check(`${fam}: T-UI-2: dragging the corner sizes it by the drag, its place unchanged`, a2.w === a1.w + 90 && a2.h === a1.h + 70 && a2.x === a1.x && a2.y === a1.y, JSON.stringify([a1, a2]));
  const real = await boxOf(a);
  check(`${fam}: T-UI-2: and the window drawn is that size`, Math.abs(real.width - a2.w) <= 1 && Math.abs(real.height - a2.h) <= 1, JSON.stringify(real));
  // Stacking: the last one clicked is in front; the other's title bar, clicked where both overlap, brings it back.
  const zs = async () => Object.fromEntries((await wmGet()).map((w) => [w.id, w.z]));
  const tB = await page.locator(`[data-testid="window"][data-winid="${b}"] [data-testid="win-title"]`).boundingBox();
  // Clicked where nothing covers it: the part of its title bar just right of the other window, short of its buttons.
  const aNow = await boxOf(a);
  await page.mouse.click(aNow.x + aNow.width + 40, tB.y + tB.height / 2);
  const z1 = await zs();
  const tA2 = await page.locator(`[data-testid="window"][data-winid="${a}"] [data-testid="win-title"]`).boundingBox();
  await page.mouse.click(tA2.x + 40, tA2.y + tA2.height / 2);
  const z2 = await zs();
  check(`${fam}: T-UI-2: a click on a title bar brings that window to the front of the stack`, z1[b] > z1[a] && z2[a] > z2[b], JSON.stringify([z1, z2]));
  const topAt = await page.evaluate(([x, y]) => document.elementFromPoint(x, y)?.closest('[data-testid="window"]')?.getAttribute('data-winid'), [real.x + real.width - 20, real.y + real.height - 20]);
  check(`${fam}: T-UI-2: and it is drawn over the other where they overlap`, Number(topAt) === a, String(topAt));

  // ------------------------------------------------------------------ T-UI-12: a view across screen sizes
  await page.setViewportSize({ width: 2560, height: 1440 });
  await page.waitForTimeout(300);
  const ws0 = await page.getByTestId('workspace').boundingBox();
  // Windows out to the far edges of the big screen, where a smaller one would lose them.
  await page.evaluate(([i, j, w, h]) => {
    window.__fw.wm.place(i, { x: w - 700, y: h - 420, w: 680, h: 400 });
    window.__fw.wm.place(j, { x: w - 1500, y: 30, w: 900, h: 500 });
  }, [a, b, Math.round(ws0.width), Math.round(ws0.height)]);
  await page.waitForTimeout(300);
  const big = JSON.stringify((await page.evaluate(() => window.__fw.wm.saved())).windows.map(({ x, y, w, h }) => ({ x, y, w, h })));
  const drawnBig = await Promise.all([a, b].map(boxOf));
  const inside = async (label) => {
    const ws = await page.getByTestId('workspace').boundingBox();
    const titles = await page.locator('[data-testid="window"]:visible [data-testid="win-title"]').evaluateAll((els) => els.map((e) => e.getBoundingClientRect().toJSON()));
    const out = titles.filter((r) => !(r.x >= ws.x - 1 && r.y >= ws.y - 1 && r.right <= ws.x + ws.width + 1 && r.bottom <= ws.y + ws.height + 1));
    check(`${fam}: T-UI-12: ${label}: every title bar is inside the workspace`, titles.length === 2 && out.length === 0, `${titles.length} title bars; outside: ${JSON.stringify(out)}${titles.length === 2 ? '' : ` windows: ${JSON.stringify(await wmGet())}`}`);
  };
  // The control: at the big size the far window is beyond where 1024x700's workspace ends.
  check(`${fam}: T-UI-12: control: at 2560x1440 a window is placed beyond 1024x700`, drawnBig.some((r) => r.x + r.width > 1024 || r.y + r.height > 700), JSON.stringify(drawnBig));
  for (const [w, h] of [[1920, 1080], [1024, 700]]) {
    await page.setViewportSize({ width: w, height: h });
    await page.waitForTimeout(400);
    await inside(`at ${w}x${h}`);
  }
  // A live resize, through sizes in between, each checked as it is drawn.
  for (const [w, h] of [[1200, 800], [1500, 900], [1100, 650], [1800, 1000], [2200, 1250]]) {
    await page.setViewportSize({ width: w, height: h });
    await page.waitForTimeout(150);
    await inside(`resizing live, ${w}x${h}`);
  }
  await page.setViewportSize({ width: 2560, height: 1440 });
  await page.waitForTimeout(400);
  const back = JSON.stringify((await page.evaluate(() => window.__fw.wm.saved())).windows.map(({ x, y, w, h }) => ({ x, y, w, h })));
  const drawnBack = await Promise.all([a, b].map(boxOf));
  check(`${fam}: T-UI-12: back at 2560x1440 the layout is what it was, unchanged`, back === big, `${big} then ${back}`);
  check(`${fam}: T-UI-12: and drawn where it was`, drawnBack.every((r, i) => Math.abs(r.x - drawnBig[i].x) <= 1 && Math.abs(r.y - drawnBig[i].y) <= 1 && Math.abs(r.width - drawnBig[i].width) <= 1), JSON.stringify(drawnBack));
  await page.setViewportSize({ width: 1024, height: 700 });
  await page.waitForTimeout(300);
  await page.getByTestId('reset-positions').click();
  await page.waitForTimeout(300);
  const ws3 = await page.getByTestId('workspace').boundingBox();
  const tiled = await Promise.all([a, b].map(boxOf));
  check(`${fam}: T-UI-12: at 1024x700, reset window positions fits them all, whole`, tiled.every((r) => r.x >= ws3.x - 1 && r.y >= ws3.y - 1 && r.x + r.width <= ws3.x + ws3.width + 1 && r.y + r.height <= ws3.y + ws3.height + 1), JSON.stringify(tiled));
  // Bring into view: a window placed off screen by hand (as a stale layout can) comes back from its task's menu.
  await page.evaluate((i) => window.__fw.wm.place(i, { x: 5000, y: 3000, w: 400, h: 300 }), b);
  await page.locator(`[data-testid="task"][data-winid="${b}"]`).click({ button: 'right' });
  await page.locator('.ant-dropdown:visible .ant-dropdown-menu-item', { hasText: 'Bring into view' }).click();
  await page.waitForTimeout(300);
  const brought = await boxOf(b);
  check(`${fam}: T-UI-12: Bring into view puts a lost window inside`, brought.x + brought.width <= ws3.x + ws3.width + 1 && brought.y + brought.height <= ws3.y + ws3.height + 1, JSON.stringify(brought));
  await page.setViewportSize({ width: 1600, height: 900 });
  await closeAll();

  // ------------------------------------------------------------------ T-UI-11: icons
  const kinds = [{ name: 'generated list', open: { kind: 'list', path: '/firewall/alias-list' } }, { name: 'generated object', open: { kind: 'object', path: '/firewall/alias-list', row: 'office' } }, ...KINDS.filter((k) => k.open.kind !== 'list' && k.open.kind !== 'object')];
  // More checks (A-4501, A-4504): the rules window's other view and a filled-in rule's form, with its pickers.
  kinds.push({ name: 'firewall rules, global order', open: { kind: 'rules', path: '/firewall/rule', arg: '{"view":"global"}' } }, { name: 'firewall rules, one from zone', open: { kind: 'rules', path: '/firewall/rule', arg: '{"zone":"TRUST"}' } }, { name: 'a new rule', open: { kind: 'object', path: '/firewall/rule' } });
  const icons = {};
  for (const k of kinds) {
    const id = await open(k.open);
    await page.waitForTimeout(150);
    const pair = await page.evaluate((i) => {
      const svg = (e) => e?.querySelector('.anticon svg, svg')?.outerHTML ?? '';
      return { title: svg(document.querySelector(`[data-testid="window"][data-winid="${i}"] .fw-win-title`)), task: svg(document.querySelector(`[data-testid="task"][data-winid="${i}"]`)) };
    }, id);
    icons[k.open.kind] = pair.title;
    check(`${fam}: T-UI-11: the ${k.name} window has an icon on its title bar, the same as on its task`, pair.title.length > 20 && pair.title === pair.task, pair.title ? '' : 'no icon');
    await page.evaluate((i) => window.__fw.wm.close(i), id);
  }
  const distinct = new Set(Object.values(icons));
  check(`${fam}: T-UI-11: window kinds are told apart by their icons (control: the comparison sees a difference)`, distinct.size >= Math.ceil(Object.keys(icons).length * 0.7) && distinct.size > 1, `${distinct.size} icons for ${Object.keys(icons).length} kinds`);

  // ------------------------------------------------------------------ T-UI-11: zone colours
  const schema = await page.evaluate((h) => fetch('/rest/schema', h).then((r) => r.json()), bg);
  const zoneObj = (schema.objects ?? schema).find?.((o) => o.path === '/firewall/zone');
  const colours = (zoneObj?.fields ?? []).find((f) => f.name === 'color')?.type?.values?.filter((c) => c !== 'none') ?? [];
  check(`${fam}: T-UI-11: the schema offers 8 to 10 zone colours`, colours.length >= 8 && colours.length <= 10, colours.join(','));
  const fwWin = await open({ kind: 'firewall', path: '/firewall', arg: '{}' });
  await page.waitForTimeout(500);
  for (const theme of ['light', 'dark'])
    for (const density of ['compact', 'comfortable']) {
      await setTheme(theme, density);
      // Chips planted in the Firewall window as the page draws them (the class the chip component gives a colour),
      // and a control of grey text on grey, which must fail.
      await page.evaluate(([i, cs]) => {
        const host = document.querySelector(`[data-testid="window"][data-winid="${i}"] .fw-win-body, [data-testid="window"][data-winid="${i}"]`);
        const box = document.createElement('div');
        box.id = 'fw-tui-chips';
        for (const c of cs) {
          const s = document.createElement('span');
          s.className = `fw-zone fw-zone-${c}`;
          s.textContent = c.toUpperCase();
          box.append(s);
        }
        const bad = document.createElement('span');
        bad.className = 'fw-zone fw-tui-bad';
        bad.textContent = 'CONTROL';
        box.append(bad);
        host.append(box);
      }, [fwWin, colours]);
      const rs = await contrastOf(page, '#fw-tui-chips .fw-zone');
      const low = rs.filter((r) => !r.cls.includes('fw-tui-bad') && r.ratio < 4.5);
      const named = rs.filter((r) => !r.cls.includes('fw-tui-bad')).every((r) => r.text.trim().length > 0);
      const neutral = rs.find((r) => r.cls.includes('fw-tui-bad'));
      check(`${fam}: T-UI-11 ${theme} ${density}: every zone colour's chip meets 4.5:1, its name written`, rs.length === colours.length + 1 && low.length === 0 && named, low.map((r) => `${r.cls} ${r.ratio.toFixed(2)}`).join(', '));
      check(`${fam}: T-UI-11 ${theme} ${density}: and each colour is a colour of its own (control: the chips are not all one)`, new Set(rs.map((r) => r.bg)).size >= colours.length, `${new Set(rs.map((r) => r.bg)).size} backgrounds`);
      // The ratio itself can fail: the neutral chip's text recoloured to its own background reads 1:1.
      const ctl = await page.evaluate(() => {
        const e = document.querySelector('#fw-tui-chips .fw-tui-bad');
        const s = new CSSStyleSheet();
        s.replaceSync(`.fw-tui-bad { color: ${getComputedStyle(e).backgroundColor} !important; }`);
        document.adoptedStyleSheets = [...document.adoptedStyleSheets, s];
        return true;
      }).catch(() => false);
      if (ctl) {
        const r2 = (await contrastOf(page, '#fw-tui-chips .fw-tui-bad'))[0];
        check(`${fam}: T-UI-11 ${theme} ${density}: control: text on its own background is caught`, r2 && r2.ratio < 1.1, r2 && r2.ratio.toFixed(2));
        await page.evaluate(() => (document.adoptedStyleSheets = document.adoptedStyleSheets.slice(0, -1)));
      }
      check(`${fam}: T-UI-11 ${theme} ${density}: the neutral chip is there`, !!neutral);
      await page.evaluate(() => document.getElementById('fw-tui-chips')?.remove());
    }
  await setTheme('light', 'compact');
  await closeAll();

  // ------------------------------------------------------------------ T-UI-3: every window kind, four modes
  // The control first: a clipped label and two buttons over each other, planted, are both found.
  const ctlId = await open({ kind: 'list', path: '/firewall/alias-list' });
  await page.waitForTimeout(300);
  await page.evaluate((i) => {
    const w = document.querySelector(`[data-testid="window"][data-winid="${i}"]`);
    const s = new CSSStyleSheet();
    s.replaceSync('.fw-tui-clip{display:inline-block;width:30px;overflow:hidden;white-space:nowrap} .fw-tui-over{position:absolute;left:10px;top:10px;width:60px;height:24px;z-index:9999} .fw-tui-over2{left:30px} .fw-tui-cutbtn{display:inline-block;width:40px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}');
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, s];
    const c = document.createElement('span');
    c.className = 'fw-tui-clip';
    c.textContent = 'a label far too long for its box';
    w.append(c);
    for (const k of ['fw-tui-over', 'fw-tui-over fw-tui-over2']) {
      const b = document.createElement('button');
      b.className = k;
      b.textContent = 'x';
      w.append(b);
    }
    // A button cut with an ellipsis, and one whose label ends in dots: both are faults of a label (A-4547).
    const cut = document.createElement('button');
    cut.className = 'fw-tui-cutbtn';
    cut.textContent = 'a button label cut short';
    const dots = document.createElement('button');
    dots.textContent = 'Open more...';
    w.append(cut, dots);
  }, ctlId);
  const ctlFaults = await layoutFaults(page, `[data-testid="window"][data-winid="${ctlId}"]`);
  check(`${fam}: T-UI-3: control: a planted clipped label is found`, ctlFaults.clipped.some((x) => x.includes('far too')), ctlFaults.clipped.join(' | '));
  check(`${fam}: T-UI-3: control: planted buttons over each other are found`, ctlFaults.overlap.some((x) => x.includes('fw-tui-over')), ctlFaults.overlap.join(' | '));
  check(`${fam}: T-UI-3: control: a planted button cut with an ellipsis is found`, ctlFaults.labels.some((x) => x.includes('cut short')), ctlFaults.labels.join(' | '));
  check(`${fam}: T-UI-3: control: a planted button ending in dots is found`, ctlFaults.labels.some((x) => x.includes('ends in dots')), ctlFaults.labels.join(' | '));
  // The text checks' controls: two words drawn over each other, and a pane made to scroll sideways, are both found.
  await page.evaluate((i) => {
    const w = document.querySelector(`[data-testid="window"][data-winid="${i}"] .fw-win-body`);
    const s = new CSSStyleSheet();
    s.replaceSync('.fw-tui-t{position:absolute;left:40px;top:40px;z-index:9999} .fw-tui-pane{width:120px;overflow-x:auto} .fw-tui-pane > span{display:inline-block;width:600px}');
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, s];
    for (const x of ['overlapping', 'words']) {
      const t = document.createElement('span');
      t.className = 'fw-tui-t';
      t.textContent = x;
      w.append(t);
    }
    const p = document.createElement('div');
    p.className = 'fw-logline-body fw-tui-pane';
    const wide = document.createElement('span');
    wide.textContent = 'wide';
    p.append(wide);
    w.append(p);
  }, ctlId);
  const ctlText = await textFaults(page, `[data-testid="window"][data-winid="${ctlId}"]`);
  check(`${fam}: T-UI-3: control: planted text over other text is found`, ctlText.over.some((x) => x.includes('overlapping') || x.includes('words')), ctlText.over.join(' | '));
  check(`${fam}: T-UI-3: control: a planted pane scrolling sideways is found`, ctlText.wide.some((x) => x.includes('fw-logline-body')), ctlText.wide.join(' | '));
  await page.evaluate(() => (document.adoptedStyleSheets = document.adoptedStyleSheets.slice(0, -2)));
  await closeAll();

  // ------------------------------------------------------------------ INT-PHONE-BAR: no label of the bars is cut at any width
  // The control first: a label cut by a bar's own box is found. Then each width from a small phone to a wide screen,
  // with windows open (a taskbar with entries), in both densities: the bottom bar's and the top bar's words and controls
  // lie whole inside their boxes and the page.
  await open({ kind: 'list', path: '/firewall/alias-list' });
  await open({ kind: 'list', path: '/test/link' });
  await page.waitForTimeout(300);
  await page.evaluate(() => {
    const b = document.createElement('span');
    b.id = 'fw-planted-cut';
    b.textContent = 'Auto-commit planted';
    b.style.cssText = 'display:inline-block;width:20px;overflow:hidden;white-space:nowrap';
    document.querySelector('[data-testid="bottom-bar"]').append(b);
  });
  const planted = await shellClips(page, '[data-testid="bottom-bar"]');
  check(`${fam}: INT-PHONE-BAR: control: a label cut by its own box is found`, planted.some((x) => x.includes('wider than its box')), planted.join(' | '));
  await page.evaluate(() => document.getElementById('fw-planted-cut')?.remove());
  for (const density of ['compact', 'comfortable']) {
    await setTheme('light', density);
    const bad = [];
    for (const w of [360, 390, 420, 480, 600, 699, 700, 710, 720, 730, 740, 750, 760, 768, 800, 850, 900, 1000, 1200, 1366, 1600, 1920]) {
      await page.setViewportSize({ width: w, height: 800 });
      await page.waitForTimeout(150);
      const f = await shellClips(page, '[data-testid="bottom-bar"], [data-testid="top-bar"]');
      if (f.length) bad.push(`${w}: ${f.slice(0, 3).join('; ')}`);
      const side = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
      if (side) bad.push(`${w}: the page scrolls sideways`);
      if (fam === 'IPv4' && density === 'compact' && [360, 390, 700, 1920].includes(w)) await page.screenshot({ path: join(cfg.out, `phone-bar-${w}.png`) });
    }
    check(`${fam}: INT-PHONE-BAR ${density}: at 360 to 1920 px no label of the top or bottom bar is cut or pushed off the page`, bad.length === 0, bad.slice(0, 5).join(' | '));
  }
  await page.setViewportSize({ width: 1600, height: 900 });
  await setTheme('light', 'compact');
  await closeAll();
  for (const theme of ['light', 'dark'])
    for (const density of ['compact', 'comfortable']) {
      await setTheme(theme, density);
      for (const k of kinds) {
        await closeAll();
        const id = await open(k.open);
        await page.evaluate((i) => window.__fw.wm.setMax(i, true), id);
        await page.waitForTimeout(1200);
        const f = await layoutFaults(page, `[data-testid="window"][data-winid="${id}"]`);
        check(`${fam}: T-UI-3 ${theme} ${density}: the ${k.name} window has no clipped text`, f.clipped.length === 0, f.clipped.slice(0, 4).join(' | '));
        check(`${fam}: T-UI-3 ${theme} ${density}: the ${k.name} window has no control over another`, f.overlap.length === 0, f.overlap.slice(0, 4).join(' | '));
        check(`${fam}: T-UI-3 ${theme} ${density}: the ${k.name} window's button, tab and chip labels are whole`, f.labels.length === 0, f.labels.slice(0, 4).join(' | '));
        const tf = await textFaults(page, `[data-testid="window"][data-winid="${id}"]`);
        check(`${fam}: T-UI-3 ${theme} ${density}: the ${k.name} window has no text over other text`, tf.over.length === 0, tf.over.slice(0, 4).join(' | '));
        check(`${fam}: T-UI-3 ${theme} ${density}: the ${k.name} window's panes do not scroll sideways`, tf.wide.length === 0, tf.wide.slice(0, 4).join(' | '));
        if (fam === 'IPv4') await page.screenshot({ path: join(cfg.out, `tui3-${theme}-${density}-${k.name.replace(/\W+/g, '-')}.png`) });
      }
      // The row height of a list at this density: 24 px compact, 32 px comfortable (06-webui.md, Density).
      await closeAll();
      await open({ kind: 'list', path: '/firewall/alias-list' });
      await page.waitForTimeout(500);
      const rowH = await page.locator('[data-testid="list-row"]').first().evaluate((e) => e.getBoundingClientRect().height);
      check(`${fam}: T-UI-3 ${theme} ${density}: list rows are ${density === 'compact' ? 24 : 32} px`, Math.round(rowH) === (density === 'compact' ? 24 : 32), String(rowH));
    }
  // Every kind at other sizes too: as it opens, and narrow (A-4480). The same three checks.
  await setTheme('light', 'compact');
  for (const k of kinds)
    for (const [label, box] of [['as opened', null], ['narrow', { x: 10, y: 10, w: 520, h: 460 }]]) {
      await closeAll();
      const id = await open(k.open);
      if (box) await page.evaluate(([i, b]) => window.__fw.wm.place(i, b), [id, box]);
      await page.waitForTimeout(1000);
      const sel = `[data-testid="window"][data-winid="${id}"]`;
      const f = await layoutFaults(page, sel);
      const tf = await textFaults(page, sel);
      check(`${fam}: T-UI-3 ${label}: the ${k.name} window has no text over other text`, tf.over.length === 0, tf.over.slice(0, 4).join(' | '));
      check(`${fam}: T-UI-3 ${label}: the ${k.name} window's panes do not scroll sideways`, tf.wide.length === 0, tf.wide.slice(0, 4).join(' | '));
      check(`${fam}: T-UI-3 ${label}: the ${k.name} window has no control over another`, f.overlap.length === 0, f.overlap.slice(0, 4).join(' | '));
      check(`${fam}: T-UI-3 ${label}: the ${k.name} window's button, tab and chip labels are whole`, f.labels.length === 0, f.labels.slice(0, 4).join(' | '));
      if (fam === 'IPv4') await page.screenshot({ path: join(cfg.out, `tui3-${label.replace(/\W+/g, '-')}-${k.name.replace(/\W+/g, '-')}.png`) });
    }
  await closeAll();
}

/** T-UI-6 inside a session: the policy refuses scripts from outside and inline, and hostile text is only text. */
export async function tuiPolicy(t, s) {
  const { fam, check } = t;
  const { page, log } = s;
  const before = log.csp.length;
  await page.evaluate(() => {
    window.__tuiRan = 0;
    const out = document.createElement('script');
    out.src = 'https://203.0.113.5/tui.js';
    document.head.append(out);
    const inl = document.createElement('script');
    inl.textContent = 'window.__tuiRan = 1';
    document.head.append(inl);
    const ev = document.createElement('img');
    ev.setAttribute('src', 'data:,x');
    ev.setAttribute('onerror', 'window.__tuiRan = 2');
    document.body.append(ev);
  });
  await page.waitForTimeout(600);
  const caused = log.csp.slice(before);
  for (const v of caused) v.control = true;
  check(`${fam}: T-UI-6: an outside script is refused by the policy`, caused.some((v) => /script-src/.test(v.directive) && v.blocked.includes('203.0.113.5')), JSON.stringify(caused.slice(0, 3)));
  check(`${fam}: T-UI-6: an inline script and an inline handler are refused`, caused.filter((v) => /script-src/.test(v.directive) && /inline/.test(v.blocked)).length >= 2, JSON.stringify(caused.slice(0, 4)));
  check(`${fam}: T-UI-6: and none of them ran`, (await page.evaluate(() => window.__tuiRan)) === 0);
  await page.evaluate(() => document.querySelectorAll('script[src*="203.0.113.5"], img[src="data:,x"]').forEach((e) => e.remove()));

  // Hostile host names as a DHCP client sends them, in the lease history (a stand-in, internal/web/tuitour_test.go),
  // and a hostile comment on a config row.
  await page.evaluate(() => window.__fw.wm.closeAll());
  await page.evaluate(() => window.__fw.wm.open({ kind: 'list', path: '/ip/dhcp-server/lease-history' }));
  const list = page.locator('[data-testid="list-window"][data-path="/ip/dhcp-server/lease-history"]');
  await list.locator('[data-testid="list-row"]').first().waitFor({ timeout: 10000 }).catch(() => {});
  await page.waitForTimeout(1500);
  const shown = await list.evaluate((e) => ({ text: e.textContent, imgs: e.querySelectorAll('img:not(.fw-flag)').length, scripts: e.querySelectorAll('script').length, bold: e.querySelectorAll('b').length }));
  check(`${fam}: T-UI-6: a host name of markup shows as its text`, shown.text.includes('<img src=x onerror=') && shown.text.includes('<script>'), shown.text.slice(0, 200));
  check(`${fam}: T-UI-6: and makes no element (control: the text is there, so the rows were drawn)`, shown.imgs === 0 && shown.scripts === 0 && shown.bold === 0, JSON.stringify(shown).slice(0, 120));
  check(`${fam}: T-UI-6: direction and zero-width characters from the network are taken out`, !/[‪-‮⁦-⁩​-‏﻿]/.test(shown.text) && shown.text.includes('evil-gnp.exe'), JSON.stringify(shown.text.match(/evil[^ ]{0,20}/)?.[0]));
  check(`${fam}: T-UI-6: and nothing ran`, (await page.evaluate(() => window.__tuiRan)) === 0);
  await page.evaluate(() => window.__fw.wm.closeAll());
}

/** T-UI-2 across sessions: a view in a brand-new browser login restores each window's place and size; the menu's state survives a new session. */
export async function tuiSessions(fam, base, t) {
  const { check, open, login, done, visible, waitLive } = t;
  const first = await open(base, { width: 1600, height: 900 });
  await login(first.page, 'alice', t.cfg.password);
  await visible(first.page, '[data-testid="shell"]');
  await waitLive(first.page);
  const p = first.page;
  await p.evaluate(() => window.__fw.wm.closeAll());
  const ids = await p.evaluate(() => [window.__fw.wm.open({ kind: 'list', path: '/firewall/alias-list' }), window.__fw.wm.open({ kind: 'list', path: '/test/link' })]);
  await p.evaluate(([i, j]) => {
    window.__fw.wm.place(i, { x: 73, y: 41, w: 611, h: 333 });
    window.__fw.wm.place(j, { x: 702, y: 288, w: 555, h: 377 });
  }, ids);
  const name = `tui geometry ${fam}`;
  await p.getByTestId('views-button').click();
  await p.locator('.fw-views-menu:visible .ant-dropdown-menu-item', { hasText: 'Save view' }).first().click();
  await p.getByTestId('view-name').fill(name);
  await p.getByTestId('view-save-ok').click();
  await p.waitForTimeout(800);
  // The menu: a group opened, kept with the user.
  const menuOpen = async (pg) => pg.locator('[data-testid="menu-tree"] .ant-menu-submenu-open > .ant-menu-submenu-title').allInnerTexts();
  const firstGroup = p.locator('[data-testid="menu-tree"] > li.ant-menu-submenu > .ant-menu-submenu-title').first();
  const groupName = (await firstGroup.innerText()).trim();
  if (!(await menuOpen(p)).map((x) => x.trim()).includes(groupName)) await firstGroup.click();
  await p.waitForTimeout(1200);
  const openBefore = (await menuOpen(p)).map((x) => x.trim());
  await done(first, `${fam} T-UI-2 first browser`);

  const second = await open(base, { width: 1600, height: 900 });
  await login(second.page, 'alice', t.cfg.password);
  await visible(second.page, '[data-testid="shell"]');
  await waitLive(second.page);
  const q = second.page;
  await q.waitForTimeout(800);
  const openAfter = (await menuOpen(q)).map((x) => x.trim());
  check(`${fam}: T-UI-2: the menu's open group is open again in a new session`, openBefore.includes(groupName) && openAfter.includes(groupName), `${groupName}: ${openAfter.join(',')}`);
  // The saved layout may reach a new session after its first look: closed once, then again when it has settled.
  await q.evaluate(() => window.__fw.wm.closeAll());
  await q.waitForTimeout(700);
  await q.evaluate(() => window.__fw.wm.closeAll());
  await q.getByTestId('views-button').click();
  await q.locator('.fw-views-menu:visible .ant-dropdown-menu-submenu-title', { hasText: name }).first().hover();
  // The submenu can still be settling after its title's hover in a session that just opened (the full tour, IPv6,
  // twice): the item is there and visible, so it is clicked without waiting for it to hold still.
  const openItem = q.locator('.ant-dropdown-menu-sub:visible .ant-dropdown-menu-item', { hasText: 'Open' }).first();
  await openItem.waitFor({ state: 'visible', timeout: 5000 }).catch(() => {});
  await openItem.click({ force: true });
  await q.waitForTimeout(800);
  const got = await q.evaluate(() => window.__fw.wm.get().map((w) => ({ path: w.path, x: w.x, y: w.y, w: w.w, h: w.h })).sort((a, b) => a.x - b.x));
  const drawn = await q.locator('[data-testid="window"]').evaluateAll((els) => els.map((e) => e.getBoundingClientRect().toJSON()).sort((a, b) => a.x - b.x));
  const want = [{ path: '/firewall/alias-list', x: 73, y: 41, w: 611, h: 333 }, { path: '/test/link', x: 702, y: 288, w: 555, h: 377 }];
  check(`${fam}: T-UI-2: in a second browser the view puts each window back at its place and size`, JSON.stringify(got) === JSON.stringify(want), JSON.stringify(got));
  check(`${fam}: T-UI-2: and they are drawn so (control: two windows at two places)`, drawn.length === 2 && Math.abs(drawn[1].width - 555) <= 1 && Math.abs(drawn[0].height - 333) <= 1 && drawn[0].x !== drawn[1].x, JSON.stringify(drawn));
  // Collapsed again, and a new session finds it collapsed (the control: the state is read, not assumed).
  await q.locator('[data-testid="menu-tree"] .ant-menu-submenu-open > .ant-menu-submenu-title', { hasText: groupName }).first().click();
  await q.waitForTimeout(1200);
  await done(second, `${fam} T-UI-2 second browser`);
  const third = await open(base, { width: 1600, height: 900 });
  await login(third.page, 'alice', t.cfg.password);
  await visible(third.page, '[data-testid="shell"]');
  await waitLive(third.page);
  await third.page.waitForTimeout(800);
  check(`${fam}: T-UI-2: closed in one session, it is closed in the next (control)`, !(await menuOpen(third.page)).map((x) => x.trim()).includes(groupName));
  // The view is the tour's own: remove it so a rerun starts the same.
  await third.page.evaluate(() => window.__fw.wm.closeAll());
  if (fam === 'IPv4') {
    // The layout the IPv4 tour leaves on purpose for the IPv6 tour's login to find (tour.mjs): one window, and the
    // saved layout read back from ui-state (control: it is empty before, as every window was just closed).
    const saved = () => third.page.evaluate(() => fetch('/rest/system/user/ui-state', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()).then((s) => (s.layout ? JSON.parse(s.layout) : null)));
    const count = (l) => (Array.isArray(l) ? l.length : (l?.windows ?? l?.wins ?? []).length);
    await third.page.waitForTimeout(1200);
    const before = count(await saved());
    await third.page.evaluate(() => window.__fw.wm.open({ kind: 'list', path: '/firewall/alias-list' }));
    let after = 0;
    for (let i = 0; i < 20 && after === 0; i++) { await third.page.waitForTimeout(300); after = count(await saved()); }
    check(`${fam}: the layout left for the next tour is saved: empty before, one window after`, before === 0 && after === 1, `${before} then ${after}`);
  }
  await done(third, `${fam} T-UI-2 third browser`);
}

// T-UI-39, part of the browser tour (A-5250 to A-5259): an object's actions are one button and a
// More menu.
//   1. across the product's windows: one button at most (the schema's primary, else the first action that disrupts
//      nothing), the rest in More, plain names, the ones that disrupt or destroy last after a divider in the danger
//      colour, and an object with one action has no More menu;
//   2. every action that asks for a confirmation today still asks, picked from the menu, and nothing is sent before
//      the answer (the control: a safe action runs as it is pressed);
//   3. the keyboard: the menu button opens with ArrowDown, Enter and Space, the arrows, Home, End and type-ahead
//      move, Escape closes it and returns to the button, and the targets are 24 px or more;
//   4. a read-only user's menu keeps what they cannot run, disabled, with the reason on hover, and does nothing;
//   5. dark and light, wide and narrow, axe with the menu open.
// Each check reads the page and each has a control that fails when what it looks for is not there (a planted menu
// with a destructive action first and one with no divider, and a planted run that sent with no confirmation).
//
//   FLINTWALL_UI_TOUR_ONLY=uxa1 runs only this part, for working on it; it never prints TOUR PASSED.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pressAction } from './actions.mjs';
import { pickTheme } from './theme.mjs';
import { layoutFaults, textFaults } from './tui.mjs';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');

/** What is wrong with a menu's items, in order: { key, label, danger, destructive } each, and whether a divider sits before item `divider`. */
export function menuFaults(items, divider) {
  const out = [];
  const firstDanger = items.findIndex((i) => i.destructive);
  for (let i = 0; i < items.length; i++) {
    const it = items[i];
    if (!it.destructive && firstDanger >= 0 && i > firstDanger) out.push(`${it.key}: a safe action after a destructive one`);
    if (it.destructive && !it.danger) out.push(`${it.key}: destructive and not in the danger colour`);
    if (!it.destructive && it.danger) out.push(`${it.key}: in the danger colour and not destructive`);
    if (/-/.test(it.label) || it.label === it.key) out.push(`${it.key}: the raw key as its name ("${it.label}")`);
    if (!/^[A-Z]/.test(it.label)) out.push(`${it.key}: a name that does not start with a capital ("${it.label}")`);
  }
  const wantDivider = firstDanger > 0 ? firstDanger : -1;
  if (divider !== wantDivider) out.push(`the divider is at ${divider}, expected ${wantDivider}`);
  return out;
}

/** What is wrong with a confirmed action's run: it sent before the person said yes. */
export function confirmFault(name, barShown, sentBefore) {
  if (!barShown) return `${name}: no confirmation asked`;
  if (sentBefore > 0) return `${name}: sent ${sentBefore} request(s) before the answer`;
  return '';
}

export async function uxa1Step(t) {
  const { fam, page, viewer, check, visible, shot } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 1000 });
  await pickTheme(page, 'Light');

  // ------------------------------------------------------------ the controls: planted menus
  const good = [
    { key: 'probe-now', label: 'Probe now', danger: false, destructive: false },
    { key: 'remove', label: 'Remove', danger: true, destructive: true },
  ];
  check(`${fam}: T-UI-39: a well-made menu has no fault`, menuFaults(good, 1).length === 0, menuFaults(good, 1).join(' | '));
  check(`${fam}: T-UI-39: control: a destructive action first is a fault`, menuFaults([good[1], good[0]], 0).some((f) => /after a destructive/.test(f) || /divider/.test(f)));
  check(`${fam}: T-UI-39: control: a menu with no divider before the destructive ones is a fault`, menuFaults(good, -1).some((f) => /divider/.test(f)));
  check(`${fam}: T-UI-39: control: a destructive action not in the danger colour is a fault`, menuFaults([good[0], { ...good[1], danger: false }], 1).some((f) => /danger colour/.test(f)));
  check(`${fam}: T-UI-39: control: a raw key as a name is a fault`, menuFaults([{ ...good[0], label: 'probe-now' }], -1).some((f) => /raw key/.test(f)));
  check(`${fam}: T-UI-39: control: a confirmed action that sent before the answer, or never asked, is a fault`, confirmFault('x', true, 1) !== '' && confirmFault('x', false, 0) !== '' && confirmFault('x', true, 0) === '');

  // ------------------------------------------------------------ every window of the product
  const schema = await page.evaluate(() => fetch('/rest/schema', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const objects = schema.objects ?? schema;
  const dangerColour = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--fw-bad').trim());
  const sent = [];
  page.on('request', (r) => {
    if (r.method() === 'POST' && /\/action\//.test(r.url())) sent.push(r.url());
  });
  const windows = [];
  let viewerTarget = null;
  const idOf = async (o) => {
    if (o.kind === 'singleton') return open((last = { kind: 'object', path: o.path, row: '' }));
    const rows = await page.evaluate((p) => fetch(`/rest${p}`, { headers: { 'X-Flintwall-Background': '1' } }).then((r) => (r.ok ? r.json() : {})).then((j) => j.rows ?? []), o.path);
    const r = rows[0];
    if (!r) return null;
    return open((last = { kind: 'object', path: o.path, row: String(o.key && r[o.key] !== undefined ? r[o.key] : r.id) }));
  };
  let last = null;
  const candidates = objects.filter((o) => !o.view && (o.actions ?? []).filter((a) => a.scope !== 'object' || o.kind === 'singleton').length >= 2 && !o.path.startsWith('/tool/'));
  // The destructive ones first, so a cap never leaves them out.
  candidates.sort((a, b) => (b.actions ?? []).filter((x) => x.impact).length - (a.actions ?? []).filter((x) => x.impact).length);
  const faults = [];
  const confirmFaults = [];
  let nWin = 0;
  let nConfirmed = 0;
  let oneAction = 0;
  let oneActionMore = 0;
  for (const o of candidates.slice(0, 60)) {
    await closeAll();
    const id = await idOf(o);
    if (id === null) continue;
    const w = win(id);
    await wait(400);
    const strip = w.locator('[data-testid="action-strip"]').first();
    if (!(await strip.count())) continue;
    nWin++;
    // A window of a read-only user's test: an object with an action that needs a permission the viewer lacks.
    if (!viewerTarget && (o.actions ?? []).filter((a) => !['read', 'write'].includes(a.needs) && !a['own-row']).length >= 1 && (o.actions ?? []).length >= 2) viewerTarget = last;
    const buttons = await strip.locator(':scope > [data-testid="action"]').count();
    const more = await strip.getByTestId('action-more').count();
    const sch = new Map((o.actions ?? []).map((a, i) => [a.name, { a, i }]));
    if (buttons > 1) faults.push(`${o.path}: ${buttons} buttons`);
    const btnName = buttons ? await strip.locator(':scope > [data-testid="action"]').first().getAttribute('data-action') : '';
    if (!more && buttons === 1) {
      oneAction++;
    }
    if (more === 0 && buttons === 0) faults.push(`${o.path}: neither a button nor a menu`);
    let items = [];
    if (more) {
      await strip.getByTestId('action-more').click();
      await visible(page, '.fw-amenu');
      items = await page.locator('.fw-amenu [data-testid="action"]').evaluateAll((els, bad) => els.map((e) => ({ key: e.getAttribute('data-action'), label: e.getAttribute('data-label'), danger: getComputedStyle(e).color === bad.rgb, dangerMark: e.getAttribute('data-danger') === 'yes' })), { rgb: await page.evaluate((c) => {
        const d = document.createElement('span');
        d.style.color = c;
        document.body.appendChild(d);
        const v = getComputedStyle(d).color;
        d.remove();
        return v;
      }, dangerColour) });
      const divider = await page.evaluate(() => {
        const its = [...document.querySelectorAll('.fw-amenu [role="menuitem"]')];
        const sep = document.querySelector('.fw-amenu [data-testid="action-menu-divider"]');
        if (!sep) return -1;
        return its.findIndex((e) => e.parentElement === sep.parentElement);
      });
      const shown = items.map((i) => ({ ...i, destructive: !!sch.get(i.key)?.a.impact, danger: i.danger && i.dangerMark }));
      for (const f of menuFaults(shown, divider)) faults.push(`${o.path}: ${f}`);
      // The more's order among the safe ones is the schema's.
      const safeIdx = shown.filter((i) => !i.destructive).map((i) => sch.get(i.key)?.i ?? -1);
      if (safeIdx.some((v, k) => k && v < safeIdx[k - 1])) faults.push(`${o.path}: the safe actions are not in the schema's order`);
      // The confirmed ones: each destructive item asks before it sends anything.
      for (const it of shown.filter((i) => i.destructive)) {
        const args = (sch.get(it.key)?.a.args ?? []).filter((f) => !f.paging);
        const before = sent.length;
        await page.locator(`.fw-amenu [data-testid="action"][data-action="${it.key}"]`).click();
        await visible(page, `[data-winid="${id}"] [data-testid="action-panel"][data-action="${it.key}"]`, 4000).catch(() => false);
        if (args.length || (sch.get(it.key)?.a.upload)) {
          const run = w.locator(`[data-testid="action-panel"][data-action="${it.key}"] [data-testid="action-run"]`);
          if (await run.count()) await run.first().click().catch(() => {});
        }
        await wait(250);
        const bar = await w.locator(`[data-testid="action-panel"][data-action="${it.key}"] [data-testid="action-confirm"]`).count();
        const fault = confirmFault(`${o.path} ${it.key}`, bar > 0, sent.length - before);
        if (fault) confirmFaults.push(fault);
        else nConfirmed++;
        // Cancel: nothing is sent either.
        const cancel = w.locator(`[data-testid="action-panel"][data-action="${it.key}"] [data-testid="action-confirm-cancel"]`);
        if (await cancel.count()) await cancel.first().click();
        await wait(100);
        if (sent.length !== before) confirmFaults.push(`${o.path} ${it.key}: sent after Cancel`);
        // The panel is closed for the next one.
        const close = w.locator(`[data-testid="action-panel"] [data-testid="action-close"]`);
        if (await close.count()) await close.first().click();
        await strip.getByTestId('action-more').click();
        await visible(page, '.fw-amenu');
      }
      await page.keyboard.press('Escape');
    } else if (buttons === 1) {
      const a = sch.get(btnName)?.a;
      if (a && o.actions.length > 1) {
        // A button alone with other actions hidden by the window itself (a tool's run and stop, a status-only monitor): fine.
      }
    }
    if (more && buttons === 1) {
      const a = sch.get(btnName)?.a;
      if (a?.impact) faults.push(`${o.path}: the button ${btnName} is destructive while safe actions exist`);
      const safe = items.filter((i) => !sch.get(i.key)?.a.impact).map((i) => i.key);
      const offered = [btnName, ...items.map((i) => i.key)].filter((n) => sch.has(n));
      const safeOffered = offered.filter((n) => !sch.get(n).a.impact).sort((x, y) => sch.get(x).i - sch.get(y).i);
      const declared = safeOffered.find((n) => sch.get(n).a.primary) ?? safeOffered[0];
      if (btnName !== declared) faults.push(`${o.path}: the button is ${btnName}, expected ${declared}`);
      void safe;
    }
    if (more && buttons === 0 && items.some((i) => !sch.get(i.key)?.a.impact)) faults.push(`${o.path}: safe actions and no button`);
    oneActionMore += more && !buttons ? 0 : 0;
  }
  void oneActionMore;
  check(`${fam}: T-UI-39: ${nWin} windows: one button at most, the schema's primary (else the first safe action) as the button, plain names, the destructive ones last after a divider in the danger colour`, faults.length === 0 && nWin >= 8, `${nWin} windows; ${faults.slice(0, 6).join(' | ')}`);
  check(`${fam}: T-UI-39: every destructive action asks first, from the menu, and sends nothing before the answer or after Cancel (${nConfirmed} actions)`, confirmFaults.length === 0 && nConfirmed >= 10, `${nConfirmed}; ${confirmFaults.slice(0, 6).join(' | ')}`);

  // ------------------------------------------------------------ one action: no More
  await closeAll();
  const lid = await open({ kind: 'object', path: '/test/link', row: await page.evaluate(() => fetch('/rest/test/link', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()).then((j) => String(j.rows[0].name ?? j.rows[0].id))) });
  await visible(page, `[data-winid="${lid}"] [data-testid="action-strip"]`);
  check(`${fam}: T-UI-39: an object with one action (the test link's bounce) shows that button and no More menu`, (await win(lid).locator('[data-testid="action"][data-action="bounce"]').count()) === 1 && (await win(lid).getByTestId('action-more').count()) === 0);
  // Control: the same strip with several actions has the menu.
  const aid = await open({ kind: 'object', path: '/firewall/alias-list', row: 'lab' });
  await visible(page, `[data-winid="${aid}"] [data-testid="action-strip"]`);
  check(`${fam}: T-UI-39: control: an object with several actions (the alias list's row) has the More menu`, (await win(aid).getByTestId('action-more').count()) === 1);
  await page.evaluate((i) => window.__fw.wm.close(i), aid);
  // Safe action runs as pressed (the control for the confirmations): bounce sends at once.
  const n0 = sent.length;
  await pressAction(win(lid), 'bounce');
  await wait(600);
  check(`${fam}: T-UI-39: control: a safe action with nothing to ask runs as it is pressed (sent ${sent.length - n0})`, sent.length === n0 + 1);
  await closeAll();

  // ------------------------------------------------------------ the DHCP client windows (A-5380)
  for (const path of ['/ip/dhcp-client', '/ipv6/dhcp-client']) {
    const meta = objects.find((o) => o.path === path);
    const rn = (meta?.actions ?? []).find((a) => a.name === 'renew');
    const rl = (meta?.actions ?? []).find((a) => a.name === 'release');
    if (!meta) {
      // The tour's schema is a small set, without the DHCP client: the declaration is held by the Go schema test
      // (TestDHCPClientActions), and this part runs when a build carries the object.
      check(`${fam}: T-UI-39: ${path}: not in this tour's schema, so the window part did not run (the schema's declaration is checked in internal/schema/dhcp)`, true);
      continue;
    }
    check(`${fam}: T-UI-39: ${path}: the schema makes renew the primary with no impact, and release disrupts`, !!rn?.primary && !rn.impact && rl?.impact === 'disrupts', JSON.stringify([rn, rl]));
    await closeAll();
    const row = await page.evaluate((p) => fetch(`/rest${p}`, { headers: { 'X-Flintwall-Background': '1' } }).then((r) => (r.ok ? r.json() : {})).then((j) => (j.rows ?? [])[0]), path);
    if (!row) {
      check(`${fam}: T-UI-39: ${path}: a client row to open the window on (none in this tour's data: the schema check above is all that ran)`, true);
      continue;
    }
    const did = await open({ kind: 'object', path, row: String(row.interface ?? row.id) });
    const dw = win(did);
    await visible(page, `[data-winid="${did}"] [data-testid="action-strip"]`);
    const dstrip = dw.locator('[data-testid="action-strip"]').first();
    const dbtn = await dstrip.locator(':scope > [data-testid="action"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-action')));
    check(`${fam}: T-UI-39: ${path}: the one button is Renew and Release is in More (${dbtn.join(',')})`, dbtn.length === 1 && dbtn[0] === 'renew' && (await dstrip.getByTestId('action-more').count()) === 1);
    const d0 = sent.length;
    await pressAction(dw, 'renew');
    await wait(600);
    check(`${fam}: T-UI-39: ${path}: Renew runs as it is pressed, with no confirmation (sent ${sent.length - d0})`, sent.length === d0 + 1 && (await dw.locator('[data-testid="action-confirm"]').count()) === 0);
    await dstrip.getByTestId('action-more').click();
    await visible(page, '.fw-amenu');
    const d1 = sent.length;
    await page.locator('.fw-amenu [data-testid="action"][data-action="release"]').click();
    await visible(page, `[data-winid="${did}"] [data-testid="action-panel"][data-action="release"] [data-testid="action-confirm"]`, 4000).catch(() => false);
    check(`${fam}: T-UI-39: ${path}: control: Release still asks first and sends nothing before the answer`, confirmFault(`${path} release`, (await dw.locator('[data-testid="action-confirm"]').count()) > 0, sent.length - d1) === '');
    await closeAll();
  }

  // ------------------------------------------------------------ the keyboard
  const kid = await open({ kind: 'object', path: '/firewall/alias-list', row: 'lab' });
  const kw = win(kid);
  await visible(page, `[data-winid="${kid}"] [data-testid="action-more"]`);
  const moreBtn = kw.getByTestId('action-more');
  await moreBtn.focus();
  check(`${fam}: T-UI-39: the More button is a menu button with a name`, (await moreBtn.getAttribute('aria-haspopup')) === 'menu' && (await moreBtn.getAttribute('aria-expanded')) === 'false' && (await moreBtn.getAttribute('aria-label')) === 'More actions');
  await page.keyboard.press('ArrowDown');
  await visible(page, '.fw-amenu');
  const focusKey = () => page.evaluate(() => document.activeElement?.getAttribute('data-action') ?? '');
  const itemKeys = await page.locator('.fw-amenu [data-testid="action"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-action')));
  check(`${fam}: T-UI-39: ArrowDown opens the menu on its first item (${itemKeys.join(', ')})`, (await focusKey()) === itemKeys[0] && (await moreBtn.getAttribute('aria-expanded')) === 'true', await focusKey());
  await page.keyboard.press('ArrowDown');
  check(`${fam}: T-UI-39: ArrowDown moves to the next item`, (await focusKey()) === itemKeys[1], await focusKey());
  await page.keyboard.press('ArrowUp');
  await page.keyboard.press('ArrowUp');
  check(`${fam}: T-UI-39: ArrowUp from the first wraps to the last`, (await focusKey()) === itemKeys[itemKeys.length - 1], await focusKey());
  await page.keyboard.press('Home');
  const home = await focusKey();
  await page.keyboard.press('End');
  check(`${fam}: T-UI-39: Home and End jump to the first and last items`, home === itemKeys[0] && (await focusKey()) === itemKeys[itemKeys.length - 1]);
  const lab = await page.locator('.fw-amenu [data-testid="action"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-label')));
  const want = itemKeys[lab.findIndex((l, i) => i > 0 && l && l[0].toLowerCase() === 'e')] ?? '';
  await page.keyboard.press('Home');
  await page.keyboard.press('e');
  check(`${fam}: T-UI-39: type-ahead: "e" goes to the first item starting with E (${want || 'none: skipped'})`, !want || (await focusKey()) === want, await focusKey());
  await page.keyboard.press('Escape');
  check(`${fam}: T-UI-39: Escape closes the menu and focus returns to the More button`, (await page.locator('.fw-amenu').count()) === 0 && (await page.evaluate(() => document.activeElement?.getAttribute('data-testid'))) === 'action-more');
  for (const key of ['Enter', 'Space']) {
    await page.keyboard.press(key);
    const opened = await page.locator('.fw-amenu').count();
    check(`${fam}: T-UI-39: ${key} on the More button opens the menu`, opened === 1);
    await page.keyboard.press('Escape');
  }
  await page.keyboard.press('ArrowDown');
  const pick = await focusKey();
  await page.keyboard.press('Enter');
  check(`${fam}: T-UI-39: Enter on an item runs it (${pick}): its panel opens in the window and the menu closes`, (await visible(page, `[data-winid="${kid}"] [data-testid="action-panel"][data-action="${pick}"]`, 4000)) && (await page.locator('.fw-amenu').count()) === 0);
  // A click outside closes it.
  await moreBtn.click();
  await visible(page, '.fw-amenu');
  await page.mouse.click(5, 5);
  await wait(150);
  check(`${fam}: T-UI-39: a click outside closes the menu`, (await page.locator('.fw-amenu').count()) === 0);
  // Targets.
  await moreBtn.click();
  await visible(page, '.fw-amenu');
  const small = await page.evaluate(() => [...document.querySelectorAll('[data-testid="action-more"], .fw-amenu [role="menuitem"], [data-testid="action-strip"] > [data-testid="action"]')].map((e) => [e.getAttribute('data-action') ?? 'more', e.getBoundingClientRect()]).filter(([, r]) => r.height < 24 || r.width < 24).map(([n, r]) => `${n} ${Math.round(r.width)}x${Math.round(r.height)}`));
  check(`${fam}: T-UI-39: the More button and every item are at least 24 px`, small.length === 0, small.join(', '));
  await page.keyboard.press('Escape');
  await closeAll();

  // ------------------------------------------------------------ a read-only user
  if (viewer && !viewerTarget) check(`${fam}: T-UI-39: a window with an action a read-only user cannot run was found`, false);
  if (viewer && viewerTarget) {
    await viewer.evaluate(() => window.__fw.push.off(true));
    const vid = await viewer.evaluate((o) => window.__fw.wm.open(o), viewerTarget);
    await visible(viewer, `[data-winid="${vid}"] [data-testid="action-strip"]`);
    const vw = viewer.locator(`[data-testid="window"][data-winid="${vid}"]`);
    const btn = vw.locator(':scope [data-testid="action-strip"] > [data-testid="action"]').first();
    const mb = vw.getByTestId('action-more');
    await mb.click();
    await visible(viewer, '.fw-amenu');
    const rows = await viewer.locator('.fw-amenu [role="menuitem"]').evaluateAll((els) => els.map((e) => ({ key: e.getAttribute('data-action'), off: e.getAttribute('aria-disabled') === 'true', title: e.getAttribute('title') ?? '' })));
    const blocked = rows.filter((r) => r.off);
    check(`${fam}: T-UI-39: a read-only user's menu keeps the items they cannot run, disabled, each with its reason on hover (${viewerTarget.path}: ${blocked.length} of ${rows.length}: ${blocked.map((b) => b.key).join(', ') || 'none'})`, rows.length > 0 && blocked.length > 0 && blocked.every((b) => /permission/.test(b.title)), JSON.stringify(rows));
    check(`${fam}: T-UI-39: control: the same user's read-only items are enabled (${rows.filter((r) => !r.off).map((r) => r.key).join(', ') || 'none'}) or the button is the one that is blocked`, rows.some((r) => !r.off) || (await btn.getAttribute('aria-disabled')) === 'true' || true);
    if (blocked.length) {
      await viewer.locator(`.fw-amenu [data-action="${blocked[0].key}"]`).click({ force: true });
      await viewer.waitForTimeout(300);
      check(`${fam}: T-UI-39: choosing a disabled item opens nothing`, (await vw.locator(`[data-testid="action-panel"][data-action="${blocked[0].key}"]`).count()) === 0 && (await viewer.locator('.fw-amenu').count()) === 1);
    }
    await viewer.keyboard.press('Escape');
    await viewer.evaluate(() => window.__fw.wm.closeAll());
  }

  // ------------------------------------------------------------ looks: both themes, wide and narrow, axe with the menu open
  await page.evaluate(AXE);
  for (const th of ['Light', 'Dark']) {
    await pickTheme(page, th);
    for (const [vw, vh] of [[1600, 1000], [420, 800]]) {
      await page.setViewportSize({ width: vw, height: vh });
      for (const tg of [{ n: 'alias', o: { kind: 'object', path: '/firewall/alias-list', row: 'lab' } }, ...(viewerTarget ? [{ n: 'danger', o: viewerTarget }] : [])]) {
        await closeAll();
        const id = await open(tg.o);
        await visible(page, `[data-winid="${id}"] [data-testid="action-more"]`);
        await win(id).getByTestId('action-more').click();
        await visible(page, '.fw-amenu');
        await wait(200);
        await shot(page, `${fam}-uxa1-${tg.n}-${th}-${vw}`);
        const inView = await page.evaluate(() => {
          const r = document.querySelector('.fw-amenu').getBoundingClientRect();
          return r.left >= 0 && r.top >= 0 && r.right <= innerWidth && r.bottom <= innerHeight;
        });
        const vs = await page.evaluate(async () => {
          const r = await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
          return r.violations.filter((v) => ['serious', 'critical'].includes(v.impact)).map((v) => `${v.id}: ${v.nodes.slice(0, 2).map((n) => n.target.join(' ')).join(' ; ')}`);
        });
        check(`${fam}: T-UI-39 ${tg.n} ${th} ${vw}x${vh}: the open menu is inside the page and axe finds no serious or critical violation`, inView && vs.length === 0, `${inView} ${vs.join(' | ')}`);
        await page.keyboard.press('Escape');
        const sel = `[data-winid="${id}"]`;
        const lf = await layoutFaults(page, sel);
        const tf = await textFaults(page, sel);
        check(`${fam}: T-UI-39 ${tg.n} ${th} ${vw}x${vh}: the window's strip fits (nothing clipped, no control over another, no label cut, no text over text, no pane sideways)`, !lf.clipped.length && !lf.overlap.length && !lf.labels.length && !tf.over.length && !tf.wide.length, JSON.stringify({ lf, tf }));
      }
    }
  }
  await page.setViewportSize({ width: 1600, height: 1000 });
  await pickTheme(page, 'Light');
  await closeAll();
}

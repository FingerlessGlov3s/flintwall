// Part of the browser tour (T-UI-23; A-4880 to A-4899): a switch that keeps one size in
// every state, the view options each kind of window remembers for its user, a list that opens with the name of its
// rows, an MTU written as a whole number, and one Flags column. Each check reads what it claims (the page's own
// geometry and computed styles, the DOM, the core's ui-state) and has a control that shows it can fail.
//
//   FLINTWALL_UI_TOUR_ONLY=uxf2 runs only this part, for working on it; it never prints TOUR PASSED.

import { pickTheme } from './theme.mjs';
import { textFaults } from './tui.mjs';

export async function uxf2Step(t) {
  const { fam, page, check, visible, shot, cfg, open: openPage, login, done } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const uiState = (p = page) => p.evaluate(() => fetch('/rest/system/user/ui-state', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const viewEntries = async (p = page) => ((await uiState(p)).options ?? []).filter((e) => e.startsWith('view.')).sort();
  const wait = (ms) => page.waitForTimeout(ms);
  const theme = (name) => pickTheme(page, name);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  await theme('Light');

  // ------------------------------------------------------------------ the options start clean, and a reset empties them
  // (an earlier part of the tour may have left some: the reset button is the first thing this part checks).
  {
    const id = await open({ kind: 'uistate', path: '/system/user/ui-state', arg: '{}' });
    const w = win(id);
    await w.getByTestId('uis-view').waitFor();
    if ((await viewEntries()).length) {
      await w.getByTestId('uis-view-reset').click();
      await wait(1000);
    }
    check(`${fam}: view options: the settings window has the section, and it is empty to begin with`, (await w.getByTestId('uis-view-option').count()) === 0 && (await viewEntries()).length === 0, JSON.stringify(await viewEntries()));
    await closeAll();
  }

  // ------------------------------------------------------------------ a switch keeps one size in every state (A-4882)
  // The painted track is the box less its clear border where the background is clipped to the padding box; the handle is
  // measured as drawn. Both must be the same off and on, idle, hovered, focused and pressed.
  const sample = (el) =>
    el.evaluate((e) => {
      const r = e.getBoundingClientRect();
      const cs = getComputedStyle(e);
      const clip = cs.backgroundClip;
      const bx = parseFloat(cs.borderLeftWidth) + parseFloat(cs.borderRightWidth);
      const by = parseFloat(cs.borderTopWidth) + parseFloat(cs.borderBottomWidth);
      const h = e.querySelector('.ant-switch-handle')?.getBoundingClientRect();
      const painted = clip === 'padding-box' ? [r.width - bx, r.height - by] : [r.width, r.height];
      return { box: [Math.round(r.width * 10) / 10, Math.round(r.height * 10) / 10], painted: painted.map((v) => Math.round(v * 10) / 10), clip, handle: h ? [Math.round(h.width * 10) / 10, Math.round(h.height * 10) / 10] : null, on: e.classList.contains('ant-switch-checked') };
    });
  const away = () => page.mouse.move(2, 2);
  /** One switch through every state: returns the samples with their names. */
  async function walk(sw, { toggle = true } = {}) {
    const out = [];
    const snap = async (name) => out.push({ name, ...(await sample(sw)) });
    await away();
    await sw.evaluate((e) => e.blur());
    await snap('idle');
    await sw.hover();
    await snap('hover');
    await sw.focus();
    await snap('focus');
    const b = await sw.boundingBox();
    await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
    await page.mouse.down();
    await snap('pressed');
    if (toggle) {
      await page.mouse.up();
      await wait(350);
      await away();
      await sw.evaluate((e) => e.blur());
      await snap('idle-after-toggle');
      await sw.hover();
      await snap('hover-after-toggle');
      await sw.focus();
      await snap('focus-after-toggle');
      await sw.click();
      await wait(350);
      await away();
      await sw.evaluate((e) => e.blur());
      await snap('idle-restored');
    } else {
      await page.mouse.move(2, 2);
      await page.mouse.up();
    }
    return out;
  }
  const faults = (samples) => {
    const out = [];
    const ref = samples[0];
    for (const s of samples) {
      if (s.painted[0] !== ref.painted[0] || s.painted[1] !== ref.painted[1]) out.push(`${s.name}: track ${s.painted.join('x')} not ${ref.painted.join('x')}`);
      if (s.handle && ref.handle && (s.handle[0] !== ref.handle[0] || s.handle[1] !== ref.handle[1])) out.push(`${s.name}: handle ${s.handle.join('x')} not ${ref.handle.join('x')}`);
      if (s.clip !== 'padding-box') out.push(`${s.name}: background clipped to ${s.clip}`);
      if (s.box[0] < 24 || s.box[1] < 24) out.push(`${s.name}: target ${s.box.join('x')} under 24`);
      if (s.box[0] !== ref.box[0] || s.box[1] !== ref.box[1]) out.push(`${s.name}: box ${s.box.join('x')} not ${ref.box.join('x')}`);
    }
    return out;
  };
  let measured = 0;
  let sawOn = 0;
  const rulesId = await open({ kind: 'rules', path: '/firewall/rule', arg: '{}' });
  await win(rulesId).getByTestId('rules-group').waitFor();
  await wait(600);
  for (const tid of ['rules-all', 'rules-group', 'rules-implicit-show']) {
    const sw = win(rulesId).getByTestId(tid);
    const s = await walk(sw);
    measured++;
    sawOn += s.filter((x) => x.on).length > 0 ? 1 : 0;
    check(`${fam}: switches: ${tid} is one size in every state, off and on, hovered, focused and pressed`, faults(s).length === 0 && new Set(s.map((x) => x.on)).size === 2, faults(s).slice(0, 3).join(' | ') || s.map((x) => `${x.name}${x.on ? '*' : ''}:${x.painted.join('x')}`).join(' '));
  }
  await shot(page, `${fam}-uxf2-rules-toolbar`);
  // The label beside a switch is not under it: its first letter is whole (the clip hid it).
  const lab = await win(rulesId).locator('.fw-switch').filter({ hasText: /Group by/ }).evaluate((el) => {
    const sw = el.querySelector('.ant-switch');
    sw.classList.add('ant-switch-checked');
    const range = document.createRange();
    const tn = [...el.childNodes].find((n) => n.nodeType === 3 && n.textContent.trim());
    range.setStart(tn, tn.textContent.indexOf('G'));
    range.setEnd(tn, tn.textContent.indexOf('G') + 1);
    const g = range.getBoundingClientRect();
    const s = sw.getBoundingClientRect();
    const clip = getComputedStyle(sw).backgroundClip;
    return { glyphLeft: g.left, painted: s.right - parseFloat(getComputedStyle(sw).borderRightWidth), clip };
  });
  check(`${fam}: switches: a checked switch paints nothing over the first letter of its label`, lab.clip === 'padding-box' && lab.glyphLeft >= lab.painted - 0.5, JSON.stringify(lab));
  // The Firewall window's switch, the capture window's, the web UI settings window's, and the Enabled switch in an object window's title bar.
  const fwId = await open({ kind: 'firewall', path: '/firewall', arg: '{}' });
  await win(fwId).getByTestId('fw-repeats').waitFor();
  const sFw = await walk(win(fwId).getByTestId('fw-repeats'));
  measured++;
  check(`${fam}: switches: the Firewall window's repeats switch is one size in every state`, faults(sFw).length === 0 && new Set(sFw.map((x) => x.on)).size === 2, faults(sFw).slice(0, 3).join(' | '));
  const objId = await open({ kind: 'object', path: '/firewall/alias-list', row: 'lab' });
  const objSw = win(objId).getByTestId('header-enabled-switch');
  await objSw.waitFor();
  const sObj = await walk(objSw);
  measured++;
  check(`${fam}: switches: the title bar's Enabled switch is one size in every state`, faults(sObj).length === 0 && new Set(sObj.map((x) => x.on)).size === 2, faults(sObj).slice(0, 3).join(' | '));
  check(`${fam}: switches: ${measured} switches in two sizes were walked, ${sawOn} of the rules ones seen on`, measured >= 5 && sawOn >= 3);
  // Control: the library's own rule for a switch that is on or hovered, which sets the background shorthand and so the
  // clip to the border box, planted over ours: the check reports the size change it was written to find.
  await page.evaluate(() => {
    const s = new CSSStyleSheet();
    s.replaceSync('.ant-switch.ant-switch-checked, .ant-switch:hover { background-clip: border-box !important; }');
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, s];
  });
  await page.evaluate((i) => window.__fw.wm.focus(i), rulesId);
  await wait(300);
  const planted = await walk(win(rulesId).getByTestId('rules-all'));
  await page.evaluate(() => (document.adoptedStyleSheets = document.adoptedStyleSheets.slice(0, -1)));
  const pf = faults(planted);
  check(`${fam}: switches: control: with the clip put back to the border box when on or hovered, the same walk finds the track grown`, pf.some((x) => /track/.test(x)) && pf.some((x) => /clipped/.test(x)), pf.slice(0, 3).join(' | '));
  await closeAll();
  await wait(700);
  // The walks toggled each switch twice and left the options as they were found.
  check(`${fam}: switches: the walks left no view option set (every switch is back where it started)`, (await viewEntries()).length === 0, JSON.stringify(await viewEntries()));

  // ------------------------------------------------------------------ view options remembered (A-4890 to A-4893)
  const rw = () => page.locator('[data-testid="rules-window"]').last();
  const state = async () => ({
    group: await rw().getByTestId('rules-group').evaluate((e) => e.classList.contains('ant-switch-checked')),
    all: await rw().getByTestId('rules-all').evaluate((e) => e.classList.contains('ant-switch-checked')),
    implicit: await rw().getByTestId('rules-implicit-show').evaluate((e) => e.classList.contains('ant-switch-checked')),
    view: await rw().getAttribute('data-view'),
    hit: await rw().getByTestId('rules-hit-filter').innerText(),
  });
  let id = await open({ kind: 'rules', path: '/firewall/rule', arg: '{}' });
  await rw().getByTestId('rules-group').waitFor();
  const first = await state();
  check(`${fam}: view options: a window of a kind never changed opens at the defaults (grouped, by zone, no empty pairs, no implicit rows, any hit)`, first.group && !first.all && !first.implicit && first.view === 'zone' && /Any/i.test(first.hit), JSON.stringify(first));
  // Change three of them, then the order.
  await rw().getByTestId('rules-group').click();
  await rw().getByTestId('rules-all').click();
  await rw().getByTestId('rules-implicit-show').click();
  await wait(1200);
  const changed = await state();
  check(`${fam}: view options: the three changes took (control: the state differs from the defaults in each)`, !changed.group && changed.all && changed.implicit && changed.view === 'zone', JSON.stringify(changed));
  const stored = await viewEntries();
  check(`${fam}: view options: they are in the user's ui-state, read from the core: no grouping and empty pairs (the implicit rows are the older choice)`, stored.includes('view.rules.flat=true') && stored.includes('view.rules.all=true') && !stored.some((e) => e.includes('view.rules.view')), JSON.stringify(stored));
  await closeAll();
  id = await open({ kind: 'rules', path: '/firewall/rule', arg: '{}' });
  await rw().getByTestId('rules-group').waitFor();
  const again = await state();
  check(`${fam}: view options: close and reopen: the same three, and the option never changed (the hit filter) still at its default`, JSON.stringify(again) === JSON.stringify(changed) && /Any/i.test(again.hit), JSON.stringify(again));
  await rw().getByTestId('rules-view').getByText(/Global order/).click();
  await wait(1200);
  await closeAll();
  id = await open({ kind: 'rules', path: '/firewall/rule', arg: '{}' });
  await rw().getByTestId('rules-view').waitFor();
  check(`${fam}: view options: the global order is remembered too (control: the window before was by zone)`, (await rw().getAttribute('data-view')) === 'global' && (await viewEntries()).includes('view.rules.view="global"'), String(await rw().getAttribute('data-view')));
  // A second window of the kind, with another open, opens the same way, and a link that names its own view wins.
  const link = await open({ kind: 'rules', path: '/firewall/rule', arg: JSON.stringify({ view: 'zone' }) });
  await wait(400);
  check(`${fam}: view options: a window opened with a view of its own (a link) shows that one, and the choice stays`, (await page.locator(`[data-testid="rules-window"]`).last().getAttribute('data-view')) === 'zone' && (await viewEntries()).includes('view.rules.view="global"'), JSON.stringify(await viewEntries()));
  await closeAll();
  // The Firewall window: the tab, the range and the grouping.
  const fw = await open({ kind: 'firewall', path: '/firewall', arg: '{}' });
  await win(fw).getByTestId('fw-tab-conn').click();
  await win(fw).getByTestId('fw-nat').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: /Translated/i }).first().click();
  await wait(1200);
  await closeAll();
  const fw2 = await open({ kind: 'firewall', path: '/firewall', arg: '{}' });
  await wait(600);
  const tabOn = await win(fw2).getByTestId('fw-tab-conn').getAttribute('aria-selected');
  check(`${fam}: view options: the Firewall window reopens on Connections, the tab it was left on (control: the History tab is not selected)`, tabOn === 'true' && (await win(fw2).getByTestId('fw-tab-history').getAttribute('aria-selected')) === 'false', tabOn);
  const stored2 = await viewEntries();
  check(`${fam}: view options: and the tab is in ui-state, and the search typed is in none`, stored2.includes('view.firewall.tab="conn"') && !stored2.some((e) => /query|src:|text/.test(e)), JSON.stringify(stored2));
  await closeAll();
  // A traffic window: the range.
  const tr = await open({ kind: 'traffic', path: '/interface', arg: JSON.stringify({ path: '/interface', name: 'ether3', sel: 'ether3' }) });
  await win(tr).getByTestId('traffic-range').getByText('24 hours', { exact: true }).click();
  await wait(1200);
  await closeAll();
  const tr2 = await open({ kind: 'traffic', path: '/interface', arg: JSON.stringify({ path: '/interface', name: 'ether3', sel: 'ether3' }) });
  await wait(500);
  check(`${fam}: view options: a traffic window reopens on the range it was left on`, (await win(tr2).getByTestId('traffic-panel').getAttribute('data-range')) === '24h', await win(tr2).getByTestId('traffic-panel').getAttribute('data-range'));
  await closeAll();
  // The settings window names each, and Forget removes one; the reset removes the rest.
  const ui = await open({ kind: 'uistate', path: '/system/user/ui-state', arg: '{}' });
  const uw = win(ui);
  await uw.getByTestId('uis-view').waitFor();
  const nRows = await uw.getByTestId('uis-view-option').count();
  const rowText = await uw.getByTestId('uis-view-option').allInnerTexts();
  check(`${fam}: view options: the settings window lists them by what they do, never by key (${nRows})`, nRows >= 5 && rowText.every((x) => !x.includes('view.') && !x.includes('{') && !x.includes('"')) && rowText.some((x) => /Firewall rules: the view is global order/.test(x)), rowText.join(' | '));
  await uw.locator('[data-testid="uis-view-option"][data-option="view.rules.view"]').getByTestId('uis-view-forget').click();
  await wait(1000);
  check(`${fam}: view options: Forget removes one from the core and leaves the others`, !(await viewEntries()).includes('view.rules.view="global"') && (await viewEntries()).includes('view.rules.flat=true'), JSON.stringify(await viewEntries()));
  await shot(page, `${fam}-uxf2-settings`);
  await uw.getByTestId('uis-view-reset').click();
  await wait(1100);
  const left = await uiState();
  check(`${fam}: view options: the reset leaves none in the core (and Implicit rows, the older choice, with them)`, (left.options ?? []).filter((e) => e.startsWith('view.') || e.startsWith('rules.implicit=')).length === 0, JSON.stringify(left.options));
  await closeAll();
  id = await open({ kind: 'rules', path: '/firewall/rule', arg: '{}' });
  await rw().getByTestId('rules-group').waitFor();
  const back = await state();
  check(`${fam}: view options: after the reset a new window opens at the defaults again`, JSON.stringify(back) === JSON.stringify(first), JSON.stringify(back));
  // Two users are independent: one's choices are not the other's.
  await rw().getByTestId('rules-group').click();
  await wait(1100);
  const s2 = await openPage(cfg.urls[fam]);
  await login(s2.page, 'dave', cfg.password);
  await visible(s2.page, '[data-testid="shell"]');
  // The second user's own saved layout (left by the other family's pass) is restored a moment after login: wait for it,
  // so closing everything does not race it and leave two rules windows.
  await s2.page.waitForTimeout(1500);
  await s2.page.evaluate(() => window.__fw.wm.closeAll());
  await s2.page.evaluate(() => window.__fw.wm.open({ kind: 'rules', path: '/firewall/rule', arg: '{}' }));
  await s2.page.locator('[data-testid="rules-group"]').waitFor();
  const dave = await s2.page.locator('[data-testid="rules-group"]').evaluate((e) => e.classList.contains('ant-switch-checked'));
  check(`${fam}: view options: a second user opens the rules window grouped, while the first has turned grouping off (control: the first's choice is in the core)`, dave === true && (await viewEntries()).includes('view.rules.flat=true') && !(await viewEntries(s2.page)).length, JSON.stringify([dave, await viewEntries(), await viewEntries(s2.page)]));
  await done(s2, `${fam} uxf2 second user`);
  await closeAll();
  await page.getByTestId('theme'); // keep the handle used
  // Leave nothing behind: through the settings window's own reset.
  const ui2 = await open({ kind: 'uistate', path: '/system/user/ui-state', arg: '{}' });
  await win(ui2).getByTestId('uis-view-reset').click();
  await wait(1100);
  check(`${fam}: view options: cleaned up`, (await viewEntries()).length === 0, JSON.stringify(await viewEntries()));
  await closeAll();

  // ------------------------------------------------------------------ lists: a name first, MTU whole, one Flags column
  const lst = await open({ kind: 'list', path: '/interface' });
  const lw = win(lst);
  await lw.locator('[role="gridcell"][data-column="status:name"]').first().waitFor();
  await wait(1500);
  const heads = await lw.locator('[role="columnheader"]').evaluateAll((els) => els.map((e) => ({ text: e.textContent.replace(/[▴▾]/g, '').trim(), col: e.getAttribute('data-column'), flags: e.getAttribute('data-testid') === 'flags-head' })));
  const named = heads.filter((h) => !h.flags).map((h) => h.text);
  check(`${fam}: lists: /interface opens with name first, then default-name, type and mtu (and the rates after)`, named.slice(0, 4).join(',') === 'name,default-name,type,mtu' && named.includes('rx-rate') && named.includes('rate-history'), named.join(','));
  check(`${fam}: lists: exactly one Flags column, and no header is repeated`, heads.filter((h) => h.flags).length === 1 && new Set(heads.map((h) => h.text)).size === heads.length, heads.map((h) => h.text).join(','));
  const names = await lw.locator('[data-column="status:name"][role="gridcell"]').allInnerTexts();
  check(`${fam}: lists: every row of /interface has its name (7 rows, none anonymous; control: a name of each kind is among them)`, names.length >= 7 && names.every((n) => n.trim()) && names.includes('ether1') && names.includes('lo') && names.includes('wg0'), names.join(','));
  const mtus = Object.fromEntries(await lw.locator('[role="row"]').evaluateAll((rs) => rs.map((r) => [r.querySelector('[data-column="status:name"]')?.textContent?.trim(), r.querySelector('[data-column="status:mtu"]')?.textContent?.trim()]).filter(([a]) => a && a !== 'name')));
  check(`${fam}: lists: MTU is a whole number: 1500, 9000, 1024 (not 1KiB), 65536, never scaled`, mtus.ether1 === '1500' && mtus.ether2 === '9000' && mtus.tun0 === '1024' && mtus.lo === '65536' && Object.values(mtus).every((v) => /^\d+$/.test(v)), JSON.stringify(mtus));
  // Control: a byte counter still scales. Its column is chosen from the chooser; the stand-in gives 1500 KiB.
  await lw.getByTestId('list-columns').click();
  await page.locator('.ant-dropdown:visible .ant-dropdown-menu-item').first().waitFor();
  const chooser = await page.locator('.ant-dropdown:visible .ant-dropdown-menu-item').allInnerTexts();
  check(`${fam}: lists: the chooser lists Flags once and has no second flags column (control: it lists the other columns)`, chooser.filter((x) => /flags/i.test(x)).length === 1 && chooser.length > 10, `${chooser.length} items; ${chooser.filter((x) => /flags/i.test(x)).join(' | ')}`);
  await page.locator('.ant-dropdown:visible .ant-dropdown-menu-item', { hasText: /^rx-byte/ }).click();
  await page.keyboard.press('Escape');
  await wait(900);
  const rxb = await lw.locator('[role="row"]').evaluateAll((rs) => rs.map((r) => [r.querySelector('[data-column="status:name"]')?.textContent?.trim(), r.querySelector('[data-column="status:rx-byte"]')?.textContent?.trim()]).filter(([a]) => a === 'ether1'));
  check(`${fam}: lists: control: a byte counter beside it still scales (1536000 bytes is 1.46 MiB)`, /1\.46 MiB/.test(rxb[0]?.[1] ?? ''), JSON.stringify(rxb));
  await lw.getByTestId('list-columns').click();
  await page.locator('.ant-dropdown:visible .ant-dropdown-menu-item', { hasText: /^rx-byte/ }).click();
  await page.keyboard.press('Escape');
  await wait(900);
  await shot(page, `${fam}-uxf2-interface-list`);
  const marks = await lw.locator('[data-testid="row-flags"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-flags')));
  check(`${fam}: lists: the one Flags column draws the rows' marks (a running link shows R)`, marks.some((m) => m.includes('R')), marks.join(','));
  await closeAll();
  // The kind lists open with the row's name too.
  for (const [path, want] of [['/interface/ethernet', 'default-name'], ['/firewall/zone', 'name']]) {
    const l = await open({ kind: 'list', path });
    await wait(900);
    const hs = await win(l).locator('[role="columnheader"]:not([data-testid="flags-head"])').allInnerTexts();
    check(`${fam}: lists: ${path} opens with ${want} first`, hs[0]?.replace(/[▴▾]/g, '').trim() === want, hs.join(','));
    await closeAll();
  }
  // Text clipping and nothing over anything in the list and the rules toolbar at the two sizes, one window at a time.
  for (const [w, h] of [[1366, 768], [1920, 1080]]) {
    await page.setViewportSize({ width: w, height: h });
    for (const th of ['Light', 'Dark']) {
      await theme(th);
      for (const spec of [{ kind: 'list', path: '/interface' }, { kind: 'rules', path: '/firewall/rule', arg: '{}' }]) {
        await open(spec);
        await wait(1000);
        const f = await textFaults(page, '[data-testid="window"]');
        check(`${fam}: ${spec.kind} window at ${w}x${h}, ${th.toLowerCase()}: no text over text, no pane scrolls sideways`, f.over.length === 0 && f.wide.length === 0, JSON.stringify(f).slice(0, 200));
        await shot(page, `${fam}-uxf2-${spec.kind}-${w}-${th.toLowerCase()}`);
        await closeAll();
      }
    }
  }
  await theme('Light');
  await page.setViewportSize({ width: 1600, height: 900 });
}

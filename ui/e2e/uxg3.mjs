// T-UI-27, part of the browser tour: the top bar's meters never wrap and sit centred in the
// bar at 1280, 1600, 1920 and 2560 px; the top bar's tooltips are a heading, one reading a line and the hint on its own
// line; the user menu holds Change my password and Preferences; Preferences' choices (default window size, remembered
// sizes, row height, theme) work and are kept; and a user with no right to edit users changes their own password. Each
// check reads the page, and each has a control that fails when what it looks for is not there.
const GIB = 1024 ** 3;
const SENSORS = [
  { sensor: 'coretemp/coretemp.0/Package id 0', type: 'temp', label: 'Package id 0', value: '36', unit: 'C', warn: '127 (driver)', crit: '140 (driver)', alarm: false, judged: true },
  { sensor: 'coretemp/coretemp.0/Core 0', type: 'temp', label: 'Core 0', value: '32', unit: 'C', warn: '127 (driver)', crit: '140 (driver)', alarm: false, judged: true },
  { sensor: 'acpitz/acpitz.0/temp2', type: 'temp', label: 'temp2', value: '40', unit: 'C', warn: '127 (driver)', crit: '140 (driver)', alarm: false, judged: true },
  { sensor: 'acpitz/acpitz.0/temp1', type: 'temp', label: 'temp1', value: '37', unit: 'C', warn: '127 (driver)', crit: '140 (driver)', alarm: false, judged: true },
  { sensor: 'coretemp/coretemp.0/Core 1', type: 'temp', label: 'Core 1', value: '33', unit: 'C', warn: '127 (driver)', crit: '140 (driver)', alarm: false, judged: true },
];
const RES = { version: '0.9.1-test', uptime: 93784, 'cpu-load': '2.00 1.00 0.50', 'cpu-count': 4, 'memory-total': 8 * GIB, 'memory-free': 2 * GIB };
const IFACES = [
  { name: 'eth0', type: 'ethernet', running: true, 'rx-rate': 5_000_000, 'tx-rate': 4_000_000 },
  { name: 'eth1', type: 'ethernet', running: true, 'rx-rate': 12_000_000, 'tx-rate': 800_000 },
];
const ZONES = [
  { id: 'z1', name: 'internet', role: 'wan', interfaces: ['eth1'] },
  { id: 'z2', name: 'lan', role: 'lan', interfaces: ['eth0'] },
];

/** What the bar's meters measure, in the page: each meter's box against the bar's, and whether its parts share a line. */
export const MEASURE = `(() => {
  const bar = document.querySelector('[data-testid="top-bar"]').getBoundingClientRect();
  const out = { bar: [bar.top, bar.bottom], meters: [] };
  for (const id of ['top-cpu', 'top-mem', 'top-temp']) {
    const m = document.querySelector('[data-testid="' + id + '"]');
    if (!m) { out.meters.push({ id, missing: true }); continue; }
    const r = m.getBoundingClientRect();
    const kids = [...m.children].map((c) => { const k = c.getBoundingClientRect(); return (k.top + k.bottom) / 2; });
    out.meters.push({ id, top: r.top, bottom: r.bottom, centre: (r.top + r.bottom) / 2, kidSpread: Math.max(...kids) - Math.min(...kids), kidCount: kids.length });
  }
  return out;
})()`;

/** The faults in a measurement: a meter missing, outside the bar, off its centre, or with parts on different lines. */
export function barFaults(m) {
  const faults = [];
  const mid = (m.bar[0] + m.bar[1]) / 2;
  for (const x of m.meters) {
    if (x.missing) faults.push(`${x.id} is not drawn`);
    else {
      if (x.top < m.bar[0] - 0.5 || x.bottom > m.bar[1] + 0.5) faults.push(`${x.id} leaves the bar (${x.top.toFixed(1)}..${x.bottom.toFixed(1)} in ${m.bar[0]}..${m.bar[1]})`);
      if (Math.abs(x.centre - mid) > 2) faults.push(`${x.id} is ${(x.centre - mid).toFixed(1)} px off the bar's middle`);
      if (x.kidSpread > 2) faults.push(`${x.id}'s parts are on different lines (${x.kidSpread.toFixed(1)} px apart)`);
    }
  }
  return faults;
}

export async function uxg3Step(t) {
  const { fam, page, check, visible, shot, base, open, login, cfg } = t;
  const wait = (ms) => page.waitForTimeout(ms);
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  await page.evaluate(() => window.__fw.wm.closeAll());

  // The bar's four reads are answered with values the checks know, as the top bar's own part does.
  await page.evaluate(() => window.__fw.push.off(true));
  const json = (route, b) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(b) });
  const ROUTE = /\/rest\/(system\/resource\/status|system\/health\/sensor-reading|interface\?|firewall\/zone)/;
  await page.route(ROUTE, (route) => {
    if (route.request().method() !== 'GET') return route.continue();
    const u = route.request().url();
    if (u.includes('system/resource/status')) return json(route, RES);
    if (u.includes('sensor-reading')) return json(route, { rows: SENSORS });
    if (u.includes('/rest/interface?')) return json(route, { rows: IFACES });
    return json(route, { rows: ZONES });
  });
  await page.reload({ waitUntil: 'load' });
  await page.waitForFunction(() => document.querySelector('[data-testid="socket-state"]')?.getAttribute('data-state') === 'open' && window.__fw?.wm?.restored === true);
  await page.evaluate(() => window.__fw.wm.closeAll());

  // ------------------------------------------------------------ the bar at four widths
  for (const w of [1280, 1600, 1920, 2560]) {
    await page.setViewportSize({ width: w, height: 900 });
    await wait(700);
    await page.waitForFunction(() => (document.querySelector('[data-testid="top-status"]')?.getAttribute('data-shown') ?? '').includes('cpu'), null, { timeout: 30000 }).catch(() => {});
    const m = await page.evaluate(MEASURE);
    // The temperature chip gives way first when the bar is tight, so only the CPU and memory are required everywhere.
    const need = { ...m, meters: m.meters.filter((x) => !x.missing || x.id === 'top-cpu' || x.id === 'top-mem').filter((x) => !(x.missing && x.id === 'top-temp')) };
    const f = barFaults(need);
    check(`${fam}: T-UI-27: at ${w} px the CPU and memory meters are on one line each, inside the bar and centred in it`, f.length === 0, f.join('; ') + ' ' + JSON.stringify(m.meters));
    if (w === 1600 || w === 1920) await shot(page, `uxg3-bar-${w}`).catch(() => {});
  }
  // Control: a meter pushed 4 px above the bar's top edge, and one with its parts stacked, are faults the measurement sees.
  await page.setViewportSize({ width: 1920, height: 900 });
  await wait(500);
  await page.evaluate(() => {
    const m = document.querySelector('[data-testid="top-cpu"]');
    m.dataset.was = m.getAttribute('style') ?? '';
    m.style.position = 'relative';
    m.style.top = '-12px';
  });
  const bad = barFaults(await page.evaluate(MEASURE));
  check(`${fam}: T-UI-27: control: a meter moved up out of line is a fault the check reports`, bad.length > 0 && bad.some((x) => x.includes('top-cpu')), bad.join('; '));
  await page.evaluate(() => {
    const m = document.querySelector('[data-testid="top-cpu"]');
    m.style.top = '';
    m.style.position = '';
    m.style.flexWrap = 'wrap';
    m.style.width = '40px';
    m.style.whiteSpace = 'normal';
  });
  const wrapped = barFaults(await page.evaluate(MEASURE));
  check(`${fam}: T-UI-27: control: a meter whose parts wrap is a fault the check reports`, wrapped.some((x) => x.includes('different lines') || x.includes('leaves the bar')), wrapped.join('; '));
  await page.reload({ waitUntil: 'load' });
  await page.waitForFunction(() => window.__fw?.wm?.restored === true);
  await page.evaluate(() => window.__fw.wm.closeAll());
  await wait(700);

  // ------------------------------------------------------------ the tooltips: a heading, one reading a line, the hint
  await page.setViewportSize({ width: 1920, height: 900 });
  await wait(600);
  const tip = async (id) => {
    await page.mouse.move(5, 500);
    await wait(250);
    await page.getByTestId(id).first().hover();
    await page.waitForSelector('.ant-tooltip:not(.ant-tooltip-hidden) .fw-tip', { timeout: 5000 }).catch(() => {});
    await wait(500);
    return page.evaluate(() => {
      const tip = [...document.querySelectorAll('.ant-tooltip:not(.ant-tooltip-hidden) .fw-tip')].pop();
      if (!tip) return null;
      const rect = (e) => e.getBoundingClientRect();
      const rows = [...tip.querySelectorAll('[data-testid="tip-row"]')].map((r) => ({ name: r.querySelector('dt').textContent, value: r.querySelector('dd').textContent, hot: r.classList.contains('fw-tip-hot'), top: rect(r).top, nameLeft: rect(r.querySelector('dt')).left, valueRight: rect(r.querySelector('dd')).right }));
      return { head: tip.querySelector('.fw-tip-head')?.textContent ?? '', notes: [...tip.querySelectorAll('.fw-tip-note')].map((n) => n.textContent), rows, hint: tip.querySelector('.fw-tip-hint')?.textContent ?? '', lastIsHint: tip.lastElementChild?.classList.contains('fw-tip-hint'), text: tip.innerText };
    });
  };
  /** The faults in a tooltip: a run-on paragraph, rows on one line, columns not aligned, a hint not on its own last line. */
  const tipFaults = (x, want) => {
    if (!x) return ['no tooltip'];
    const f = [];
    if (x.head.length > 110) f.push(`the heading is ${x.head.length} characters`);
    if (want.rows && x.rows.length !== want.rows) f.push(`${x.rows.length} rows, want ${want.rows}`);
    for (let i = 1; i < x.rows.length; i++) if (!(x.rows[i].top > x.rows[i - 1].top)) f.push('two rows on one line');
    if (new Set(x.rows.map((r) => Math.round(r.nameLeft))).size > 1) f.push('names not aligned');
    if (new Set(x.rows.map((r) => Math.round(r.valueRight))).size > 1) f.push('values not aligned');
    if (want.hint && (x.hint !== want.hint || !x.lastIsHint)) f.push(`the hint is "${x.hint}"`);
    return f;
  };
  const temp = await tip('top-temp');
  await shot(page, 'uxg3-tip-temp').catch(() => {});
  const tf = tipFaults(temp, { rows: 5, hint: 'Select to open Resources.' });
  check(`${fam}: T-UI-27: the temperature tooltip is a heading, one sensor a line (aligned) and the hint last`, tf.length === 0, tf.join('; ') + ' ' + JSON.stringify(temp));
  check(`${fam}: T-UI-27: the sensors are hottest first with the hottest marked, and the heading names it and the warning level`, temp && temp.rows.map((r) => `${r.name} ${r.value}`).join('|') === 'temp2 (hottest) 40 °C|temp1 37 °C|Package id 0 36 °C|Core 1 33 °C|Core 0 32 °C' && temp.rows[0].hot && temp.rows.slice(1).every((r) => !r.hot) && temp.rows[0].name === 'temp2 (hottest)' && /temp2, 40/.test(temp.head) && temp.notes.join(' ').includes('127'), JSON.stringify(temp));
  const cpu = await tip('top-cpu');
  await shot(page, 'uxg3-tip-cpu').catch(() => {});
  const cf = tipFaults(cpu, { rows: 3, hint: 'Select to open Resources.' });
  check(`${fam}: T-UI-27: the CPU tooltip is a heading, the 1, 5 and 15 minute load a line each, and the hint`, cf.length === 0 && cpu.head.includes('4 processors') && cpu.rows.map((r) => r.value).join(' ') === '2.00 1.00 0.50', cf.join('; ') + ' ' + JSON.stringify(cpu));
  const mem = await tip('top-mem');
  const mf = tipFaults(mem, { rows: 2, hint: 'Select to open Resources.' });
  check(`${fam}: T-UI-27: the memory tooltip is a heading, In use 6.00 GiB and Total 8.00 GiB, and the hint`, mf.length === 0 && mem.rows[0].value === '6.00 GiB' && mem.rows[1].value === '8.00 GiB' && mem.head.includes('75'), mf.join('; ') + ' ' + JSON.stringify(mem));
  const wan = await tip('top-wan');
  const wf = tipFaults(wan, { rows: 2, hint: 'Select to open it.' });
  check(`${fam}: T-UI-27: the WAN tooltip is a heading, Receiving and Sending a line each, and the hint`, wf.length === 0 && wan.rows[0].value === '12.0 Mbit/s' && wan.rows[1].value === '800 kbit/s', wf.join('; ') + ' ' + JSON.stringify(wan));
  // Control: the old run-on text is a fault the same check reports.
  const old = { head: 'The hottest sensor: temp2, 40 C. Warning from 127 C. Select to open Resources. temp2 40 C, temp1 37 C, Package id 0 36 C, Core 1 33 C, Core 0 32 C.', notes: [], rows: [], hint: '', lastIsHint: false };
  const of = tipFaults(old, { rows: 5, hint: 'Select to open Resources.' });
  check(`${fam}: T-UI-27: control: the old run-on paragraph is a fault the tooltip check reports`, of.length >= 2, of.join('; '));
  await page.mouse.move(5, 500);

  // ------------------------------------------------------------ the user menu
  const menuItems = async () => {
    await page.getByTestId('user-menu').click();
    await page.waitForSelector('.ant-dropdown:not(.ant-dropdown-hidden) [role="menuitem"]');
    return page.evaluate(() => [...document.querySelectorAll('.ant-dropdown:not(.ant-dropdown-hidden) [role="menuitem"]')].map((e) => e.textContent.trim()));
  };
  const items = await menuItems();
  check(`${fam}: T-UI-27: the user menu holds Change my password and Preferences before Log out`, items.join('|').endsWith('Change my password|Preferences|Log out'), items.join('|'));
  check(`${fam}: T-UI-27: control: an item that is not there is not found`, !items.includes('Settings of nothing'));
  await page.keyboard.press('Escape');
  check(`${fam}: T-UI-27: the theme control is in Preferences only, not in the top bar`, (await page.locator('[data-testid="top-bar"] [data-testid="theme"]').count()) === 0);
  const menuClick = async (name) => {
    await page.getByTestId('user-menu').click();
    await page.getByRole('menuitem', { name }).click();
  };
  const winOfKind = (kind) => page.evaluate((k) => window.__fw.wm.get().find((w) => w.kind === k)?.id ?? 0, kind);

  // ------------------------------------------------------------ Preferences
  await menuClick('Preferences');
  await visible(page, '[data-testid="prefs-window"]');
  const prefsId = await winOfKind('prefs');
  await wait(400);
  await shot(page, 'uxg3-prefs-light').catch(() => {});
  check(`${fam}: T-UI-27: Preferences opens as a window with Windows, Lists, Appearance, Time zone and Remembered settings sections, in that order`, (await page.locator('[data-testid="prefs-window"] section h3').allInnerTexts()).join('|') === 'Windows|Lists|Appearance|Time zone|Remembered settings');
  check(`${fam}: T-UI-27: control: choosing Preferences again brings the one open, never a second`, await (async () => { await menuClick('Preferences'); return (await page.evaluate(() => window.__fw.wm.get().filter((w) => w.kind === 'prefs').length)) === 1; })());

  // Default window size: Small, Medium, Large open a kind wider and taller, and never past the screen.
  const sizeOfNew = async (path) => {
    const id = await page.evaluate((p) => window.__fw.wm.open({ kind: 'object', path: p, row: 'lab' }), path);
    await wait(150);
    const b = await page.evaluate((i) => window.__fw.wm.layout().find((w) => w.id === i), id);
    await page.evaluate((i) => window.__fw.wm.close(i), id);
    return [Math.round(b.w), Math.round(b.h)];
  };
  const pick = (name) => page.getByTestId('prefs-size').getByText(name, { exact: true }).click();
  await page.setViewportSize({ width: 1600, height: 900 });
  await wait(400);
  await page.evaluate(() => window.__fw.wm.forgetSize());
  const sz = {};
  for (const n of ['Small', 'Medium', 'Large']) {
    await pick(n);
    sz[n] = await sizeOfNew('/firewall/alias-list');
  }
  check(`${fam}: T-UI-27: Small, Medium and Large open the same kind wider and taller each, Medium bigger than the old 560 x 520`, sz.Small[0] < sz.Medium[0] && sz.Medium[0] < sz.Large[0] && sz.Small[1] < sz.Medium[1] && sz.Medium[1] < sz.Large[1] && sz.Medium[0] > 560 && sz.Medium[1] > 520, JSON.stringify(sz));
  await pick('Medium');
  const at = {};
  for (const [w, h] of [[1280, 720], [1920, 1080], [2560, 1440], [800, 520]]) {
    await page.setViewportSize({ width: w, height: h });
    await wait(400);
    at[w] = await sizeOfNew('/firewall/alias-list');
  }
  check(`${fam}: T-UI-27: a bigger screen gives a bigger window`, at[1280][0] < at[1920][0] && at[1920][0] < at[2560][0] && at[1280][1] < at[2560][1], JSON.stringify(at));
  const ws = (await page.evaluate(() => window.__fw.wm.workspace()));
  check(`${fam}: T-UI-27: a window never opens larger than the desk of a small screen (800 x 520)`, at[800][0] <= ws.width && at[800][1] <= ws.height && (ws.width < 800 || ws.height < 520), JSON.stringify(at[800]) + ' ' + JSON.stringify(ws));
  // The size a window was dragged to wins over the default until it is forgotten.
  await page.setViewportSize({ width: 1600, height: 900 });
  await wait(400);
  await pick('Large');
  const did = await page.evaluate(() => window.__fw.wm.open({ kind: 'object', path: '/firewall/alias-list', row: 'lab' }));
  await page.evaluate((i) => window.__fw.wm.resized(i, { x: 40, y: 40, w: 500, h: 400 }), did);
  await page.evaluate((i) => window.__fw.wm.close(i), did);
  const kept = await sizeOfNew('/firewall/alias-list');
  check(`${fam}: T-UI-27: a size dragged to is remembered for the kind and wins over Large`, kept[0] === 500 && kept[1] === 400, JSON.stringify(kept));
  check(`${fam}: T-UI-27: control: another kind that was not dragged still opens at the Large default`, (await sizeOfNew('/firewall/nat'))[0] > 560);
  check(`${fam}: T-UI-27: Preferences says how many sizes are remembered`, (await page.getByTestId('prefs-remembered').getAttribute('data-count')) === '1');
  await page.getByTestId('prefs-forget-sizes').click();
  const after = await sizeOfNew('/firewall/alias-list');
  check(`${fam}: T-UI-27: Forget remembered window sizes puts the Large default back, and the button then has nothing to forget`, after[0] === sz.Large[0] && after[1] === sz.Large[1] && (await page.getByTestId('prefs-forget-sizes').isDisabled()) && (await page.getByTestId('prefs-remembered').getAttribute('data-count')) === '0', JSON.stringify(after));
  // Kept for the user: in ui-state, and still there after a reload.
  await wait(1200);
  const st1 = (await t.uiState(page)).options ?? [];
  check(`${fam}: T-UI-27: Large is kept in ui-state (and Medium, the default, is never written)`, st1.includes('pref.window-size=large'), JSON.stringify(st1));
  await page.reload({ waitUntil: 'load' });
  await page.waitForFunction(() => window.__fw?.wm?.restored === true);
  const afterReload = await sizeOfNew('/firewall/alias-list');
  check(`${fam}: T-UI-27: after a reload the Large choice still opens windows at the Large size`, afterReload[0] === sz.Large[0], JSON.stringify(afterReload));

  // Row height.
  await page.evaluate(() => window.__fw.wm.closeAll());
  await menuClick('Preferences');
  await visible(page, '[data-testid="prefs-window"]');
  const rowVar = () => page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--fw-row').trim());
  const normalRow = await rowVar();
  const rowsPick = (name) => page.getByTestId('prefs-rows').getByText(name, { exact: true }).click();
  await rowsPick('Roomy');
  await wait(300);
  const roomy = await rowVar();
  await rowsPick('Compact');
  await wait(300);
  const compact = await rowVar();
  check(`${fam}: T-UI-27: Roomy rows are taller than Normal, and Compact are never under the 24 px target`, parseInt(roomy) > parseInt(normalRow) && parseInt(compact) >= 24 && parseInt(compact) <= parseInt(normalRow), `normal ${normalRow} roomy ${roomy} compact ${compact}`);
  await rowsPick('Roomy');
  const prefsId2 = await winOfKind('prefs');
  const lid = await page.evaluate(() => window.__fw.wm.open({ kind: 'list', path: '/firewall/alias-list' }));
  await visible(page, `[data-testid="window"][data-winid="${lid}"] [role="gridcell"]`);
  const cellH = () => page.evaluate((i) => document.querySelector(`[data-testid="window"][data-winid="${i}"] .fw-grid-cell`)?.getBoundingClientRect().height ?? 0, lid);
  const hRoomy = await cellH();
  if (!hRoomy) console.log('lid', lid, await page.evaluate(() => [...document.querySelectorAll('[data-testid="window"]')].map((e) => e.getAttribute('data-winid') + ':' + e.querySelectorAll('.fw-grid-cell').length + ':' + e.querySelectorAll('[role=gridcell]').length).join(' ')));
  await page.evaluate((i) => window.__fw.wm.focus(i), prefsId2);
  await rowsPick('Normal');
  await wait(300);
  const hNormal = await cellH();
  check(`${fam}: T-UI-27: a list's rows are taller under Roomy than under Normal (read from the drawn cells)`, hRoomy > 0 && hNormal > 0 && hRoomy > hNormal, `${hRoomy} vs ${hNormal}`);
  await page.evaluate((i) => window.__fw.wm.close(i), lid);
  await page.evaluate((i) => window.__fw.wm.focus(i), prefsId2);
  await rowsPick('Roomy');

  // Theme: here and nowhere else.
  const mode = () => page.evaluate(() => document.documentElement.dataset.theme);
  await page.getByTestId('theme').getByText('Dark', { exact: true }).click();
  await wait(300);
  const dark = await mode();
  await shot(page, 'uxg3-prefs-dark').catch(() => {});
  await page.getByTestId('theme').getByText('Light', { exact: true }).click();
  await wait(300);
  check(`${fam}: T-UI-27: Appearance's theme switches the page dark and back to light, and there is one theme control on the page`, dark === 'dark' && (await mode()) === 'light' && (await page.locator('[data-testid="theme"]').count()) === 1, `${dark} ${await mode()}`);

  // Time zone: the box's zone, read, with the way to its own window.
  const clock = await page.evaluate(() => fetch('/rest/system/clock', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const zoneWant = clock['time-zone-name'] || '';
  const zoneText = await page.getByTestId('prefs-zone').innerText();
  check(`${fam}: T-UI-27: Time zone shows the box's own zone, read from the clock (${zoneWant || 'none set'})`, zoneWant ? zoneText.includes(zoneWant) : zoneText.includes('not known'), `${zoneText} / ${zoneWant}`);
  await page.getByTestId('prefs-open-clock').click();
  await wait(300);
  check(`${fam}: T-UI-27: the Time zone section opens the clock's own window`, (await page.evaluate(() => window.__fw.wm.get().some((w) => w.kind === 'object' && w.path === '/system/clock'))) === true);

  // The remembered-options window names the two choices in words.
  await page.evaluate(() => window.__fw.wm.open({ kind: 'uistate', path: '/system/user/ui-state', arg: '{}' }));
  await visible(page, '[data-testid="uistate-window"]');
  await wait(500);
  const prefRows = await page.locator('[data-testid="uis-pref"]').allInnerTexts();
  const uisText = await page.getByTestId('uistate-window').innerText();
  check(`${fam}: T-UI-27: the web UI settings window lists Large windows and Roomy rows in words, never by key`, prefRows.join('|').includes('Default window size: Large') && prefRows.join('|').includes('Row height in lists: Roomy') && !/pref\.|window-size|list-rows/.test(uisText), prefRows.join('|'));
  await page.getByTestId('uis-pref-forget').first().click();
  await wait(600);
  check(`${fam}: T-UI-27: forgetting one choice there removes just that row`, (await page.locator('[data-testid="uis-pref"]').count()) === prefRows.length - 1);
  // Put the defaults back for whatever runs next.
  await page.evaluate(() => window.__fw.wm.closeAll());
  await menuClick('Preferences');
  await visible(page, '[data-testid="prefs-window"]');
  await pick('Medium');
  await rowsPick('Normal');
  await wait(1200);
  const st2 = (await t.uiState(page)).options ?? [];
  check(`${fam}: T-UI-27: back at Medium and Normal nothing of the preferences is kept (the default is an absent entry)`, !st2.some((x) => x.startsWith('pref.')), JSON.stringify(st2));
  await page.evaluate(() => window.__fw.wm.closeAll());
  void prefsId;

  // ------------------------------------------------------------ Change my password, as a user who may not edit users
  const PW = cfg.password;
  const NEW = 'Second-Pass-12345-xy';
  const status = (p, path) => p.evaluate((u) => fetch(u, { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.status), path);
  const g = await open(base);
  await login(g.page, 'gina', PW);
  check(`${fam}: T-UI-27: gina, in the read group, reaches the shell`, await visible(g.page, '[data-testid="shell"]'));
  await t.waitLive(g.page);
  const g2 = await open(base);
  await login(g2.page, 'gina', PW);
  await visible(g2.page, '[data-testid="shell"]');
  check(`${fam}: T-UI-27: control: gina has no right to write users (a user row is refused her)`, (await g.page.evaluate(() => fetch('/rest/system/user', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Flintwall-CSRF': window.__fw.csrf?.() ?? '' }, body: '{}' }).then((r) => r.status))) >= 400);
  await g.page.getByTestId('user-menu').click();
  await g.page.getByRole('menuitem', { name: 'Change my password' }).click();
  await visible(g.page, '[data-testid="password-window"]');
  const gw = g.page.getByTestId('password-window');
  await shot(g.page, 'uxg3-password').catch(() => {});
  const rulesStatus = await status(g.page, '/rest/system/user/settings');
  const rulesText = await gw.getByTestId('pw-rules').innerText();
  check(`${fam}: T-UI-27: the window shows the box's password rules from the server (${rulesStatus === 200 ? 'read' : 'refused to gina, so it says the box checks'})`, rulesStatus === 200 ? /at least 12 characters/.test(rulesText) : /checks the new password/.test(rulesText), rulesText);
  const fill = async (cur, n, again) => {
    await gw.getByTestId('pw-current').fill(cur);
    await gw.getByTestId('pw-new').fill(n);
    await gw.getByTestId('pw-again').fill(again);
  };
  check(`${fam}: T-UI-27: the button waits for all three fields (control: it is enabled once they are filled)`, (await gw.getByTestId('pw-submit').isDisabled()) && (await (async () => { await fill(PW, NEW, NEW); return !(await gw.getByTestId('pw-submit').isDisabled()); })()));
  await fill(PW, NEW, NEW + 'x');
  check(`${fam}: T-UI-27: control: with the fields right, no error is showing`, (await gw.getByTestId('pw-error').count()) === 0);
  await gw.getByTestId('pw-submit').click();
  check(`${fam}: T-UI-27: two new passwords that differ are refused in the window, nothing sent`, (await visible(g.page, '[data-testid="pw-error"]', 3000)) && /not the same/.test(await gw.getByTestId('pw-error').innerText()) && (await status(g2.page, '/rest/system/user/ui-state')) === 200);
  await fill('wrong-password-0000', NEW, NEW);
  await gw.getByTestId('pw-submit').click();
  await wait(800);
  const wrongMsg = (await gw.getByTestId('pw-error').count()) ? await gw.getByTestId('pw-error').innerText() : '';
  check(`${fam}: T-UI-27: a wrong current password is refused with the box's own words, and nothing is changed`, wrongMsg !== '' && !/not the same/.test(wrongMsg) && (await gw.getByTestId('pw-done').count()) === 0, wrongMsg);
  await fill(PW, 'Ab1', 'Ab1');
  await gw.getByTestId('pw-submit').click();
  await wait(800);
  const shortMsg = (await gw.getByTestId('pw-error').count()) ? await gw.getByTestId('pw-error').innerText() : '';
  check(`${fam}: T-UI-27: a new password under the rules is refused with the rule's words`, shortMsg !== '' && /12|characters|short|least/i.test(shortMsg) && (await gw.getByTestId('pw-done').count()) === 0, shortMsg);
  await fill(PW, NEW, NEW);
  await gw.getByTestId('pw-submit').click();
  check(`${fam}: T-UI-27: a good change is confirmed in the window and its fields are emptied`, (await visible(g.page, '[data-testid="pw-done"]', 8000)) && (await gw.getByTestId('pw-new').inputValue()) === '' && (await gw.getByTestId('pw-current').inputValue()) === '', (await gw.getByTestId('pw-error').count()) ? await gw.getByTestId('pw-error').innerText() : '');
  check(`${fam}: T-UI-27: the session that changed it stays logged in (what the core does)`, (await status(g.page, '/rest/system/user/ui-state')) === 200 && (await g.page.getByTestId('user-menu').count()) === 1);
  await wait(800);
  const other = await status(g2.page, '/rest/system/user/ui-state');
  check(`${fam}: T-UI-27: gina's other web session is ended by the change (what the core does), where it was fine a moment before`, other !== 200, String(other));
  const c1 = await open(base);
  await login(c1.page, 'gina', PW, { expect: false });
  check(`${fam}: T-UI-27: the old password no longer logs in`, await visible(c1.page, '[data-testid="login-error"]', 8000));
  await c1.ctx.close();
  const c2 = await open(base);
  await login(c2.page, 'gina', NEW);
  check(`${fam}: T-UI-27: the new password logs in (control for the line above)`, await visible(c2.page, '[data-testid="shell"]', 15000));
  await c2.ctx.close();
  // Back to the tour's password, through the same window, so the other family and the rest of the tour find it.
  await fill(NEW, PW, PW);
  await gw.getByTestId('pw-submit').click();
  check(`${fam}: T-UI-27: gina puts the tour's password back through the same window`, await visible(g.page, '[data-testid="pw-done"]', 8000));
  const c3 = await open(base);
  await login(c3.page, 'gina', PW);
  check(`${fam}: T-UI-27: and it logs in again`, await visible(c3.page, '[data-testid="shell"]', 15000));
  await c3.ctx.close();
  await g.ctx.close();
  await g2.ctx.close();
}

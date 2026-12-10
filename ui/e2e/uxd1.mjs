// Part of the browser tour (T-UI-17; A-4660 to A-4670): a long action answer paged by
// its table (no offset or limit fields, a list of addresses one column named address, Previous and Next, a page size,
// a filter, where the page is), the alias lookup's answer as chips and rule rows with no JSON text, the disk window's
// and the processor window's status as cards and tables with their units, the firewall's tabs and the menu's tools
// told apart, and the web UI settings window. Every check reads what it claims (the DOM, the core's ui-state) and has
// a control, on IPv4 and IPv6. The stand-in's values are in internal/web/uxd1tour_test.go.
//
//   FLINTWALL_UI_TOUR_ONLY=uxd1 runs only this part, for working on it; it never prints TOUR PASSED.

import { pressAction } from './actions.mjs';
import { pickTheme } from './theme.mjs';
import { smallTargets } from './views.mjs';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');

/** JSON text in what a person reads: a quoted key and a colon, or a bracket opening onto a quoted word or a brace. */
const jsonText = (s) => /\{\s*"[^"]*"\s*:/.test(s) || /\[\s*["{]/.test(s);

export async function uxd1Step(t) {
  const { fam, page, check, visible, shot } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const maximise = (id) => page.evaluate((i) => window.__fw.wm.setMax(i, true), id);
  const uiState = () => page.evaluate(() => fetch('/rest/system/user/ui-state', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const text = (sel) => page.locator(sel).first().innerText().catch(() => '');
  const wait = (ms) => page.waitForTimeout(ms);
  if (!(await page.evaluate(() => typeof window.axe === 'object'))) await page.evaluate(AXE);
  const axe = () =>
    page.evaluate(async () => {
      const r = await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
      return r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => `${v.id} (${v.nodes.length}): ${v.nodes.slice(0, 2).map((n) => n.target.join(' ')).join(' ; ')}`);
    });
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });

  // ------------------------------------------------------------ a long answer paged by its table (A-4661)
  const lab = await open({ kind: 'object', path: '/firewall/alias-list', row: 'lab' });
  await maximise(lab);
  const labWin = page.locator(`[data-testid="window"][data-winid="${lab}"]`);
  await pressAction(labWin, 'show-entries');
  const dlg = page.locator('[data-testid="action-panel"][data-action="show-entries"]');
  check(`${fam}: show-entries: its panel opens in the window`, await visible(page, '[data-testid="action-panel"][data-action="show-entries"]'));
  const fieldsShown = await dlg.locator('[data-testid="field"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-field')));
  check(`${fam}: show-entries: offset, limit and filter are not form fields: the table drives them`, !fieldsShown.some((f) => ['offset', 'limit', 'filter'].includes(f)), JSON.stringify(fieldsShown));
  await page.getByTestId('action-run').click();
  const placeOf = () => text('[data-testid="action-panel"] [data-testid="paged-place"]');
  const placeIs = async (want) => page.waitForFunction((w) => document.querySelector('[data-testid="action-panel"] [data-testid="paged-place"]')?.textContent === w, want, { timeout: 8000 }).then(() => true, () => false);
  check(`${fam}: show-entries: the first page says where it is, of the whole count`, await placeIs('1-100 of 2,500'), await placeOf());
  const heads = await dlg.locator('[data-testid="action-table"] th').allInnerTexts();
  check(`${fam}: show-entries: the addresses are one column named address, never a column a character (the bug's header was 0 1 2 ...)`, heads.length === 1 && heads[0].trim() === 'address', JSON.stringify(heads.slice(0, 5)));
  const first = (await dlg.locator('[data-testid="action-table"] td').first().innerText()).trim();
  check(`${fam}: show-entries: a cell holds the whole range`, first === '198.51.100.0-198.51.100.1', first);
  await shot(page, `${fam}-uxd1-entries-page1`);
  await dlg.getByTestId('paged-next').click();
  check(`${fam}: show-entries: Next is the next page`, await placeIs('101-200 of 2,500'), await placeOf());
  const second = (await dlg.locator('[data-testid="action-table"] td').first().innerText()).trim();
  check(`${fam}: show-entries: and its rows are the next ones (control: not the first page's)`, second !== first && second === '198.51.100.200-198.51.100.201', second);
  await dlg.getByTestId('paged-prev').click();
  check(`${fam}: show-entries: Previous goes back`, await placeIs('1-100 of 2,500'), await placeOf());
  await dlg.getByTestId('paged-size').click();
  await page.locator('.ant-select-item-option[title="25"], .ant-select-item-option:has-text("25")').first().click();
  check(`${fam}: show-entries: a page size of 25`, await placeIs('1-25 of 2,500'), await placeOf());
  const rows25 = await dlg.locator('[data-testid="action-table"] tbody tr').count();
  check(`${fam}: show-entries: and 25 rows drawn`, rows25 === 25, String(rows25));
  const filter = dlg.getByTestId('paged-filter').locator('input');
  // The place reads the same for both filters, so each waits for its own row.
  const cellIs = (want) => page.waitForFunction((w) => document.querySelector('[data-testid="action-panel"] [data-testid="action-table"] td')?.textContent?.trim() === w, want, { timeout: 8000 }).then(() => true, () => false);
  const firstCell = () => text('[data-testid="action-panel"] [data-testid="action-table"] td');
  await filter.fill('198.51.101.7');
  check(`${fam}: show-entries: the filter by an IPv4 address finds the range that holds it`, (await cellIs('198.51.101.6-198.51.101.7')) && (await placeIs('1-1 of 1')), `${await firstCell()} ${await placeOf()}`);
  await filter.fill('2001:db8:1ff::1');
  check(`${fam}: show-entries: the filter by an IPv6 address finds the network that holds it`, (await cellIs('2001:db8:1ff::/48')) && (await placeIs('1-1 of 1')), `${await firstCell()} ${await placeOf()}`);
  await filter.fill('203.0.113.1');
  check(`${fam}: show-entries: control: an address in no entry finds none`, await placeIs('None of 0'), await placeOf());
  const dlgText = await dlg.innerText();
  check(`${fam}: show-entries: no JSON text in the panel`, !jsonText(dlgText));
  await page.keyboard.press('Escape');
  await closeAll();

  // ------------------------------------------------------------ the lookup's answer, typed (A-4662, A-4665)
  const list = await open({ kind: 'list', path: '/firewall/alias-list' });
  await maximise(list);
  await pressAction(page.locator(`[data-testid="window"][data-winid="${list}"]`), 'lookup');
  const look = page.locator('[data-testid="action-panel"][data-action="lookup"]');
  await visible(page, '[data-testid="action-panel"][data-action="lookup"]');
  const help = await look.locator('[data-testid="field"][data-field="source"] [data-testid="field-help"]').innerText().catch(() => '');
  // One short line under the box, the rest of the help (which names running and candidate) behind its (?) (A-4854).
  check(`${fam}: lookup: each argument says what it is under its box in one short line, the rest behind its help`, help === 'Which configuration to look in.' && (await look.locator('[data-testid="field"][data-field="source"] [data-testid="field-help-more"]').count()) === 1, help);
  const addr = fam === 'IPv6' ? '2001:db8:100::20' : '198.51.100.21';
  await look.locator('[data-testid="field"][data-field="address"] input').fill(addr);
  await page.getByTestId('action-run').click();
  check(`${fam}: lookup: the aliases are chips: the alias's name, its type and why`, await visible(page, '[data-testid="action-panel"] [data-testid="data-aliases"] [data-alias="lab"]', 8000));
  const ruleSel = '[data-testid="action-panel"] [data-testid="data-rules"] [data-rule="web-out"]';
  const ruleRow = page.locator(ruleSel);
  // The rules are drawn after the aliases' chips, so a count read at once can see no row yet (it failed so once on
  // IPv6 in the whole tour under load): wait, up to the chips' time, for the row with all three parts, then count.
  await page
    .waitForFunction(
      (sel) => {
        const r = document.querySelector(sel);
        return !!r && !!r.querySelector('[data-action="accept"]') && !!r.querySelector('[data-zone="DMZ"]') && !!r.querySelector('[data-zone="INTERNET"]');
      },
      ruleSel,
      { timeout: 8000 },
    )
    .catch(() => {});
  const ruleParts = async () => [await ruleRow.locator('[data-action="accept"]').count(), await ruleRow.locator('[data-zone="DMZ"][data-color="orange"]').count(), await ruleRow.locator('[data-zone="INTERNET"][data-color="red"]').count()];
  const parts = await ruleParts();
  check(`${fam}: lookup: the rules are rows: the rule's chip, its action and its pair in the zones' colours`, parts.join(',') === '1,1,1', parts.join(','));
  const lookText = await look.innerText();
  check(`${fam}: lookup: no JSON text in the answer`, !jsonText(lookText), lookText.slice(0, 300));
  check(`${fam}: lookup: control: the check finds JSON text where there is some`, jsonText('{"alias":"lab","type":"network"}') && jsonText('["198.51.100.0/24"]'));
  await shot(page, `${fam}-uxd1-lookup`);
  await page.keyboard.press('Escape');
  await closeAll();

  // ------------------------------------------------------------ the disk window (A-4660, A-4667)
  const disk = await open({ kind: 'object', path: '/system/disk', row: '' });
  await maximise(disk);
  const diskWin = page.locator(`[data-testid="window"][data-winid="${disk}"]`);
  await diskWin.getByRole('tab', { name: 'Status' }).click();
  check(`${fam}: disk: the status is cards`, await visible(page, '[data-testid="disk-status"] [data-testid="disk-pool"]', 8000));
  const pool = await text('[data-testid="disk-pool"]');
  check(`${fam}: disk: the capacity in binary units with its percent`, pool.includes('249.7 MiB of 118.0 GiB (0.2 %)'), pool.replace(/\s+/g, ' ').slice(0, 300));
  check(`${fam}: disk: free space in GiB, not bytes`, pool.includes('117.8 GiB') && !/126439751680|261783552/.test(pool));
  check(`${fam}: disk: a value the box did not give has no row (no Running now)`, !pool.includes('Running now'));
  const cap = await page.locator('[data-testid="disk-capacity"]').getAttribute('data-pct');
  check(`${fam}: disk: the capacity bar is the share used`, cap === '0.2', String(cap));
  const devs = await page.locator('[data-testid="disk-device"]').evaluateAll((els) => els.map((e) => `${e.getAttribute('data-name')}:${e.getAttribute('data-depth')}`));
  check(`${fam}: disk: the pool's tree, pool > mirror > disks, by depth`, devs.join(',') === 'zroot:0,mirror-0:1,sda2:2,sdb2:2', devs.join(','));
  const sdb = await text('[data-testid="disk-device"][data-name="sdb2"]');
  check(`${fam}: disk: a disk's serial and its error counts`, sdb.includes('EX0002') && /\b2\b/.test(sdb) && /\b3\b/.test(sdb), sdb);
  const scan = await page.locator('[data-testid="disk-scan-progress"]').getAttribute('data-pct');
  check(`${fam}: disk: the running scrub's progress as a bar`, scan === '40.0', String(scan));
  const nextScrub = await page.locator('[data-testid="disk-scan"] [data-name="Next scrub"] time').getAttribute('title').catch(() => '');
  check(`${fam}: disk: the next scrub relative, with the exact time on hover`, /2026-12-0[45] \d\d:\d\d:\d\d/.test(nextScrub ?? ''), String(nextScrub));
  const dsNames = () => page.locator('[data-testid="disk-dataset"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-name')));
  check(`${fam}: disk: the datasets by name, each under its parent`, (await dsNames()).join(',') === 'zroot/data,zroot/data/log,zroot/data/metrics', (await dsNames()).join(','));
  await page.locator('[data-testid="ds-sort"][data-col="snapshot-space"]').click();
  check(`${fam}: disk: sorted by snapshot space, the largest first (control: not the name order)`, (await dsNames())[0] === 'zroot/data/log', (await dsNames()).join(','));
  const log = await text('[data-testid="disk-dataset"][data-name="zroot/data/log"]');
  check(`${fam}: disk: a dataset's quota and ratio in their units`, log.includes('5.9 GiB') && log.includes('4.85x') && log.includes('336.0 KiB'), log);
  const esp = await text('[data-testid="disk-esp-row"][data-disk="/dev/sdb"]');
  check(`${fam}: disk: a boot partition out of step says so, in words`, esp.includes('not in step'), esp);
  const arc = await text('[data-testid="disk-arc"]');
  check(`${fam}: disk: the read cache's size, target and hit ratio`, arc.includes('150.0 MiB of at most 423.2 MiB') && arc.includes('99 %'), arc.replace(/\s+/g, ' '));
  const diskText = await diskWin.innerText();
  check(`${fam}: disk: no JSON text, and no run-on dataset line`, !jsonText(diskText) && !/used \d+ available \d+/.test(diskText));
  await shot(page, `${fam}-uxd1-disk`);
  let vs = await axe();
  check(`${fam}: disk: axe: no serious or critical violations on the status tab`, vs.length === 0, vs.join(' | '));
  let small = await smallTargets(page, `[data-testid="window"][data-winid="${disk}"]`);
  check(`${fam}: disk: targets at least 24x24 or spaced`, small.length === 0, small.slice(0, 6).join(', '));
  await closeAll();

  // ------------------------------------------------------------ the processor window (A-4663, A-4668)
  // The tour box's platform subsystem reads a /sys with four cores (internal/web/uxd1tour_test.go, uxd1Sys), so the
  // status is the real producer's, read through the core. The Status tab reads it pushed over the event socket while
  // it can, and polls when it cannot (A-4737): both paths are checked, each said to be the one it is.
  const cpuReads = [];
  const onReq = (r) => /\/rest\/system\/cpu\/status/.test(r.url()) && cpuReads.push(Date.now());
  page.on('request', onReq);
  const cpuPass = async (how) => {
    const cpu = await open({ kind: 'object', path: '/system/cpu', row: '' });
    await maximise(cpu);
    const cpuWin = page.locator(`[data-testid="window"][data-winid="${cpu}"]`);
    const t0 = Date.now();
    await cpuWin.getByRole('tab', { name: 'Status' }).click();
    check(`${fam}: cpu (${how}): one row a core`, (await visible(page, '[data-testid="cpu-core"][data-core="3"]', 8000)) && (await page.locator('[data-testid="cpu-core"]').count()) === 4);
    const core0 = await text('[data-testid="cpu-core"][data-core="0"]');
    const core3 = await text('[data-testid="cpu-core"][data-core="3"]');
    check(`${fam}: cpu (${how}): a clock of 599976 kHz is 600 MHz`, core0.includes('600 MHz'), core0);
    check(`${fam}: cpu (${how}): a clock above 1000 MHz is GHz with one decimal`, core3.includes('1.9 GHz'), core3);
    check(`${fam}: cpu (${how}): the limits as a range`, core0.includes('400 MHz to 2.4 GHz'), core0);
    check(`${fam}: cpu (${how}): never kHz anywhere in the window`, !/kHz/.test(await cpuWin.innerText()));
    const clock = await page.locator('[data-testid="cpu-core"][data-core="3"] [data-testid="cpu-clock"]').getAttribute('data-pct').catch(() => null);
    check(`${fam}: cpu (${how}): the clock as a bar against the core's top`, clock === '79.0', String(clock));
    await wait(2500);
    return { cpu, reads: cpuReads.filter((x) => x >= t0).length, subs: await page.evaluate(() => window.__fw.push.subs()) };
  };
  // Pushed: a subscription to the row's status that is live, and no REST read of it.
  const pushed = await cpuPass('pushed');
  const cpuSub = pushed.subs.find((x) => x.key.includes('/system/cpu/status'));
  check(`${fam}: cpu (pushed): the Status tab reads it through a live subscription, with no REST read`, !!cpuSub?.live && pushed.reads === 0, `${JSON.stringify(cpuSub)}, ${pushed.reads} reads`);
  await shot(page, `${fam}-uxd1-cpu`);
  vs = await axe();
  check(`${fam}: cpu: axe: no serious or critical violations on the status tab`, vs.length === 0, vs.join(' | '));
  small = await smallTargets(page, `[data-testid="window"][data-winid="${pushed.cpu}"]`);
  check(`${fam}: cpu: targets at least 24x24 or spaced`, small.length === 0, small.slice(0, 6).join(', '));
  await closeAll();
  // Polled: with the push switched off the page reads the status by REST, about once a second (the control: none
  // while pushed), and the panel is the same.
  await page.evaluate(() => window.__fw.push.off(true));
  const polled = await cpuPass('polled');
  check(`${fam}: cpu (polled): the Status tab polls it by REST (control: no read while pushed)`, polled.reads >= 2 && pushed.reads === 0, `${polled.reads} reads polled, ${pushed.reads} pushed`);
  // The disk window's panel by the same fallback: its capacity from a polled read.
  await closeAll();
  const diskPoll = await open({ kind: 'object', path: '/system/disk', row: '' });
  await maximise(diskPoll);
  await page.locator(`[data-testid="window"][data-winid="${diskPoll}"]`).getByRole('tab', { name: 'Status' }).click();
  check(`${fam}: disk (polled): the capacity from a polled read`, (await visible(page, '[data-testid="disk-capacity"]', 8000)) && (await text('[data-testid="disk-pool"]')).includes('249.7 MiB of 118.0 GiB'));
  await page.evaluate(() => window.__fw.push.off(false));
  page.off('request', onReq);
  await closeAll();

  // ------------------------------------------------------------ Log, Firewall and Commit history told apart (A-4669)
  const hist = await text('[data-testid="menu-history"]');
  check(`${fam}: the menu's History is Commit history`, hist.trim() === 'Commit history', hist);
  const histTip = await page.getByTestId('menu-history').getAttribute('title');
  const fwTip = await page.getByTestId('menu-firewall').getAttribute('title');
  check(`${fam}: the menu's tools say what each shows on a hover`, /commit/.test(histTip ?? '') && /allowed and denied/.test(fwTip ?? ''), `${histTip} | ${fwTip}`);
  const fw = await open({ kind: 'firewall', path: '/firewall', arg: '{}' });
  await maximise(fw);
  // Two tabs (A-4721): History and Connections; the Log tab is gone.
  await visible(page, '[data-testid="fw-tab-history"]');
  check(`${fam}: firewall: two tabs, History and Connections, and no Log`, (await page.locator(`[data-testid="window"][data-winid="${fw}"] [role="tab"]`).count()) === 2 && (await page.getByTestId('fw-tab-log').count()) === 0, String(await page.locator(`[data-testid="window"][data-winid="${fw}"] [role="tab"]`).count()));
  const about = {};
  for (const tab of ['history', 'conn']) {
    await page.getByTestId(`fw-tab-${tab}`).click();
    await page.waitForFunction((x) => document.querySelector('[data-testid="fw-tab-about"]')?.getAttribute('data-tab') === x, tab, { timeout: 5000 }).catch(() => {});
    about[tab] = await text('[data-testid="fw-tab-about"]');
  }
  check(`${fam}: firewall: each tab says in one line what it shows, and the two differ`, about.history === 'What was allowed or denied: each new connection and each blocked attempt' && about.conn === 'What the firewall is tracking right now', JSON.stringify(about));
  check(`${fam}: firewall: the history tab is History`, (await text('[data-testid="fw-tab-history"]')).trim() === 'History');
  await shot(page, `${fam}-uxd1-firewall-tabs`);
  await closeAll();

  // ------------------------------------------------------------ the web UI settings window (A-4670)
  // Some state to show: a pinned window, recent ones, a remembered size, a list's columns and an option.
  await open({ kind: 'list', path: '/firewall/zone' });
  await open({ kind: 'list', path: '/firewall/alias-list' });
  await page.evaluate(() => window.__fw.wm.resized(window.__fw.wm.get()[0].id, { x: 10, y: 10, w: 900, h: 500 }));
  await wait(1500);
  await closeAll();
  // Opened as its object path from the menu's search: the settings window, never the generated form.
  const menuSearch = page.locator('[data-testid="menu-search"] input, input[data-testid="menu-search"]').first();
  await menuSearch.fill('ui-state');
  await page.locator('[data-testid="menu-hits"] .fw-hit-path', { hasText: '/system/user/ui-state' }).first().click();
  check(`${fam}: ui settings: the menu's search hit opens the web UI settings window`, await visible(page, '[data-testid="uistate-window"]', 8000));
  check(`${fam}: ui settings: control: not the generated form`, (await page.locator('[data-testid="object-window"][data-path="/system/user/ui-state"]').count()) === 0);
  await menuSearch.fill('');
  const uis = page.getByTestId('uistate-window');
  const ui0 = await uiState();
  const uisText = await uis.innerText();
  check(`${fam}: ui settings: no technical keys or JSON text (no ["list", no =WxH, no ~closed)`, !jsonText(uisText) && !/~closed|\["(list|object)"|=\d+x\d+/.test(uisText), uisText.slice(0, 200));
  const sizeRow = uis.locator('[data-testid="uis-size"][data-key="list:/firewall/zone"]');
  check(`${fam}: ui settings: a remembered size is listed by its window's name`, (await sizeRow.count()) === 1 && /900 x 500/.test(await sizeRow.innerText()), JSON.stringify(ui0['window-sizes']));
  await sizeRow.getByTestId('uis-forget').click();
  await wait(1500);
  const ui1 = await uiState();
  check(`${fam}: ui settings: Forget removes that size from the box's ui-state`, !(ui1['window-sizes'] ?? []).some((e) => e.startsWith('list:/firewall/zone=')), JSON.stringify(ui1['window-sizes']));
  const recentBefore = (ui1.recent ?? []).length;
  check(`${fam}: ui settings: recent windows are listed`, recentBefore > 0 && (await uis.locator('[data-testid="uis-recent-item"]').count()) > 0, String(recentBefore));
  const favBefore = JSON.stringify(ui1.favourites ?? []);
  await uis.getByTestId('uis-clear-recent').click();
  await wait(800);
  const ui2 = await uiState();
  check(`${fam}: ui settings: Clear recent empties the box's recent list`, (ui2.recent ?? []).length === 0, JSON.stringify(ui2.recent));
  check(`${fam}: ui settings: control: the pinned windows are untouched`, JSON.stringify(ui2.favourites ?? []) === favBefore);
  await uis.getByTestId('uis-opt-implicit').click();
  await wait(1000);
  const ui3 = await uiState();
  check(`${fam}: ui settings: the implicit-rows toggle writes the option`, (ui3.options ?? []).includes('rules.implicit=on'), JSON.stringify(ui3.options));
  vs = await axe();
  check(`${fam}: ui settings: axe: no serious or critical violations`, vs.length === 0, vs.join(' | '));
  small = await smallTargets(page, '[data-testid="uistate-window"]');
  check(`${fam}: ui settings: targets at least 24x24 or spaced`, small.length === 0, small.slice(0, 6).join(', '));
  await shot(page, `${fam}-uxd1-uistate`);
  await uis.getByTestId('uis-reset-all').click();
  await page.getByTestId('uis-reset-ok').click();
  await wait(1500);
  const ui4 = await uiState();
  const emptied = ['favourites', 'recent', 'columns', 'searches', 'window-sizes', 'options'].every((k) => (ui4[k] ?? []).length === 0) && !ui4.dashboard;
  check(`${fam}: ui settings: Reset everything, after its confirmation, empties every part`, emptied, JSON.stringify(ui4).slice(0, 300));
  check(`${fam}: ui settings: and leaves this window open (control: the reset closed the others)`, (await page.evaluate(() => window.__fw.wm.get().map((w) => w.kind))).join(',') === 'uistate');

  // ------------------------------------------------------------ screenshots for the review: both themes, two sizes
  // Once, on the second family: the IPv4 run is followed by the IPv6 one on the same box, whose firewall stand-in's
  // events are dated from the box's start, so time spent here before IPv6's firewall step would age them out.
  if (fam !== 'IPv6') {
    await closeAll();
    return;
  }
  for (const theme of ['light', 'dark']) {
    await pickTheme(page, theme === 'light' ? 'Light' : 'Dark');
    for (const [w, h] of [
      [1366, 768],
      [1920, 1080],
    ]) {
      await page.setViewportSize({ width: w, height: h });
      for (const [name, spec, tab] of [
        ['disk', { kind: 'object', path: '/system/disk', row: '' }, 'Status'],
        ['cpu', { kind: 'object', path: '/system/cpu', row: '' }, 'Status'],
        ['uistate', { kind: 'uistate', path: '/system/user/ui-state', arg: '{}' }],
        ['firewall', { kind: 'firewall', path: '/firewall', arg: '{"tab":"history"}' }],
      ]) {
        await closeAll();
        const id = await open(spec);
        await maximise(id);
        if (tab) await page.locator(`[data-testid="window"][data-winid="${id}"]`).getByRole('tab', { name: tab }).click();
        await wait(1200);
        await shot(page, `${fam}-uxd1-${name}-${theme}-${w}`);
      }
      await closeAll();
      const a = await open({ kind: 'object', path: '/firewall/alias-list', row: 'lab' });
      await pressAction(page.locator(`[data-testid="window"][data-winid="${a}"]`), 'show-entries');
      await page.getByTestId('action-run').click();
      await wait(1200);
      await shot(page, `${fam}-uxd1-entries-${theme}-${w}`);
      await page.keyboard.press('Escape');
    }
  }
  await pickTheme(page, 'Light');
  await page.setViewportSize({ width: 1600, height: 900 });
  await closeAll();
}

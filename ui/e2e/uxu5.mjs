// T-UI-36, part of the browser tour (A-5160 to A-5163):
//   1. a row the list shows that the configuration does not hold (an addon's route, here one of each family) opens as a
//      read-only window that says what it is and who made it, with its Status tab, and never as an empty form with an
//      error; if even the row's own read is refused the window says so alone, with no form (the old behaviour, planted,
//      is the control: a refused read shows the error and no field), and a configured row is the control that is
//      editable and has no such line;
//   2. the resources window is cards (overview, processor with a bar for the whole and for each core, memory, each
//      storage pool with its state, each temperature sensor a row with the level the top bar gives it) in one Status
//      tab with its sentence above, and no "Not set" field; text fits at both densities and in both themes.
// Each check reads the page and has a control that fails when what it looks for is not there.
//
//   FLINTWALL_UI_TOUR_ONLY=uxu5 runs only this part, for working on it; it never prints TOUR PASSED.
import { join } from 'node:path';
import { pickTheme } from './theme.mjs';
import { layoutFaults, textFaults } from './tui.mjs';

export const RES = {
  uptime: 93784,
  version: '0.9.1-test',
  kernel: '6.18.2-0-lts',
  'cpu-count': 4,
  'cpu-usage': 2.2,
  'cpu-core-usage': [2.2, 2.2, 0.7, 2.9],
  'cpu-load': '0.12 0.08 0.05',
  'memory-total': 8 * 1024 ** 3,
  'memory-free': 6 * 1024 ** 3,
  storage: ['zroot: 118G, 118G free, ONLINE', 'tank: 1T, 10G free, DEGRADED'],
  temperatures: ['coretemp Core 0: 31.0 C', 'coretemp Core 1: 88.0 C', 'acpitz temp1: 99.0 C'],
  'core-state': '',
};
export const SENSORS = [
  { sensor: 'coretemp/Core 0', type: 'temp', label: 'coretemp Core 0', value: '31', unit: 'C', warn: '85 (driver)', crit: '98 (driver)', alarm: false, judged: true },
  { sensor: 'coretemp/Core 1', type: 'temp', label: 'coretemp Core 1', value: '88', unit: 'C', warn: '85 (driver)', crit: '98 (driver)', alarm: false, judged: true },
  { sensor: 'acpitz/temp1', type: 'temp', label: 'acpitz temp1', value: '99', unit: 'C', warn: '85 (driver)', crit: '98 (driver)', alarm: false, judged: true },
];

export async function uxu5Step(t) {
  const { fam, page, check, visible, cfg } = t;
  const v6 = fam === 'IPv6';
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  const json = (route, b, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(b) });
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await pickTheme(page, 'Light');
  await page.setViewportSize({ width: 1600, height: 1000 });
  // The reads a refused row gives are expected; the page's error rule must not count them.
  page.__fwAllow404 = [...(page.__fwAllow404 ?? []), '/rest/test/route/', '/rest/test/link/'];

  // ------------------------------------------------------------------ a row the configuration does not hold
  const dyn = v6 ? { key: '2001:db8:77::/48', id: 'dyn-route-v6' } : { key: '198.51.100.64/26', id: 'dyn-route-v4' };
  const list = await open({ kind: 'list', path: '/test/route' });
  await visible(page, `[data-winid="${list}"] [data-testid="list-row"][data-row="${dyn.key}"]`);
  const flags = await win(list).locator(`[data-testid="list-row"][data-row="${dyn.key}"] [data-testid="row-flags"]`).getAttribute('data-flags');
  check(`${fam}: T-UI-36: the list shows the addon's route ${dyn.key} flagged dynamic (Y)`, (flags ?? '').includes('Y'), String(flags));
  await win(list).locator(`[data-testid="list-row"][data-row="${dyn.key}"]`).dblclick();
  await visible(page, '[data-testid="object-window"][data-path="/test/route"]');
  const ow = page.locator('[data-testid="object-window"][data-path="/test/route"]').first();
  await visible(page, '[data-testid="object-window"][data-path="/test/route"] [data-testid="row-published"]');
  const said = (await ow.getByTestId('row-published').textContent()) ?? '';
  check(`${fam}: T-UI-36: opening it from the list gives a window that says who made it, in words`, /Made by the vpn-manager addon, not stored in the configuration/.test(said) && /where it comes from/.test(said), said);
  check(`${fam}: T-UI-36: and no error and no id in what it says`, (await ow.getByTestId('load-error').count()) === 0 && !/dyn-route|addon:/.test(said), said);
  const fields = await ow.locator('[data-testid="field"]').count();
  const dst = (await ow.locator('[data-testid="field"][data-field="dst"] input').first().inputValue().catch(() => '')) ?? '';
  check(`${fam}: T-UI-36: it shows the row's fields with their values, not a blank form (dst is ${dyn.key})`, fields > 0 && dst === dyn.key, `${fields} fields, dst "${dst}"`);
  const locked = await ow.locator('[data-testid="field"] input, [data-testid="field"] textarea').evaluateAll((els) => els.filter((e) => !e.disabled && !e.readOnly).length);
  check(`${fam}: T-UI-36: every field of it is read-only`, locked === 0, `${locked} editable`);
  const saveOff = await page.getByTestId('form-save').first().isDisabled().catch(() => true);
  check(`${fam}: T-UI-36: its Save is off`, saveOff);
  // Its Status tab reads the same row by its key.
  await page.getByRole('tab', { name: 'Status' }).first().click();
  await visible(page, '[data-testid="object-window"][data-path="/test/route"] [data-testid="status-tab"] [data-name="active"]');
  check(`${fam}: T-UI-36: its Status tab shows the row's status`, (await ow.locator('[data-testid="status-tab"] [data-name="active"]').count()) === 1);
  const routeTabs = await ow.getByRole('tab').allTextContents();
  check(`${fam}: T-UI-36: control: a row with fields has both General and Status tabs`, routeTabs.includes('General') && routeTabs.includes('Status'), JSON.stringify(routeTabs));
  await closeAll();
  // By its id too, as a link or a saved view names it.
  const byId = await open({ kind: 'object', path: '/test/route', row: dyn.id });
  await visible(page, `[data-winid="${byId}"] [data-testid="row-published"]`);
  check(`${fam}: T-UI-36: the same row opened by its id is the same window`, (await win(byId).locator('[data-testid="field"][data-field="dst"] input').first().inputValue()) === dyn.key);
  await closeAll();

  // The control: a configured row has no such line and can be saved once it is changed.
  const links = (await page.evaluate(async () => (await fetch('/rest/test/link', { headers: { Accept: 'application/json', 'X-Flintwall-Background': '1' } })).json())).rows ?? [];
  const lw = await open({ kind: 'object', path: '/test/link', row: links[0]?.id });
  await visible(page, `[data-winid="${lw}"] [data-testid="field"]`);
  check(`${fam}: T-UI-36: control: a configured row has no "made by" line`, (await win(lw).getByTestId('row-published').count()) === 0);
  const editable = await win(lw).locator('[data-testid="field"] input').evaluateAll((els) => els.filter((e) => !e.disabled && !e.readOnly).length);
  check(`${fam}: T-UI-36: control: and its fields can be edited`, editable > 0, String(editable));
  await closeAll();

  // The old behaviour, planted: every read of the row refused. The window says so, alone: no form, no tab for a status.
  await page.route(/\/rest\/test\/route\/[^?]*(\?.*)?$/, (route) => (route.request().method() === 'GET' ? json(route, { problems: [{ code: 'E-ROW', message: 'no row planted' }] }, 404) : route.continue()));
  await page.route(/\/rest\/test\/route\?view=effective/, (route) => json(route, { rows: [] }));
  const bad = await open({ kind: 'object', path: '/test/route', row: 'dyn-route-gone' });
  await visible(page, `[data-winid="${bad}"] [data-testid="load-error"]`);
  check(`${fam}: T-UI-36: a row that cannot be read at all shows its error and no form`, (await win(bad).locator('[data-testid="field"]').count()) === 0 && (await win(bad).getByTestId('form-save').count()) === 0, `${await win(bad).locator('[data-testid="field"]').count()} fields`);
  check(`${fam}: T-UI-36: and no Status tab of a row that is not there`, (await win(bad).getByRole('tab', { name: 'Status' }).count()) === 0);
  await closeAll();
  // Its own reads refused, the listing's effective rows still hold it: the window reads it from there.
  await page.unroute(/\/rest\/test\/route\?view=effective/);
  const viaList = await open({ kind: 'object', path: '/test/route', row: dyn.id });
  await visible(page, `[data-winid="${viaList}"] [data-testid="row-published"]`);
  check(`${fam}: T-UI-36: with its own read refused, the window reads the row from the listing`, (await win(viaList).locator('[data-testid="field"][data-field="dst"] input').first().inputValue()) === dyn.key);
  await closeAll();
  await page.unroute(/\/rest\/test\/route\/[^?]*(\?.*)?$/);

  // ------------------------------------------------------------------ the resources window
  // Unmocked first (A-5260): the window must ask the real core for the status itself and draw cards from what it says.
  // The mock below is for values the check knows; with it alone a window that never asked for its status still passed,
  // which is how a guard on the status read went unseen (the M3 part, uxm3.mjs, goes further).
  const raw = await open({ kind: 'object', path: '/system/resource', row: '' });
  check(`${fam}: T-UI-36: unmocked, the resources window reads the box's status and draws its cards`, await visible(page, `[data-winid="${raw}"] [data-testid="resource-status"]`, 15000));
  await closeAll();
  await page.route(/\/rest\/system\/resource\/status(\?.*)?$/, (route) => json(route, RES));
  await page.route(/\/rest\/system\/health\/sensor-reading/, (route) => json(route, { rows: SENSORS }));
  const rid = await open({ kind: 'object', path: '/system/resource', row: '' });
  await visible(page, `[data-winid="${rid}"] [data-testid="resource-status"]`);
  const tabs = await win(rid).getByRole('tab').allTextContents();
  check(`${fam}: T-UI-36: the resources window is one Status tab, not General and Status (control: the route window has both)`, tabs.every((x) => x === 'Status') && tabs.length <= 1, JSON.stringify(tabs));
  const order = await win(rid).evaluate((w) => {
    const note = w.querySelector('.fw-status > .fw-note');
    const cards = w.querySelector('[data-testid="resource-status"]');
    return !!note && !!cards && !!(note.compareDocumentPosition(cards) & Node.DOCUMENT_POSITION_FOLLOWING);
  });
  check(`${fam}: T-UI-36: its sentence is above the cards`, order);
  for (const c of ['res-overview', 'res-processor', 'res-memory', 'res-storage', 'res-temps']) check(`${fam}: T-UI-36: the ${c} card is there`, (await win(rid).getByTestId(c).count()) === 1);
  const txt = (await win(rid).getByTestId('resource-status').innerText()).replace(/\s+/g, ' ');
  check(`${fam}: T-UI-36: no "Not set" and no field named core-state`, !/Not set|core-state/.test(txt), txt.slice(0, 200));
  check(`${fam}: T-UI-36: the version, the kernel and the uptime are in the overview`, /0\.9\.1-test/.test(txt) && /6\.18\.2-0-lts/.test(txt) && /1d 2h/.test(txt), txt.slice(0, 160));
  check(`${fam}: T-UI-36: one bar for each of the 4 processors (control: not a list of numbers on one line)`, (await win(rid).getByTestId('res-core').count()) === 4 && !/2\.2 %, 2\.2 %/.test(txt));
  check(`${fam}: T-UI-36: the busy bar reads 2 and the memory bar 25`, (await win(rid).getByTestId('res-cpu').getAttribute('data-pct')) === '2.2' && (await win(rid).getByTestId('res-mem').getAttribute('data-pct')) === '25.0');
  const pools = await win(rid).getByTestId('res-pool').evaluateAll((els) => els.map((e) => `${e.getAttribute('data-pool')}:${e.querySelector('[data-tone]')?.getAttribute('data-tone')}`));
  check(`${fam}: T-UI-36: each pool is a row with its state's tone (online ok, degraded warning)`, JSON.stringify(pools) === JSON.stringify(['zroot:ok', 'tank:warning']), JSON.stringify(pools));
  await page.waitForFunction((w) => document.querySelector(`[data-winid="${w}"] [data-testid="res-temp"][data-level="error"]`), rid, { timeout: 8000 }).catch(() => {});
  const temps = await win(rid).getByTestId('res-temp').evaluateAll((els) => els.map((e) => `${e.getAttribute('data-sensor')}|${e.getAttribute('data-level')}|${e.innerText.replace(/\s+/g, ' ').trim()}`));
  check(`${fam}: T-UI-36: each sensor is a row of its own, in degrees, at the level the sensors give it, with a word beside a high one`, JSON.stringify(temps) === JSON.stringify(['coretemp Core 0|ok|coretemp Core 0 31.0 \u00b0C', 'coretemp Core 1|warning|coretemp Core 1 88.0 \u00b0C high', 'acpitz temp1|error|acpitz temp1 99.0 \u00b0C critical']), JSON.stringify(temps));
  const sideways = await win(rid).evaluate((w) => [...w.querySelectorAll('.fw-win-body, .ant-tabs-body-holder, .ant-tabs-content-holder')].some((e) => e.scrollWidth > e.clientWidth + 1));
  check(`${fam}: T-UI-36: the window does not scroll sideways`, !sideways);
  // Every field the box reports stays one click away.
  await win(rid).getByTestId('status-all').locator('summary').click();
  check(`${fam}: T-UI-36: every field the box reports is still listed under the cards`, (await win(rid).getByTestId('status-all').locator('[data-testid="status-value"][data-name="temperatures"]').count()) === 1);
  // A problem the core found is said, and only then (control: the first read had none).
  check(`${fam}: T-UI-36: no problem alert while the box reports none`, (await win(rid).getByTestId('res-problem').count()) === 0);
  await page.unroute(/\/rest\/system\/resource\/status(\?.*)?$/);
  await page.route(/\/rest\/system\/resource\/status(\?.*)?$/, (route) => json(route, { ...RES, 'core-state': 'the firewall tables are missing' }));
  await closeAll();
  const pid = await open({ kind: 'object', path: '/system/resource', row: '' });
  await visible(page, `[data-winid="${pid}"] [data-testid="res-problem"]`);
  check(`${fam}: T-UI-36: a problem the core found is shown in words`, /firewall tables are missing/.test((await win(pid).getByTestId('res-problem').innerText()) ?? ''));
  await page.unroute(/\/rest\/system\/resource\/status(\?.*)?$/);
  await page.route(/\/rest\/system\/resource\/status(\?.*)?$/, (route) => json(route, RES));

  // Text fits, at both densities and in both themes (T-UI-3's measures, for these views).
  for (const theme of ['Light', 'Dark'])
    for (const density of ['Compact', 'Comfortable']) {
      await pickTheme(page, theme);
      await page.getByTestId('density').getByText(density).click();
      await wait(250);
      for (const [name, o, wantSel] of [
        ['resources', { kind: 'object', path: '/system/resource', row: '' }, '[data-testid="resource-status"]'],
        ['addon route', { kind: 'object', path: '/test/route', row: dyn.id }, '[data-testid="row-published"]'],
      ]) {
        await closeAll();
        const id = await open(o);
        await visible(page, `[data-winid="${id}"] ${wantSel}`);
        await wait(700);
        const sel = `[data-testid="window"][data-winid="${id}"]`;
        const f = await layoutFaults(page, sel);
        const tf = await textFaults(page, sel);
        const tag = `T-UI-36 ${theme.toLowerCase()} ${density.toLowerCase()}: the ${name} window`;
        check(`${fam}: ${tag} has no clipped text and no control over another`, f.clipped.length === 0 && f.overlap.length === 0 && f.labels.length === 0, [...f.clipped, ...f.overlap, ...f.labels].slice(0, 4).join(' | '));
        check(`${fam}: ${tag} has no text over other text and does not scroll sideways`, tf.over.length === 0 && tf.wide.length === 0, [...tf.over, ...tf.wide].slice(0, 4).join(' | '));
        if (fam === 'IPv4') await page.screenshot({ path: join(cfg.out, `uxu5-${theme.toLowerCase()}-${density.toLowerCase()}-${name.replace(/\W+/g, '-')}.png`) });
      }
    }
  await pickTheme(page, 'Light');
  await page.getByTestId('density').getByText('Compact').click();
  await closeAll();
  await page.unroute(/\/rest\/system\/resource\/status(\?.*)?$/);
  await page.unroute(/\/rest\/system\/health\/sensor-reading/);
  await page.evaluate(() => window.__fw.push.off(false));
  // The layout is kept a moment after a change: wait it out, so the next session does not restore this one's last window.
  await wait(2500);
}

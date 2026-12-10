// T-UI-40, part of the browser tour (A-5260 to A-5269):
//   1. a singleton's status is read and drawn: the resources window's cards, the clock's and the time client's values,
//      from the real core (no route is mocked here; the resources are the platform producer's own, the clock's and the
//      time client's are a stand-in's, answered through the real REST), where one guard (`!!sel` for a row with no
//      selector) had left every singleton's status unread;
//   2. a row a subsystem made (a lease's address): the window, the badges and the list say who made it in words, not
//      as "/ip/dhcp-client eth1"; its Status tab says dynamic yes and its true owner; no config action (reapply) is
//      offered, its title is its address and not its id, and opening it does not make a 404 first;
//   3. a health check's targets table fits the window (or says what it left out) and "Not set" is not listed for the
//      measurements it has not made yet; the WireGuard peers tab fits a narrow window by folding columns under the
//      name; a new peer's window is called "New WireGuard peer".
// Each check reads the page and has a control that fails when what it looks for is not there.
//
//   FLINTWALL_UI_TOUR_ONLY=uxm3 runs only this part, for working on it; it never prints TOUR PASSED.
import { pickTheme } from './theme.mjs';
import { layoutFaults, textFaults } from './tui.mjs';

const LEASE = 'dhcp4-01TOURM3LEASE0000000000000';

export async function uxm3Step(t) {
  const { fam, page, check, visible, shot } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  const place = (id, w, h = 900) => page.evaluate(([i, ww, hh]) => window.__fw.wm.place(i, { x: 10, y: 10, w: ww, h: hh }), [id, w, h]);
  const rest = (path) => page.evaluate((p) => fetch(p, { headers: { Accept: 'application/json', 'X-Flintwall-Background': '1' } }).then((r) => r.json()), path);
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await pickTheme(page, 'Light');
  await page.getByTestId('density').getByText('Compact').click();
  await page.setViewportSize({ width: 1600, height: 1000 });
  const gone = [];
  const onResp = (r) => {
    if (r.status() === 404) gone.push(decodeURIComponent(r.url()));
  };
  page.on('response', onResp);
  const reads = [];
  const onReq = (r) => reads.push(decodeURIComponent(r.url()));
  page.on('request', onReq);

  // ------------------------------------------------------------------ 1. a singleton's status is read and drawn
  const before = reads.length;
  const rid = await open({ kind: 'object', path: '/system/resource', row: '' });
  await visible(page, `[data-winid="${rid}"] [data-testid="resource-status"]`, 15000);
  const asked = reads.slice(before).filter((u) => /\/rest\/system\/resource\/status/.test(u)).length;
  check(`${fam}: T-UI-40: the resources window asks the box for /system/resource/status itself (${asked} reads; no route is mocked)`, asked >= 1);
  const resStatus = await rest('/rest/system/resource/status');
  const known = Object.keys(resStatus).filter((k) => resStatus[k] !== '' && !(Array.isArray(resStatus[k]) && !resStatus[k].length));
  // What the box answers decides which cards it has: each card the answer has a field for is drawn, and the overview's
  // text carries the value (the uptime is drawn as days and hours, the version and kernel as they are).
  const cardFor = { 'res-overview': ['uptime', 'version', 'kernel'], 'res-processor': ['cpu-usage', 'cpu-core-usage', 'cpu-load', 'cpu-count'], 'res-memory': ['memory-total', 'memory-free'], 'res-storage': ['storage'] };
  const drawn = {};
  for (const c of Object.keys(cardFor)) drawn[c] = await win(rid).getByTestId(c).count();
  const want = Object.entries(cardFor).filter(([, fs]) => fs.some((f) => known.includes(f))).map(([c]) => c);
  const lacking = want.filter((c) => drawn[c] !== 1);
  check(`${fam}: T-UI-40: every card the box has a field for is drawn (fields it answers: ${known.join(', ')}; cards drawn: ${JSON.stringify(drawn)})`, want.length > 0 && lacking.length === 0, `missing ${lacking.join(', ')}`);
  const proc = ((await win(rid).getByTestId('res-processor').innerText().catch(() => '')) ?? '').replace(/\s+/g, ' ');
  check(`${fam}: T-UI-40: and the processor card carries the count the box answered (${resStatus['cpu-count']} processors), not the unread dashes`, resStatus['cpu-count'] === undefined || proc.includes(String(resStatus['cpu-count'])), proc.slice(0, 200));
  check(`${fam}: T-UI-40: control: no card of a kind the box has no field for (res-nonesuch)`, (await win(rid).getByTestId('res-nonesuch').count()) === 0);
  await closeAll();

  for (const [path, label, field, want] of [
    ['/system/clock', 'the clock', 'date', /^\d{4}-\d{2}-\d{2}$/],
    ['/system/clock', 'the clock', 'time', /^\d{2}:\d{2}:\d{2}$/],
    ['/system/ntp/client', 'the time client', 'stratum', /^2$/],
    ['/system/ntp/client', 'the time client', 'synced-server', /192\.0\.2\.123/],
  ]) {
    const id = await open({ kind: 'object', path, row: '' });
    await visible(page, `[data-winid="${id}"] .ant-tabs-tab`, 10000);
    await win(id).locator('.ant-tabs-tab', { hasText: 'Status' }).click();
    await visible(page, `[data-winid="${id}"] [data-testid="status-value"][data-name="${field}"]`, 10000);
    // The value is drawn once it is read: wait for the read to land on the page, then read what the page shows.
    await page.waitForFunction(([w, f, re]) => new RegExp(re).test((document.querySelector(`[data-winid="${w}"] [data-testid="status-value"][data-name="${f}"]`)?.textContent ?? '').trim()), [id, field, want.source], { timeout: 8000 }).catch(() => {});
    const shown = ((await win(id).locator(`[data-testid="status-value"][data-name="${field}"]`).first().innerText()) ?? '').trim();
    check(`${fam}: T-UI-40: ${label}'s Status tab shows ${field} as the box answers it, not an unread dash (${JSON.stringify(shown)})`, want.test(shown), shown);
    if (field === 'time' || field === 'synced-server') {
      // The control: a field the box does not answer is the dash, so the measure tells a drawn value from an unread one.
      const nope = field === 'time' ? 'rtc-time' : 'sources';
      const dash = ((await win(id).locator(`[data-testid="status-value"][data-name="${nope}"]`).first().innerText().catch(() => '–')) ?? '').trim();
      check(`${fam}: T-UI-40: control: ${nope}, which the box does not answer, shows the dash (${JSON.stringify(dash)})`, dash === '–' || dash === '' || dash === 'Not set', dash);
    }
    await closeAll();
  }

  // ------------------------------------------------------------------ 2. a row a subsystem made
  const list = await open({ kind: 'list', path: '/ip/address' });
  await visible(page, `[data-winid="${list}"] [data-testid="list-row"][data-row="${LEASE}"]`, 15000);
  const lrow = win(list).locator(`[data-testid="list-row"][data-row="${LEASE}"]`);
  const lflags = lrow.getByTestId('row-flags');
  const words = ((await lflags.getAttribute('aria-label')) ?? '');
  check(`${fam}: T-UI-40: the list flags the lease's address dynamic, in words that name the DHCP client (${words})`, ((await lflags.getAttribute('data-flags')) ?? '').includes('Y') && /DHCP client on eth1/.test(words) && !/\/ip\/dhcp-client/.test(words), words);
  const cfgRows = ((await rest('/rest/ip/address')).rows ?? []).filter((r) => r.address === '203.0.113.9/24');
  check(`${fam}: T-UI-40: control: the address of the configuration is in the list too, not flagged dynamic`, cfgRows.length === 1 && !((await win(list).locator(`[data-testid="list-row"][data-row="${cfgRows[0]?.id}"] [data-testid="row-flags"]`).getAttribute('data-flags').catch(() => 'Y')) ?? '').includes('Y'));
  const n404 = gone.length;
  await lrow.dblclick();
  await visible(page, '[data-testid="object-window"][data-path="/ip/address"] [data-testid="row-published"]', 15000);
  const ow = page.locator('[data-testid="object-window"][data-path="/ip/address"]').first();
  const wid = await ow.evaluate((e) => e.closest('[data-testid="window"]')?.getAttribute('data-winid'));
  const said = (await ow.getByTestId('row-published').textContent()) ?? '';
  check(`${fam}: T-UI-40: the window says who made it in words: "${said.slice(0, 70)}"`, /^Made by the DHCP client on eth1, not stored in the configuration/.test(said) && !/\/ip\/dhcp-client|dhcp4-/.test(said), said);
  check(`${fam}: T-UI-40: opening it made no read that answers 404 (${gone.slice(n404).join(' ; ') || 'none'})`, gone.length === n404, gone.slice(n404).join(' ; '));
  const title = ((await win(Number(wid)).getByTestId('win-title').first().innerText()) ?? '').replace(/\s+/g, ' ');
  check(`${fam}: T-UI-40: its title is its address, not its id (${title})`, /192\.0\.2\.110/.test(title) && !/dhcp4-|01TOURM3/.test(title), title);
  const actions = await ow.locator('[data-testid="action"]').evaluateAll((es) => es.map((e) => e.getAttribute('data-action')));
  const moreMenu = await ow.getByTestId('action-more').count();
  check(`${fam}: T-UI-40: it offers no reapply, and no other action of a stored row (buttons: ${JSON.stringify(actions)}, More menus: ${moreMenu})`, !actions.includes('reapply') && moreMenu === 0, JSON.stringify(actions));
  await ow.getByRole('tab', { name: 'Status' }).first().click();
  await visible(page, '[data-testid="object-window"][data-path="/ip/address"] [data-testid="status-tab"] [data-name="dynamic"]', 15000);
  const stat = async (root, f) => ((await root.locator(`[data-testid="status-tab"] [data-name="${f}"]`).first().innerText()) ?? '').replace(/\s+/g, ' ').trim();
  const dynW = await stat(ow, 'dynamic');
  const ownW = await stat(ow, 'owner');
  check(`${fam}: T-UI-40: its Status tab says dynamic yes and the DHCP client as owner (${dynW}; ${ownW})`, /yes/i.test(dynW) && /DHCP client on eth1/.test(ownW) && !/static/.test(ownW), `${dynW}; ${ownW}`);
  const st = await rest(`/rest/ip/address/${LEASE}/status`);
  check(`${fam}: T-UI-40: and the box's own answer agrees: dynamic ${st.dynamic}, owner ${JSON.stringify(st.owner)}`, st.dynamic === true && st.owner === '/ip/dhcp-client eth1', JSON.stringify(st));
  await shot(page, `${fam}-uxm3-lease`);
  await closeAll();
  // The control: the address of the configuration has reapply, a Save, its id-free title and says static, not dynamic.
  const cw = await open({ kind: 'object', path: '/ip/address', row: cfgRows[0].id });
  await visible(page, `[data-winid="${cw}"] [data-testid="field"]`, 10000);
  const cacts = await win(cw).locator('[data-testid="action"]').evaluateAll((es) => es.map((e) => e.getAttribute('data-action')));
  const cmore = await win(cw).getByTestId('action-more').count();
  check(`${fam}: T-UI-40: control: the address of the configuration offers reapply (${JSON.stringify(cacts)}, More menus: ${cmore})`, cacts.includes('reapply') || cmore > 0);
  check(`${fam}: T-UI-40: control: and has no "made by" line`, (await win(cw).getByTestId('row-published').count()) === 0);
  await win(cw).getByRole('tab', { name: 'Status' }).first().click();
  await visible(page, `[data-winid="${cw}"] [data-testid="status-tab"] [data-name="dynamic"]`, 15000);
  const cdyn = await stat(win(cw), 'dynamic');
  const cown = await stat(win(cw), 'owner');
  check(`${fam}: T-UI-40: control: its Status tab says dynamic no and owner static (${cdyn}; ${cown})`, /no/i.test(cdyn) && /static/.test(cown), `${cdyn}; ${cown}`);
  await closeAll();

  // ------------------------------------------------------------------ 3. layout: the check's targets, the peers, a new peer
  const cid = await open({ kind: 'object', path: '/routing/check', row: fam === 'IPv6' ? 'wan-check6' : 'wan-check' });
  await visible(page, `[data-winid="${cid}"] .ant-tabs-tab`, 10000);
  await place(cid, 630);
  await win(cid).locator('.ant-tabs-tab', { hasText: 'Status' }).click();
  await visible(page, `[data-winid="${cid}"] [data-testid="data-table"]`, 15000);
  await wait(500);
  const fits = (sel) => win(cid).locator(sel).evaluateAll((es) => es.map((e) => e.scrollWidth - e.clientWidth));
  const over = await fits('.fw-data-table');
  check(`${fam}: T-UI-40: the check's targets table fits a 630 px window with no sideways scroll (overflow ${JSON.stringify(over)} px)`, over.length > 0 && over.every((x) => x <= 1), JSON.stringify(over));
  const rowsN = await win(cid).locator('[data-testid="data-table"] tbody tr').count();
  const heads = await win(cid).locator('[data-testid="data-table"] th').evaluateAll((es) => es.filter((e) => getComputedStyle(e).display !== 'none').map((e) => e.getAttribute('data-colid')));
  check(`${fam}: T-UI-40: it still has a row for each of the 3 targets (${rowsN}) and the columns that fit (${heads.join(', ')})`, rowsN === 3 && heads.includes('target') && heads.includes('state'), heads.join(','));
  const note = ((await win(cid).getByTestId('data-fit-note').innerText().catch(() => '')) ?? '').trim();
  check(`${fam}: T-UI-40: what it leaves out is said, not hidden (${JSON.stringify(note)})`, /more columns are left out/.test(note), note);
  const statusText = (await win(cid).getByTestId('status-tab').innerText()).replace(/\s+/g, ' ');
  check(`${fam}: T-UI-40: the measurements the check has not made (jitter, drives, latency) are not listed as Not set`, !/jitter|drives|latency Not set/.test(statusText.replace(/consecutive/g, '')) || !/(jitter|drives) Not set/.test(statusText), statusText.slice(0, 200));
  check(`${fam}: T-UI-40: control: a status field that is empty and not a measurement still says Not set (probe-path)`, /probe-path\s*Not set/.test(statusText), statusText.slice(0, 300));
  // The measure can fail: with the left-out columns forced back, the same table overflows.
  await win(cid).locator('.fw-data-fit .fw-lo').evaluateAll((es) => es.forEach((e) => (e.style.display = 'table-cell')));
  await win(cid).locator('.fw-data-fit th, .fw-data-fit td').evaluateAll((es) => es.forEach((e) => (e.style.whiteSpace = 'nowrap')));
  const forced = await fits('.fw-data-table');
  check(`${fam}: T-UI-40: control: with every column forced back the table does overflow (${JSON.stringify(forced)} px), so the measure can fail`, forced.some((x) => x > 1), JSON.stringify(forced));
  await win(cid).locator('.fw-data-fit th, .fw-data-fit td').evaluateAll((es) => es.forEach((e) => { e.style.display = ''; e.style.whiteSpace = ''; }));
  // A wide window shows every column and no note.
  await place(cid, 1500);
  await wait(500);
  const wideHeads = await win(cid).locator('[data-testid="data-table"] th').evaluateAll((es) => es.filter((e) => getComputedStyle(e).display !== 'none').length);
  check(`${fam}: T-UI-40: control: a wide window shows all ${heads.length < wideHeads ? wideHeads : '?'} columns and not the note (it had ${heads.length} narrow)`, wideHeads > heads.length && (await win(cid).getByTestId('data-fit-note').isHidden()), `${heads.length} -> ${wideHeads}`);
  await closeAll();

  await page.setViewportSize({ width: 1600, height: 1000 });
  const wg = await open({ kind: 'object', path: '/interface/wireguard', row: 'wg0' });
  await visible(page, `[data-winid="${wg}"] .ant-tabs-tab`, 10000);
  await place(wg, 560);
  await win(wg).locator('.ant-tabs-tab', { hasText: 'Peers' }).click();
  await win(wg).getByTestId('peers-tab').locator('[data-testid="list-row"]').first().waitFor({ timeout: 15000 });
  await wait(800);
  const body = win(wg).getByTestId('peers-tab').locator('.fw-grid-body');
  // A-5266: a window of ordinary size has every column of its own, the identifying ones first, and the
  // tab's horizontal scroll bar at its bottom for the rest; only a phone's width folds.
  const heads560 = await win(wg).getByTestId('peers-tab').locator('[role="columnheader"]').evaluateAll((es) => es.map((e) => e.textContent.trim().replace(/[ ▴▾]+$/, '')).filter(Boolean));
  const firstFour = ['name', 'public key', 'endpoint', 'allowed addresses'];
  check(`${fam}: A-5266: at 560 px the peers tab opens with the identifying columns first, then the handshake, the traffic and the state (${heads560.join(', ')})`, firstFour.every((h, i) => heads560[i] === h) && ['latest handshake', 'received', 'sent', 'enabled'].every((h) => heads560.includes(h)), heads560.join(', '));
  check(`${fam}: A-5266: and folds nothing under the names`, (await win(wg).getByTestId('peer-fold').count()) === 0);
  const sw = await body.evaluate((e) => e.scrollWidth - e.clientWidth);
  check(`${fam}: A-5266: what does not fit at 560 px is a horizontal scroll of the table (${sw} px over)`, sw > 1, String(sw));
  const bar = await win(wg).getByTestId('peers-tab').evaluate((tab) => {
    const b = tab.querySelector('.fw-grid-body');
    return { gap: Math.round(tab.getBoundingClientRect().bottom - b.getBoundingClientRect().bottom), bodyH: Math.round(b.getBoundingClientRect().height) };
  });
  check(`${fam}: A-5266: and the scroll bar is at the bottom of the tab (the body ends ${bar.gap} px above it, ${bar.bodyH} px tall)`, bar.gap <= 24 && bar.bodyH > 150, JSON.stringify(bar));
  // Whatever does not fit as a column is said under the name: every peer's endpoint, handshake, traffic and addresses are on
  // the tab at both widths, as the box answers them (the tour's peers, specialtour_b_test.go).
  const facts = { alpha: ['192.0.2.7:51820', '192.0.2.10/32'], beta: ['198.51.100.9:51821', '192.0.2.11/32'], gamma: ['learned from its first packet', '192.0.2.12/32'] };
  const tabText = async () => ((await win(wg).getByTestId('peers-tab').locator('[data-testid="list-row"]').evaluateAll((es) => es.map((e) => (e.getAttribute('data-row') ?? '') + ' ' + e.innerText.replace(/\s+/g, ' ')))).join(' | '));
  const sayAll = async (w) => {
    const txt = await tabText();
    const missing = Object.entries(facts).flatMap(([n, fs]) => fs.filter((f) => !txt.includes(f)).map((f) => `${n}: ${f}`));
    check(`${fam}: T-UI-40: at ${w} px every peer's endpoint and allowed address is on the tab, as a column or under its name (missing: ${missing.join('; ') || 'none'})`, missing.length === 0, txt.slice(0, 300));
  };
  await sayAll(560);
  // A-5266: the lab's case, a desktop window as narrow as a default one on a small screen: still every column, scrolled.
  await place(wg, 420);
  await wait(900);
  const heads420 = await win(wg).getByTestId('peers-tab').locator('[role="columnheader"]').evaluateAll((es) => es.map((e) => e.textContent.trim().replace(/[ ▴▾]+$/, '')).filter(Boolean));
  check(`${fam}: A-5266: a 420 px window on the desktop keeps the identifying columns first and folds nothing (${heads420.join(', ')})`, firstFour.every((h, i) => heads420[i] === h) && (await win(wg).getByTestId('peer-fold').count()) === 0, heads420.join(', '));
  await shot(page, `${fam}-uxm3-peers-desktop-420`);
  // A phone: the window fills the screen, and the columns fold under the names (A-5266).
  await page.setViewportSize({ width: 420, height: 900 });
  await wait(1200);
  check(`${fam}: A-5266: control: the workspace is a phone's now`, (await page.getByTestId('workspace').getAttribute('data-phone')) === '1');
  // The phone draws the window in front afresh: open its Peers tab again.
  await win(wg).locator('.ant-tabs-tab', { hasText: 'Peers' }).click();
  await win(wg).getByTestId('peers-tab').locator('[data-testid="list-row"]').first().waitFor({ timeout: 15000 });
  await wait(800);
  const sw4 = await body.evaluate((e) => e.scrollWidth - e.clientWidth);
  check(`${fam}: T-UI-40: at a phone's 420 px the peers tab does not scroll sideways (${sw4} px over)`, sw4 <= 1, String(sw4));
  await sayAll(420);
  const folds = await win(wg).getByTestId('peer-fold-more').allInnerTexts();
  check(`${fam}: T-UI-40: at 420 px the endpoint, handshake and traffic are said under each of the 3 names (${JSON.stringify(folds[0])})`, folds.length === 3 && folds.some((f) => /192\.0\.2\.7:51820/.test(f) && / in, .* out/.test(f) && /192\.0\.2\.10\/32/.test(f)), JSON.stringify(folds));
  const lf = await layoutFaults(page, '[data-testid="peers-tab"]');
  const tf = await textFaults(page, '[data-testid="peers-tab"]');
  check(`${fam}: T-UI-40: and nothing in it is clipped or over other text`, lf.clipped.length === 0 && lf.overlap.length === 0 && tf.over.length === 0, JSON.stringify({ lf, tf }));
  await shot(page, `${fam}-uxm3-peers-narrow`);
  // The control for the measure: the same table made wider than its window does scroll.
  await body.evaluate((e) => { (e.firstElementChild).style.width = '2400px'; });
  check(`${fam}: T-UI-40: control: a table forced wider than its window does scroll sideways, so the measure can fail`, (await body.evaluate((e) => e.scrollWidth - e.clientWidth)) > 1);
  await page.setViewportSize({ width: 1600, height: 1000 });
  await wait(800);
  await place(wg, 1500);
  await wait(800);
  await win(wg).locator('.ant-tabs-tab', { hasText: 'Peers' }).click();
  await win(wg).getByTestId('peers-tab').locator('[data-testid="list-row"]').first().waitFor({ timeout: 15000 });
  await wait(500);
  const wideCols = await win(wg).getByTestId('peers-tab').locator('[data-testid="peer-key"]').count();
  check(`${fam}: T-UI-40: control: a wide window has every column of its own (the key column, ${wideCols} keys) and no fold`, wideCols > 0 && (await win(wg).getByTestId('peer-fold').count()) === 0, String(wideCols));
  await closeAll();

  const nid = await open({ kind: 'object', path: '/interface/wireguard/peer' });
  await visible(page, `[data-winid="${nid}"] [data-testid="win-title"]`, 10000);
  const ntitle = ((await win(nid).getByTestId('win-title').first().innerText()) ?? '').replace(/\s+/g, ' ');
  check(`${fam}: T-UI-40: a new peer's window is called "New WireGuard peer" (${ntitle})`, /New WireGuard peer(?!s)/.test(ntitle), ntitle);
  await closeAll();
  const eid = await open({ kind: 'object', path: '/interface/wireguard/peer', row: 'alpha' });
  await visible(page, `[data-winid="${eid}"] [data-testid="win-title"]`, 10000);
  await wait(800);
  const etitle = ((await win(eid).getByTestId('win-title').first().innerText()) ?? '').replace(/\s+/g, ' ');
  check(`${fam}: T-UI-40: control: an existing peer's window keeps the plural of the menu's name (${etitle})`, /WireGuard peers/.test(etitle), etitle);
  await closeAll();

  page.off('response', onResp);
  page.off('request', onReq);
  await page.evaluate(() => window.__fw.push.off(false));
  await wait(2500);
}

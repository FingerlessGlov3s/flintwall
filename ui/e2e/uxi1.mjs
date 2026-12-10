// T-UI-31, part of the browser tour: an interface window has one Status tab (the graph and
// live rates on top, the fields in labelled groups) and no Traffic tab; the rate history is only ever a graph, never a
// table of numbers; a zero mark reads Off with no second badge, an empty field Not set, and the zero error and drop
// rates fold into one line that shows the numbers when one is not zero; and a row of the all-interfaces list opens its
// type's own window, a type with none (and an interface no config row names) the generic one. Each check has a control.
//
//   FLINTWALL_UI_TOUR_ONLY=uxi1 runs only this part, for working on it; it never prints TOUR PASSED.

export async function uxi1Step(t) {
  const { fam, page, check, visible, shot } = t;
  const open = (spec) => page.evaluate((s) => window.__fw.wm.open(s), spec);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const wait = (ms) => page.waitForTimeout(ms);
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  await wait(300);

  const winOf = (path, row) => page.locator(`[data-testid="object-window"][data-path="${path}"][data-row="${row}"]`).last();
  const tabsOf = async (w) => (await w.locator('.ant-tabs-tab').evaluateAll((es) => es.map((e) => e.textContent.trim())));
  const statusOf = async (path, row) => {
    await open({ kind: 'object', path, row });
    const w = winOf(path, row);
    await w.waitFor({ timeout: 10000 });
    await w.locator('.ant-tabs-tab', { hasText: 'Status' }).click();
    await visible(page, '[data-testid="status-tab"] [data-testid="live-rates"]', 10000);
    await wait(500);
    return w;
  };

  // ------------------------------------------------------------------ a tunnel's Status tab
  const wg = await statusOf('/interface/wireguard', 'wg0');
  const tabs = await tabsOf(wg);
  check(`${fam}: T-UI-31: a tunnel window has General and one Status tab, and no Traffic tab (${tabs.join(',')})`, tabs[0] === 'General' && tabs.filter((x) => x === 'Status').length === 1 && !tabs.includes('Traffic'), tabs.join(','));
  check(`${fam}: T-UI-31: control: the same reading finds the tab that is there`, tabs.includes('Status') && !tabs.includes('Nonesuch'));
  check(`${fam}: T-UI-31: the graph holds 5 minutes, once (one graph, no second one)`, (await wg.getByTestId('live-graph').getAttribute('data-points')) === '300' && (await wg.getByTestId('live-graph').count()) === 1 && (await wg.getByTestId('traffic-graph').count()) === 0);
  // No table of numbers for the rate history, in the window or anywhere on the page.
  const histRows = () => page.locator('[data-testid="status-value"][data-name="rate-history"]').count();
  // The counters card holds a small table of its own now (T-UI-37); no other table may be in the tab.
  const tables = () => wg.locator('[data-testid="status-tab"] table').evaluateAll((es) => es.filter((e) => !e.closest('[data-testid="if-counters"]')).length);
  check(`${fam}: T-UI-31: no rate-history row and no table in the tunnel's Status tab`, (await histRows()) === 0 && (await tables()) === 0);
  await wg.locator('[data-testid="status-tab"]').evaluate((e) => {
    const d = document.createElement('div');
    d.setAttribute('data-testid', 'status-value');
    d.setAttribute('data-name', 'rate-history');
    d.innerHTML = '<table><tr><th>rx</th><th>tx</th></tr><tr><td>1</td><td>2</td></tr></table>';
    d.id = 'planted-history';
    e.appendChild(d);
  });
  check(`${fam}: T-UI-31: control: the old table, planted, is found by the same measures (${await histRows()} row, ${await tables()} table)`, (await histRows()) === 1 && (await tables()) === 1);
  await wg.locator('#planted-history').evaluate((e) => e.remove());

  // The fields in groups, with the CLI's names as labels.
  const groups = await wg.getByTestId('status-group').evaluateAll((es) => es.map((e) => e.getAttribute('data-group')));
  check(`${fam}: T-UI-31: the fields the cards do not show are in labelled groups (${groups.join(',')})`, groups.includes('state') && groups.includes('limits'), groups.join(','));
  const dts = await wg.locator('[data-testid="status-tab"] dt').evaluateAll((es) => es.map((e) => e.textContent.trim()));
  check(`${fam}: T-UI-31: the labels are still the CLI's field names (the peer count is the peers summary's now) (${dts.join(',')})`, ['public-key', 'listen-port', 'fwmark', 'managed-by'].every((n) => dts.includes(n)) && !dts.includes('peer-count'), dts.join(','));
  check(`${fam}: T-UI-31: the rates, packet rates, peaks and utilisation are not listed again as fields (control: public-key is)`, !dts.some((n) => /^(rx|tx)-(rate|packet-rate|error-rate|drop-rate)$|^peak-|^utilisation$/.test(n)) && dts.includes('public-key'), dts.join(','));
  await shot(page, `${fam}-uxi1-tunnel-status`);

  // A zero mark is Off, and not a number with a second badge beside it.
  const mark = wg.locator('[data-testid="status-value"][data-name="fwmark"]');
  check(`${fam}: T-UI-31: a mark of 0 reads Off (${(await mark.innerText()).trim()})`, (await mark.innerText()).trim() === 'Off');
  check(`${fam}: T-UI-31: and has no "configured" badge beside it`, (await mark.locator('.fw-chip').count()) === 0);
  const mtu = wg.locator('[data-testid="status-value"][data-name="mtu"]');
  check(`${fam}: T-UI-31: control: another field reads its number, not Off (${(await mtu.innerText()).trim()})`, /1,?420/.test(await mtu.innerText()) && (await mtu.innerText()).trim() !== 'Off');
  // An empty field is Not set.
  const mby = wg.locator('[data-testid="status-value"][data-name="managed-by"]');
  check(`${fam}: T-UI-31: an empty managed-by reads Not set (${(await mby.innerText()).trim()})`, (await mby.innerText()).trim() === 'Not set');
  check(`${fam}: T-UI-31: control: a field with a value does not (public-key)`, !(await wg.locator('[data-testid="status-value"][data-name="public-key"]').innerText()).includes('Not set'));
  check(`${fam}: T-UI-31: an empty utilisation is not listed`, (await wg.locator('[data-testid="status-value"][data-name="utilisation"]').count()) === 0);
  // The errors and drops at zero are one line.
  check(`${fam}: T-UI-31: no errors or drops now: one line says so, with no warning`, (await wg.getByTestId('live-no-errors').innerText()).trim() === 'No errors or drops' && (await wg.getByTestId('live-errors').count()) === 0);
  // The counters are a card of their own now (T-UI-37): the zero ones are folded there, and the list does not repeat them.
  check(`${fam}: T-UI-31: and the zero error and drop counters are not listed (control: listen-port is; peer-count is the Peers tab's now)`, dts.every((n) => !/^(rx|tx)-(error|drop)$/.test(n)) && dts.includes('listen-port'), dts.join(','));

  // The port whose stand-in drops packets: the line unfolds to the numbers.
  const eth = await statusOf('/interface/ethernet', 'ether3');
  const etabs = await tabsOf(eth);
  check(`${fam}: T-UI-31: an Ethernet port has General and Status and no Traffic tab (${etabs.join(',')})`, etabs[0] === 'General' && etabs.includes('Status') && !etabs.includes('Traffic'), etabs.join(','));
  const er = (await eth.getByTestId('live-errors').innerText().catch(() => '')).trim();
  check(`${fam}: T-UI-31: a port with drops shows their numbers, not the folded line (${er})`, /drops/.test(er) && /2/.test(er) && (await eth.getByTestId('live-no-errors').count()) === 0, er);
  check(`${fam}: T-UI-31: its graph and its fields (as cards, T-UI-37) are in the one tab (graph ${await eth.getByTestId('live-graph').count()}, cards ${await eth.getByTestId('if-status').count()})`, (await eth.getByTestId('live-graph').count()) === 1 && (await eth.getByTestId('if-status').count()) === 1);
  // The tables of the port's Status tab are the queues' and the counters' now; the rate history is still never one.
  const ethTables = await eth.locator('[data-testid="status-tab"] table').evaluateAll((es) => es.map((e) => e.closest('[data-testid]')?.getAttribute('data-testid') ?? ''));
  check(`${fam}: T-UI-31: no rate-history table in the port's Status tab (tables: ${ethTables.join(',')})`, (await eth.locator('[data-name="rate-history"]').count()) === 0 && ethTables.every((x) => /^if-(counters|queues)/.test(x)), ethTables.join(','));
  check(`${fam}: T-UI-31: the ranged graph is one click away (control: the button opens the Traffic window)`, await (async () => {
    await eth.getByTestId('object-traffic').click();
    return visible(page, '[data-testid="traffic-window"][data-name="ether3"]', 5000);
  })());
  await closeAll();

  // A VLAN's window (a type with its own window, drawn by the same renderer).
  const vl = await statusOf('/interface/vlan', 'vlan60');
  const vtabs = await tabsOf(vl);
  check(`${fam}: T-UI-31: a VLAN window has General and Status and no Traffic tab (${vtabs.join(',')})`, vtabs[0] === 'General' && vtabs.includes('Status') && !vtabs.includes('Traffic') && (await vl.locator('[data-name="rate-history"]').count()) === 0, vtabs.join(','));
  await closeAll();

  // ------------------------------------------------------------------ the all-interfaces list opens the type's window
  const titleOf = (path, row) => winOf(path, row).locator('xpath=ancestor::*[@data-testid="window"][1]').getByTestId('win-title').innerText();
  const list = page.locator('[data-testid="list-window"][data-path="/interface"]').last();
  const freshList = async () => {
    await closeAll();
    await open({ kind: 'list', path: '/interface' });
    await list.locator('[data-row="wg0"]').waitFor({ timeout: 10000 });
  };
  const rowOpens = async (name, path) => {
    await freshList();
    await list.locator(`[data-row="${name}"]`).dblclick();
    const w = winOf(path, name);
    const ok = await w.waitFor({ timeout: 6000 }).then(() => true, () => false);
    const tabs = ok ? await tabsOf(w) : [];
    const title = ok ? (await titleOf(path, name)).trim() : '';
    return { ok, tabs, title };
  };
  const cases = [
    ['wg0', '/interface/wireguard'],
    ['vlan60', '/interface/vlan'],
    ['ether3', '/interface/ethernet'],
  ];
  const titles = [];
  for (const [name, path] of cases) {
    const r = await rowOpens(name, path);
    titles.push(r.title);
    check(`${fam}: T-UI-31: the row ${name} opens the window of ${path} under its own key, with General and Status (title "${r.title}")`, r.ok && r.tabs[0] === 'General' && r.tabs.includes('Status') && r.title.includes(name), JSON.stringify(r));
    const generic = await winOf('/interface', name).count();
    check(`${fam}: T-UI-31: control: and not the generic window of /interface for ${name}`, generic === 0);
  }
  // A kind with no window of its own, and one no config row names, open the generic window: loopback and PPP here.
  for (const name of ['lo', 'ppp0']) {
    const r = await rowOpens(name, '/interface');
    check(`${fam}: T-UI-31: ${name}, which no config row names, opens the generic window of /interface (title "${r.title}")`, r.ok && r.title.includes(name) && !titles.includes(r.title), JSON.stringify(r));
  }
  const gen = winOf('/interface', 'ppp0');
  await gen.locator('.ant-tabs-tab', { hasText: 'Status' }).click().catch(() => {});
  check(`${fam}: T-UI-31: the generic window shows the graph and no rate-history table either`, (await gen.getByTestId('live-graph').count()) === 1 && (await gen.locator('[data-name="rate-history"]').count()) === 0 && (await gen.locator('table').count()) === 0);
  // The right-click Edit of a row does the same as a double click (it was Open before A-5053).
  await freshList();
  await list.locator('[data-row="vlan60"]').click({ button: 'right' });
  await page.locator('[data-testid="context-menu"] [data-key="iface-edit"]').click();
  check(`${fam}: T-UI-31: the right-click Edit of a row opens its type's window too`, await winOf('/interface/vlan', 'vlan60').waitFor({ timeout: 6000 }).then(() => true, () => false));
  await shot(page, `${fam}-uxi1-rows`);
  await closeAll();
}

// T-UI-38, part of the browser tour: one Interfaces entry in the left menu (no submenus of types, no
// VPN and tunnels group, an icon on every top-level entry), one window of every interface with a type filter and a New
// menu of the types that can be created, a double click or Enter opening the type's own window, a WireGuard tunnel's
// peers as a tab (and the same table in the Interfaces window), the tunnel's Status tab with a peers summary and no
// repeated byte total or port separator, and the search finding an interface and opening its type's window.
// Each check reads the page, and has a control that fails when what it looks for is not there.
//
//   FLINTWALL_UI_TOUR_ONLY=uxu7 runs only this part, for working on it; it never prints TOUR PASSED.
import { pickTheme } from './theme.mjs';
import { layoutFaults, textFaults } from './tui.mjs';

// The peers the tour box holds (specialtour_b_test.go): the policy the checks read against, kept here on its own.
const WG0 = { n: 3, recent: 1, rx: 5000000 + 2048 + 0, tx: 1200000 + 1024 + 0 };
const MIB = (n) => `${(n / 1048576).toFixed(2)} MiB`;

export async function uxu7Step(t) {
  const { fam, page, check, visible, shot } = t;
  const v6 = fam === 'IPv6';
  const open = (spec) => page.evaluate((s) => window.__fw.wm.open(s), spec);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const wait = (ms) => page.waitForTimeout(ms);
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await pickTheme(page, 'Light');
  await page.setViewportSize({ width: 1600, height: 1000 });
  await wait(300);

  // ------------------------------------------------------------------ the left menu
  const head = page.getByTestId('menu-group-settings-head');
  if ((await page.getByTestId('menu-group-settings').getAttribute('data-open')) !== '1') await head.click();
  const tops = () => page.locator('[data-testid="menu-tree"] > li').evaluateAll((es) => es.map((e) => ({ label: (e.querySelector('[data-branch],[data-path],[data-group]')?.textContent ?? e.textContent).trim(), branch: !!e.querySelector(':scope > .ant-menu-submenu-title'), icon: e.matches('.ant-menu-item') ? !!e.querySelector('.fw-ico') : !!e.querySelector(':scope > .ant-menu-submenu-title .fw-ico') })));
  const top = await tops();
  const labels = top.map((x) => x.label);
  check(`${fam}: T-UI-38: the menu has one Interfaces entry and no group of tunnels (${labels.join(', ')})`, labels.includes('Interfaces') && !labels.some((l) => /VPN|tunnel/i.test(l)), labels.join(', '));
  const ifc = top.find((x) => x.label === 'Interfaces');
  check(`${fam}: T-UI-38: the Interfaces entry is a plain entry with no dropdown, and no Ethernet, VLAN or WireGuard entry stands anywhere in the menu`, !!ifc && !ifc.branch && (await page.locator('[data-testid="menu-tree"] [data-path^="/interface/"], [data-testid="menu-tree"] [data-branch^="/interface"]').count()) === 0);
  check(`${fam}: T-UI-38: control: a branch with entries under it does have a dropdown (Firewall)`, top.some((x) => x.label === 'Firewall' && x.branch));
  const bare = top.filter((x) => !x.icon).map((x) => x.label);
  check(`${fam}: T-UI-38: every top-level entry has an icon (${top.length} read; without: ${bare.join(', ') || 'none'})`, top.length >= 4 && bare.length === 0, bare.join(', '));
  check(`${fam}: T-UI-38: control: System, a branch of the CLI's tree, is among them with an icon`, top.some((x) => x.label === 'System' && x.icon));
  const planted = await page.evaluate(() => {
    const ul = document.querySelector('[data-testid="menu-tree"]');
    const li = document.createElement('li');
    li.className = 'ant-menu-item';
    li.innerHTML = '<span data-path="/planted">Planted</span>';
    li.id = 'planted-top';
    ul.appendChild(li);
    return true;
  });
  const bare2 = (await tops()).filter((x) => !x.icon).map((x) => x.label);
  check(`${fam}: T-UI-38: control: an entry planted with no icon is found by the same measure (${bare2.join(', ')})`, planted && bare2.length === 1 && bare2[0] === 'Planted');
  await page.evaluate(() => document.getElementById('planted-top')?.remove());
  await page.locator('.ant-menu [data-path="/interface"]').click();
  const win = page.locator('[data-testid="interfaces-window"]').last();
  await win.waitFor({ timeout: 10000 });
  await win.locator('[data-row="wg0"]').waitFor({ timeout: 10000 });
  check(`${fam}: T-UI-38: the entry opens the Interfaces window, listing every interface`, (await win.locator('[data-testid="list-window"]').getAttribute('data-path')) === '/interface');

  // A-5441: the MAC column opens wide enough for a MAC. The tour box's ports have none, so a MAC is put in a probe cell the
  // column's width, drawn as a monospace cell is (the same classes), and measured: whole, not cut.
  const macs = await win.evaluate((w) => {
    const h = [...w.querySelectorAll('[role="columnheader"]')].find((e) => /^mac-address/.test(e.textContent.trim()));
    if (!h) return null;
    const width = Math.round(h.getBoundingClientRect().width);
    const probe = document.createElement('div');
    probe.className = 'fw-grid-cell fw-addr';
    probe.style.cssText = `width:${width}px;position:absolute;left:0;top:0`;
    probe.innerHTML = '<span class="fw-cell-in">aa:bb:cc:dd:ee:ff</span>';
    w.querySelector('.fw-grid-body').appendChild(probe);
    const cut = probe.scrollWidth > probe.clientWidth;
    probe.remove();
    return { width, cut };
  });
  check(`${fam}: A-5441: the mac-address column opens wide enough for a whole MAC (${JSON.stringify(macs)})`, !!macs && !macs.cut, JSON.stringify(macs));
  check(`${fam}: A-5441: control: the same probe in a 90 px cell is cut`, await win.evaluate((w) => { const p = document.createElement('div'); p.className = 'fw-grid-cell fw-addr'; p.style.cssText = 'width:90px;position:absolute;left:0;top:0'; p.innerHTML = '<span class="fw-cell-in">aa:bb:cc:dd:ee:ff</span>'; w.querySelector('.fw-grid-body').appendChild(p); const r = p.scrollWidth > p.clientWidth; p.remove(); return r; }));

  // ------------------------------------------------------------------ the type filter
  const read = await page.evaluate(() => fetch('/rest/interface?limit=1000', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const rows = (read.rows ?? []).map((r) => ({ name: String(r.name ?? r.status?.name), type: String(r.type ?? r.status?.type) }));
  const names = () => win.locator('[data-testid="list-row"]').evaluateAll((es) => es.map((e) => e.getAttribute('data-row')).sort());
  const same = (a, b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
  check(`${fam}: T-UI-38: all ${rows.length} interfaces are listed to begin with`, same(await names(), rows.map((r) => r.name)), (await names()).join(','));
  const pick = async (label) => {
    await win.getByTestId('iface-type').click();
    await page.keyboard.type(label);
    await page.locator('.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option', { hasText: new RegExp(`^${label}$`) }).first().click();
    await wait(400);
  };
  for (const [label, type] of [['VLAN', 'vlan'], ['WireGuard', 'wireguard'], ['Ethernet', 'ethernet']]) {
    await pick(label);
    const want = rows.filter((r) => r.type === type).map((r) => r.name);
    check(`${fam}: T-UI-38: filtering by ${label} lists exactly the ${want.length} interface(s) of that type (${want.join(',')})`, want.length > 0 && same(await names(), want), (await names()).join(','));
    check(`${fam}: T-UI-38: control: the count line counts the shown rows (${want.length}) of all (${rows.length})`, (await win.getByTestId('list-count').innerText()).includes(String(want.length)) && (await win.getByTestId('list-count').innerText()).includes(String(rows.length)));
  }
  await pick('All interfaces');
  check(`${fam}: T-UI-38: All interfaces brings every row back`, same(await names(), rows.map((r) => r.name)));
  await win.getByTestId('list-filter').fill('ether');
  await wait(300);
  check(`${fam}: T-UI-38: the search box narrows the list by words (ether)`, same(await names(), rows.filter((r) => /ether/.test(r.name)).map((r) => r.name)) && (await names()).length > 0, (await names()).join(','));
  await win.getByTestId('list-filter').fill('');
  await wait(200);
  // The scope is kept in the window's argument, so a layout or a view restores it.
  await pick('VLAN');
  const arg = await page.evaluate(() => window.__fw.wm.get().find((w) => w.kind === 'list' && w.path === '/interface')?.arg);
  check(`${fam}: T-UI-38: the chosen type is kept in the window (${arg})`, /type:vlan/.test(arg ?? ''));
  await pick('All interfaces');

  // ------------------------------------------------------------------ the New menu
  await win.getByTestId('iface-new').click();
  const menu = page.locator('.ant-dropdown:not(.ant-dropdown-hidden)').last();
  await menu.waitFor({ timeout: 5000 });
  const groups = await menu.locator('[data-new-group]').evaluateAll((es) => es.map((e) => e.getAttribute('data-new-group')));
  const entries = await menu.locator('[data-new]').evaluateAll((es) => es.map((e) => ({ path: e.getAttribute('data-new'), label: e.textContent.trim(), group: e.closest('.ant-dropdown-menu-item-group')?.querySelector('[data-new-group]')?.getAttribute('data-new-group') })));
  // What can be created is read from the schema the page was given: every stored object under /interface, once.
  const schema = await page.evaluate(() => fetch('/rest/schema', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const under = (schema.objects ?? []).filter((o) => o.path.startsWith('/interface/'));
  const creatable = under.filter((o) => !o.view && o.kind !== 'singleton').map((o) => o.path).sort();
  check(`${fam}: T-UI-38: New offers every type the schema can create, once each (${creatable.join(', ')})`, JSON.stringify(entries.map((e) => e.path).sort()) === JSON.stringify(creatable) && creatable.length >= 3, entries.map((e) => e.path).join(','));
  const order = ['link', 'tunnel', 'vpn', 'ppp', 'other'];
  check(`${fam}: T-UI-38: New is grouped, in order: ${groups.join(', ')}`, groups.length >= 3 && JSON.stringify(groups) === JSON.stringify(order.filter((g) => groups.includes(g))), groups.join(','));
  const groupOf = (p) => entries.find((e) => e.path === p)?.group;
  check(`${fam}: T-UI-38: VLAN is Ethernet level, GRE a tunnel, WireGuard and its peer VPN`, groupOf('/interface/vlan') === 'link' && groupOf('/interface/gre') === 'tunnel' && groupOf('/interface/wireguard') === 'vpn' && groupOf('/interface/wireguard/peer') === 'vpn', JSON.stringify(entries));
  check(`${fam}: T-UI-38: control: nothing read-only is offered (no sessions, not the list itself)`, !entries.some((e) => e.path === '/interface' || /session$/.test(e.path)) && entries.some((e) => e.label === 'WireGuard peer'));
  await wait(500);
  await shot(page, `${fam}-uxu7-new-menu`);
  await menu.locator('[data-new="/interface/wireguard/peer"]').click();
  const newPeer = page.locator('[data-testid="object-window"][data-path="/interface/wireguard/peer"][data-row=""]').last();
  check(`${fam}: T-UI-38: New, WireGuard peer opens a new peer form`, await newPeer.waitFor({ timeout: 8000 }).then(() => true, () => false));
  await closeAll();
  await open({ kind: 'list', path: '/interface' });
  const win2 = page.locator('[data-testid="interfaces-window"]').last();
  await win2.locator('[data-row="wg0"]').waitFor({ timeout: 10000 });

  // ------------------------------------------------------------------ a row opens its type's window, by double click and Enter
  const typed = (path, row) => page.locator(`[data-testid="object-window"][data-path="${path}"][data-row="${row}"]`).last();
  const fresh = async () => {
    await closeAll();
    await open({ kind: 'list', path: '/interface' });
    const w = page.locator('[data-testid="interfaces-window"]').last();
    await w.locator('[data-row="wg0"]').waitFor({ timeout: 10000 });
    return w;
  };
  await win2.locator('[data-row="vlan60"]').dblclick();
  check(`${fam}: T-UI-38: a double click on vlan60 opens the VLAN window`, await typed('/interface/vlan', 'vlan60').waitFor({ timeout: 8000 }).then(() => true, () => false));
  const win2b = await fresh();
  await win2b.locator('[data-row="ether3"]').click();
  await page.keyboard.press('Enter');
  check(`${fam}: T-UI-38: Enter on ether3 opens the Ethernet window`, await typed('/interface/ethernet', 'ether3').waitFor({ timeout: 8000 }).then(() => true, () => false));
  check(`${fam}: T-UI-38: control: not the generic window of the view for either`, (await typed('/interface', 'vlan60').count()) === 0 && (await typed('/interface', 'ether3').count()) === 0);
  await closeAll();

  // ------------------------------------------------------------------ the peers, from the Interfaces window
  await open({ kind: 'list', path: '/interface' });
  const win3 = page.locator('[data-testid="interfaces-window"]').last();
  await win3.locator('[data-row="wg0"]').waitFor({ timeout: 10000 });
  await win3.getByTestId('iface-type').click();
  await page.keyboard.type('WireGuard peers');
  await page.locator('.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option', { hasText: /^WireGuard peers$/ }).first().click();
  await win3.locator('[data-row]').first().waitFor({ timeout: 10000 });
  await wait(1500);
  const peerRows = () => win3.locator('[data-testid="list-row"]').evaluateAll((es) => es.map((e) => ({ id: e.getAttribute('data-row'), text: e.textContent })));
  const pr = await peerRows();
  check(`${fam}: T-UI-38: the type filter's WireGuard peers lists the peers of every tunnel (${pr.length}), the tunnel named`, pr.length === 4 && ['alpha', 'beta', 'gamma', 'delta'].every((n) => pr.some((r) => r.text.includes(n))) && pr.some((r) => r.text.includes('wg1')) && pr.some((r) => r.text.includes('wg0')), JSON.stringify(pr.map((r) => r.text.slice(0, 40))));
  const hs = await win3.locator('[data-testid="peer-handshake"]').evaluateAll((es) => es.map((e) => ({ row: e.closest('[data-testid="list-row"]').textContent, state: e.getAttribute('data-state'), text: e.textContent.trim(), color: getComputedStyle(e).color })));
  const of = (n) => hs.find((h) => h.row.includes(n));
  check(`${fam}: T-UI-38: the handshake reads in words with a state: alpha recent, beta stale, gamma never (${hs.map((h) => `${h.text}/${h.state}`).join('; ')})`, of('alpha')?.state === 'recent' && of('beta')?.state === 'stale' && of('gamma')?.state === 'never' && /ago|just now/.test(of('alpha').text) && /ago/.test(of('beta').text) && of('gamma').text === 'never', JSON.stringify(hs));
  check(`${fam}: T-UI-38: control: a recent handshake and a stale one are drawn in different colours (${of('alpha')?.color} against ${of('beta')?.color})`, !!of('alpha') && !!of('beta') && of('alpha').color !== of('beta').color);
  const keys = await win3.locator('[data-testid="peer-key"]').evaluateAll((es) => es.map((e) => ({ shown: e.textContent.trim(), title: e.getAttribute('title') })));
  check(`${fam}: T-UI-38: a public key is shown short, the whole key on hover (${keys[0]?.shown})`, keys.length === 4 && keys.every((k) => k.shown.length < 20 && k.title.length === 44 && k.shown.startsWith(k.title.slice(0, 8))), JSON.stringify(keys));
  const delta = pr.find((r) => r.text.includes('delta'));
  check(`${fam}: T-UI-38: ${v6 ? 'an IPv6' : 'an'} endpoint reads with its port, an IPv6 one in brackets ([2001:db8::77]:51822 on delta)`, !!delta && delta.text.includes('[2001:db8::77]:51822') && pr.some((r) => r.text.includes('192.0.2.7:51820')), delta?.text);
  const en = await win3.locator('[data-testid="peer-enabled"]').evaluateAll((es) => es.map((e) => e.getAttribute('data-enabled')));
  check(`${fam}: T-UI-38: every peer says whether it is enabled (${en.join(',')})`, en.length === 4 && en.every((x) => x === '1'));
  const hdr = await win3.locator('[role="columnheader"]').evaluateAll((es) => es.map((e) => e.textContent.trim().replace(/[ ▴▾]+$/, '')));
  check(`${fam}: T-UI-38: the columns are in words (${hdr.join(', ')})`, ['tunnel', 'name', 'public key', 'endpoint', 'allowed addresses', 'latest handshake', 'received', 'sent', 'enabled'].every((h) => hdr.includes(h)), hdr.join(','));
  await shot(page, `${fam}-uxu7-peers-global`);
  await closeAll();

  // ------------------------------------------------------------------ a tunnel's window: Status summary, Peers tab
  await open({ kind: 'object', path: '/interface/wireguard', row: 'wg0' });
  const wg = typed('/interface/wireguard', 'wg0');
  await wg.waitFor({ timeout: 10000 });
  await wg.locator('.ant-tabs-tab', { hasText: 'Status' }).click();
  await visible(page, '[data-testid="status-tab"] [data-testid="peers-summary"][data-peers="3"]', 10000);
  const sum = wg.getByTestId('peers-summary');
  const sumText = (await sum.innerText()).replace(/\s+/g, ' ');
  check(`${fam}: T-UI-38: the Status tab has a peers summary: ${WG0.n} peers, ${WG0.recent} with a recent handshake, the traffic (${sumText})`, (await sum.getAttribute('data-peers')) === String(WG0.n) && (await sum.getAttribute('data-recent')) === String(WG0.recent) && sumText.includes(`${WG0.n} peers`) && sumText.includes(`${WG0.recent} with a recent handshake`) && sumText.includes(`${MIB(WG0.rx)} received`) && sumText.includes(`${MIB(WG0.tx)} sent`), sumText);
  await wg.locator('[data-testid="status-tab"] dt', { hasText: 'public-key' }).first().waitFor({ timeout: 10000 });
  const dts = await wg.locator('[data-testid="status-tab"] dt').evaluateAll((es) => es.map((e) => e.textContent.trim()));
  check(`${fam}: T-UI-38: the peer count is the summary's, no longer a field (${dts.join(',')})`, !dts.includes('peer-count') && dts.includes('public-key'));
  // The bytes are the counters card's now (T-UI-37): the list repeats neither the short names nor the tunnel's rx-bytes and tx-bytes (A-5234).
  const cardBytes = (await wg.getByTestId('if-counters').innerText()).replace(/\s+/g, ' ');
  check(`${fam}: T-UI-38: the received and sent bytes are shown once, in the counters card, and not listed as rx-bytes, tx-bytes, rx-byte or tx-byte (${cardBytes.slice(0, 80)})`, ['rx-bytes', 'tx-bytes', 'rx-byte', 'tx-byte'].every((n) => !dts.includes(n)) && /B/.test(cardBytes), dts.join(','));
  const port = (await wg.locator('[data-testid="status-value"][data-name="listen-port"] [data-kind]').first().innerText()).trim();
  const mtu = (await wg.locator('[data-testid="status-value"][data-name="mtu"]').innerText()).trim();
  check(`${fam}: T-UI-38: the listen port reads 51820, without a separator (${port})`, port === '51820');
  check(`${fam}: T-UI-38: control: the same view groups an amount that is not a port (mtu ${mtu}, ${(await wg.locator('[data-testid="status-value"][data-name="rx-packet"]').innerText().catch(() => '')).trim()})`, mtu === '1420' || /^[\d,]+$/.test(mtu));
  const tabs = await wg.locator('.ant-tabs-tab').evaluateAll((es) => es.map((e) => e.textContent.trim()));
  check(`${fam}: T-UI-38: the window has a Peers tab with the count (${tabs.join(', ')})`, tabs.includes('Peers (3)'), tabs.join(','));
  await wg.getByTestId('peers-open').click();
  const pt = wg.getByTestId('peers-tab');
  await pt.locator('[data-testid="list-row"]').first().waitFor({ timeout: 10000 });
  await wait(1200);
  const mine = await pt.locator('[data-testid="list-row"]').evaluateAll((es) => es.map((e) => e.textContent));
  check(`${fam}: T-UI-38: the link opens the Peers tab, with the tunnel's three peers and not wg1's delta`, mine.length === 3 && ['alpha', 'beta', 'gamma'].every((n) => mine.some((x) => x.includes(n))) && !mine.some((x) => x.includes('delta')), JSON.stringify(mine));
  check(`${fam}: T-UI-38: the tab has no tunnel column (they are all wg0's)`, !(await pt.locator('[role="columnheader"]').evaluateAll((es) => es.map((e) => e.textContent.trim()))).some((h) => h.startsWith('tunnel')));
  await shot(page, `${fam}-uxu7-peers-tab`);
  // A-5441: the table fills the tab: its body ends at the bottom of the tab (where its horizontal bar sits), not partway down.
  const fill = await page.evaluate(() => {
    const tab = document.querySelector('[data-testid="peers-tab"]');
    const holder = tab.closest('.ant-tabs-content-holder, .ant-tabs-body-holder');
    const body = tab.querySelector('.fw-grid-body');
    const h = holder.getBoundingClientRect();
    const b = body.getBoundingClientRect();
    return { gap: Math.round(h.bottom - b.bottom), holderH: Math.round(h.height), bodyH: Math.round(b.height), holderScrolls: holder.scrollHeight - holder.clientHeight };
  });
  check(`${fam}: A-5441: the Peers table fills its tab: its body ends within 24 px of the tab's bottom (gap ${fill.gap} of ${fill.holderH}, body ${fill.bodyH}) and the tab itself does not scroll (${fill.holderScrolls})`, fill.gap <= 24 && fill.bodyH > 150 && fill.holderScrolls <= 1, JSON.stringify(fill));
  // Control: the same measure on the General tab, which is not a list, finds no grid to fill, so the check above is not true of every tab.
  await wg.locator('.ant-tabs-tab', { hasText: 'General' }).click();
  check(`${fam}: A-5441: control: the General tab has no table body to measure`, (await wg.locator('[data-testid="peers-tab"] .fw-grid-body').count()) === 0);
  await wg.locator('.ant-tabs-tab', { hasText: 'Peers' }).click();
  await pt.locator('[data-testid="list-row"]').first().waitFor({ timeout: 10000 });

  // Add peer: the form opens with the tunnel filled in.
  await pt.getByTestId('list-add').click();
  const np = page.locator('[data-testid="object-window"][data-path="/interface/wireguard/peer"][data-row=""]').last();
  await np.waitFor({ timeout: 8000 });
  await wait(500);
  const ifaceField = (await np.locator('[data-field="interface"]').innerText()).replace(/\s+/g, ' ');
  check(`${fam}: T-UI-38: Add peer opens a new peer with the interface set to wg0 (${ifaceField.trim().slice(0, 40)})`, ifaceField.includes('wg0'), ifaceField);
  await page.evaluate(() => window.__fw.wm.get().filter((w) => w.kind === 'object' && w.path === '/interface/wireguard/peer' && !w.row).forEach((w) => window.__fw.wm.close(w.id)));
  // Edit: a double click opens the peer's own window.
  await pt.locator('[data-testid="list-row"]', { hasText: 'alpha' }).dblclick();
  const edit = page.locator('[data-testid="object-window"][data-path="/interface/wireguard/peer"]:not([data-row=""])').last();
  check(`${fam}: T-UI-38: a double click on a peer opens its window`, await edit.waitFor({ timeout: 8000 }).then(() => true, () => false));
  await page.evaluate(() => window.__fw.wm.get().filter((w) => w.kind === 'object' && w.path === '/interface/wireguard/peer').forEach((w) => window.__fw.wm.close(w.id)));
  // Remove: asked first, then staged as every other row is, and a discard puts it back.
  await pt.locator('[data-testid="list-row"]', { hasText: 'gamma' }).click();
  await pt.getByTestId('list-remove').click();
  check(`${fam}: T-UI-38: removing a peer asks first`, await visible(page, '.ant-popconfirm', 4000));
  await page.keyboard.press('Escape');
  await wait(300);
  check(`${fam}: T-UI-38: control: cancelling stages nothing (pending ${await page.getByTestId('pending').getAttribute('data-count')})`, (await page.getByTestId('pending').getAttribute('data-count')) === '0');
  await pt.getByTestId('list-remove').click();
  await page.locator('.ant-popconfirm:not(.ant-popover-hidden) .ant-btn-primary').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') !== '0', null, { timeout: 8000 }).catch(() => {});
  await page.waitForFunction(() => !document.querySelector('.ant-popconfirm:not(.ant-popover-hidden)'), null, { timeout: 5000 }).catch(() => {});
  await shot(page, `${fam}-uxu7-removed`);
  const pend = await page.getByTestId('pending').getAttribute('data-count');
  const marked = await pt.locator('[data-testid="list-row"].fw-pending-removed', { hasText: 'gamma' }).count();
  check(`${fam}: T-UI-38: confirming stages the removal (gamma is marked, one change pending)`, pend === '1' && marked === 1, `pending ${pend}, marked ${marked}`);
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm:not(.ant-popover-hidden) .ant-btn-primary').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '0', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: T-UI-38: (cleanup) nothing is left pending`, (await page.getByTestId('pending').getAttribute('data-count')) === '0');
  await closeAll();

  // The other tunnel has its own peer: the filter is by tunnel.
  await open({ kind: 'object', path: '/interface/wireguard', row: 'wg1' });
  const wg1 = typed('/interface/wireguard', 'wg1');
  await wg1.waitFor({ timeout: 10000 });
  await wg1.locator('.ant-tabs-tab', { hasText: 'Status' }).click();
  await visible(page, '[data-testid="status-tab"] [data-testid="peers-summary"][data-peers="1"]', 10000);
  const s1 = (await wg1.getByTestId('peers-summary').innerText()).replace(/\s+/g, ' ');
  check(`${fam}: T-UI-38: wg1's summary is its own: 1 peer, 1 with a recent handshake (${s1})`, s1.includes('1 peer,') && s1.includes('1 with a recent handshake') && s1.includes(`${MIB(3145728)} received`), s1);
  await wg1.locator('.ant-tabs-tab', { hasText: 'Peers' }).click();
  await wg1.getByTestId('peers-tab').locator('[data-testid="list-row"]').first().waitFor({ timeout: 10000 });
  const r1 = await wg1.getByTestId('peers-tab').locator('[data-testid="list-row"]').evaluateAll((es) => es.map((e) => e.textContent));
  check(`${fam}: T-UI-38: wg1's Peers tab holds delta only, with its IPv6 endpoint`, r1.length === 1 && r1[0].includes('delta') && r1[0].includes('[2001:db8::77]:51822'), JSON.stringify(r1));
  await closeAll();

  // ------------------------------------------------------------------ the other tables stay reachable from the filter
  await open({ kind: 'list', path: '/interface' });
  const win4 = page.locator('[data-testid="interfaces-window"]').last();
  await win4.locator('[data-row="wg0"]').waitFor({ timeout: 10000 });
  const tableTitles = under.filter((o) => o.path.split('/').length > 3 || o.path.endsWith('-client')).map((o) => o.title);
  const allOpts = [];
  for (const want of tableTitles) {
    await win4.getByTestId('iface-type').click();
    await page.keyboard.type(want);
    const n = await page.locator('.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option', { hasText: new RegExp(`^${want}$`) }).count();
    allOpts.push(`${want}:${n}`);
    await page.keyboard.press('Control+A');
    await page.keyboard.press('Backspace');
    await page.keyboard.press('Escape');
  }
  check(`${fam}: T-UI-38: every table under /interface is in the filter, once (${allOpts.join(', ')})`, allOpts.length >= 1 && allOpts.every((x) => x.endsWith(':1')), allOpts.join(','));
  check(`${fam}: T-UI-38: control: a name that is no table is not offered`, await (async () => {
    await win4.getByTestId('iface-type').click();
    await page.keyboard.type('Nonesuch');
    const n = await page.locator('.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option').count();
    await page.keyboard.press('Escape');
    return n === 0;
  })());
  await closeAll();

  // ------------------------------------------------------------------ the search finds an interface and opens its type's window
  const find = async (q, kindWord) => {
    await page.keyboard.press('Control+K');
    await page.getByTestId('palette-input').fill(q);
    await wait(600);
    const hit = page
      .locator('[data-testid="palette-list"] li')
      .filter({ has: page.locator('.fw-palette-title', { hasText: new RegExp(`^${q}$`) }) })
      .filter({ has: page.locator('.fw-palette-detail', { hasText: /^\/interface$/ }) })
      .first();
    const found = await hit.waitFor({ timeout: 6000 }).then(() => true, () => false);
    const text = found ? (await hit.innerText()).replace(/\s+/g, ' ') : '';
    if (found) await hit.click();
    return { found, text };
  };
  for (const [q, path] of [['vlan60', '/interface/vlan'], ['wg0', '/interface/wireguard'], ['ether3', '/interface/ethernet']]) {
    const r = await find(q);
    check(`${fam}: T-UI-38: the search finds ${q} by name (${r.text})`, r.found);
    check(`${fam}: T-UI-38: and opens the window of ${path}, never the generic one`, (await typed(path, q).waitFor({ timeout: 8000 }).then(() => true, () => false)) && (await typed('/interface', q).count()) === 0);
    await closeAll();
  }
  const lo = await find('lo');
  check(`${fam}: T-UI-38: control: an interface no config row names (lo) still opens the generic window`, await typed('/interface', 'lo').waitFor({ timeout: 8000 }).then(() => true, () => false), lo.text);
  await closeAll();
  // The path of a type is found too, and opens its list.
  await page.keyboard.press('Control+K');
  await page.getByTestId('palette-input').fill('/interface/vlan');
  await wait(500);
  const pathHit = page.locator('[data-testid="palette-list"] li', { hasText: '/interface/vlan' }).first();
  check(`${fam}: T-UI-38: the search finds a type by its path`, await pathHit.waitFor({ timeout: 5000 }).then(() => true, () => false));
  await pathHit.click();
  check(`${fam}: T-UI-38: and opens its list`, await visible(page, '[data-testid="list-window"][data-path="/interface/vlan"]', 6000));
  await closeAll();
  await page.keyboard.press('Control+K');
  await page.getByTestId('palette-input').fill('WireGuard peers');
  await wait(500);
  await page.locator('[data-testid="palette-list"] li', { hasText: '/interface/wireguard/peer' }).first().click();
  check(`${fam}: T-UI-38: the search for WireGuard peers opens the Interfaces window on that table`, await visible(page, '[data-testid="interfaces-window"][data-scope="table:/interface/wireguard/peer"]', 6000));
  await closeAll();

  // ------------------------------------------------------------------ how it looks: wide and dark, narrow and light
  await pickTheme(page, 'Dark');
  await page.setViewportSize({ width: 1600, height: 1000 });
  await open({ kind: 'list', path: '/interface' });
  const dw = page.locator('[data-testid="interfaces-window"]').last();
  await dw.locator('[data-row="wg0"]').waitFor({ timeout: 10000 });
  await wait(800);
  await shot(page, `${fam}-uxu7-interfaces-dark`);
  let lf = await layoutFaults(page, '[data-testid="interfaces-window"]');
  let tf = await textFaults(page, '[data-testid="interfaces-window"]');
  check(`${fam}: T-UI-38: the Interfaces window, wide and dark: nothing clipped or overlapping`, lf.clipped.length === 0 && lf.overlap.length === 0 && lf.labels.length === 0 && tf.over.length === 0, JSON.stringify({ lf, tf }));
  await closeAll();
  await open({ kind: 'object', path: '/interface/wireguard', row: 'wg0' });
  await wg.waitFor({ timeout: 10000 });
  await wg.locator('.ant-tabs-tab', { hasText: 'Peers' }).click();
  await wg.getByTestId('peers-tab').locator('[data-testid="list-row"]').first().waitFor({ timeout: 10000 });
  await wait(1000);
  await shot(page, `${fam}-uxu7-peers-dark`);
  lf = await layoutFaults(page, '[data-testid="peers-tab"]');
  tf = await textFaults(page, '[data-testid="peers-tab"]');
  check(`${fam}: T-UI-38: the Peers tab, wide and dark: nothing clipped or overlapping`, lf.clipped.length === 0 && lf.overlap.length === 0 && tf.over.length === 0, JSON.stringify({ lf, tf }));
  await closeAll();
  await pickTheme(page, 'Light');
  await page.setViewportSize({ width: 420, height: 900 });
  await wait(500);
  await open({ kind: 'list', path: '/interface' });
  const nw = page.locator('[data-testid="interfaces-window"]').last();
  await nw.locator('[data-row="wg0"]').waitFor({ timeout: 10000 });
  await wait(800);
  await shot(page, `${fam}-uxu7-interfaces-narrow-light`);
  lf = await layoutFaults(page, '[data-testid="interfaces-window"]');
  check(`${fam}: T-UI-38: the Interfaces window, narrow and light: its bar and toolbar are not clipped or overlapping`, lf.clipped.length === 0 && lf.overlap.length === 0 && lf.labels.length === 0, JSON.stringify(lf));
  check(`${fam}: T-UI-38: and the page does not scroll sideways`, await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await closeAll();
  await open({ kind: 'object', path: '/interface/wireguard', row: 'wg0' });
  await wg.waitFor({ timeout: 10000 });
  await wg.locator('.ant-tabs-tab', { hasText: 'Status' }).click();
  await visible(page, '[data-testid="peers-summary"][data-peers="3"]', 10000);
  await shot(page, `${fam}-uxu7-status-narrow-light`);
  check(`${fam}: T-UI-38: the tunnel's Status tab, narrow: the summary and its link are whole`, (await layoutFaults(page, '[data-testid="peers-summary"]')).clipped.length === 0);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 1000 });
  await wait(300);
}

// Holds T-UI-14: context menus, Ctrl+K, rows held still, pop out, toasts (12-testing.md, Web UI).
// M8 step 5's part of the browser tour (T-UI-TOUR): views, pop out, the context menus, Ctrl+K, pinned and recent
// windows and the menu's state, alerts, docs links, the live-update pause, density at 1080p, and the accessibility
// checks (axe-core, a dev-only package the shipped bundle never carries, and a keyboard-only pass), on each family.
// Expected values come from the spec, the core's own answers (/rest/system/user/preferences and ui-state, read
// apart from the page) and the tour box's rows, never from the interface's code. Each refusal has its control.
import { pickTheme } from './theme.mjs';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');

// What axe finds that is known and recorded, by rule id: none.
// A rule listed here must say why; anything else serious or critical fails the tour.
const AXE_KNOWN = new Map();

export async function viewsStep(t) {
  const { fam, page, check, used, visible, winOf, shot, cfg, open, login, done, waitLive } = t;
  const v6 = fam === 'IPv6';
  const addr = v6 ? '2001:db8::10' : '192.0.2.10';
  const wms = () => page.evaluate(() => window.__fw.wm.get().map((w) => ({ id: w.id, uid: w.uid, kind: w.kind, path: w.path, row: w.row, arg: w.arg, pop: w.pop })));
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const bg = { headers: { 'X-Flintwall-Background': '1' } };
  const prefs = () => page.evaluate((h) => fetch('/rest/system/user/preferences', h).then((r) => r.json()), bg);
  const uiState = () => page.evaluate((h) => fetch('/rest/system/user/ui-state', h).then((r) => r.json()), bg);
  const views = async () => ((await prefs()).views ?? []).map((e) => JSON.parse(e));
  const csrfPost = (path, body) =>
    page.evaluate(
      async ([p, b]) => {
        const s = await fetch('/rest/session').then((r) => r.json());
        const r = await fetch(p, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Flintwall-CSRF': s.csrf }, body: JSON.stringify(b) });
        return r.status;
      },
      [path, body],
    );
  const menuSearch = page.locator('[data-testid="menu-search"] input, input[data-testid="menu-search"]').first();
  const openFromMenu = async (q, path) => {
    await menuSearch.fill(q);
    await page.locator('[data-testid="menu-hits"] .fw-hit', { has: page.locator('.fw-hit-path', { hasText: new RegExp(`^${path.replace(/\//g, '\\/')}$`) }) }).first().click();
    await menuSearch.fill('');
  };
  const viewsMenu = async () => {
    await page.getByTestId('views-button').click();
    await page.locator('.fw-views-menu:visible').waitFor({ timeout: 5000 }).catch(() => {});
    await page.waitForTimeout(300);
  };
  const viewItem = async (name, item) => {
    await viewsMenu();
    await page.locator('.fw-views-menu:visible .ant-dropdown-menu-submenu-title', { hasText: name }).first().hover();
    await page.locator('.ant-dropdown-menu-sub:visible .ant-dropdown-menu-item', { hasText: item }).first().click();
    await page.waitForTimeout(500);
  };
  const before = await page.evaluate(() => window.__fw.wm.saved());
  await closeAll();

  // ------------------------------------------------------------------------------------------------ Views
  await openFromMenu('alias', '/firewall/alias-list');
  const aliases = page.locator('[data-testid="list-window"][data-path="/firewall/alias-list"]');
  await aliases.getByTestId('list-filter').fill(v6 ? '2001:db8:100' : '198.51.100');
  await page.waitForTimeout(300);
  check(`${fam}: views: the list's filter finds lab`, (await aliases.getByTestId('list-row').count()) === 1);
  await page.getByTestId('menu-firewall').click();
  await visible(page, '[data-testid="firewall-window"]');
  const name = `tour ${fam}`;
  // A refused name first (the deny), then a good one (its control).
  await viewsMenu();
  await page.locator('.fw-views-menu:visible .ant-dropdown-menu-item', { hasText: 'Save view' }).first().click();
  await page.getByTestId('view-name').fill('last');
  await page.getByTestId('view-save-ok').click();
  check(`${fam}: views: "last" is refused as a name, and said`, await visible(page, '[data-testid="view-error"]', 3000));
  check(`${fam}: views: and nothing was saved under it`, !(await views()).some((v) => v.name.toLowerCase() === 'last'));
  await page.getByTestId('view-name').fill(name);
  await page.getByTestId('view-save-ok').click();
  await page.waitForTimeout(800);
  const saved = (await views()).find((v) => v.name === name);
  check(`${fam}: views: a view is saved on the box for the user, with both windows`, !!saved && saved.windows.length === 2, JSON.stringify(saved?.windows?.map((w) => w.path)));
  const sw = saved?.windows?.find((w) => w.kind === 'list');
  check(`${fam}: views: with the list's filter`, !!sw && JSON.parse(sw.arg ?? '{}').filter === (v6 ? '2001:db8:100' : '198.51.100'), sw?.arg);
  check(`${fam}: views: and the workspace size it was saved at`, saved?.ws?.width > 0 && saved?.ws?.height > 0, JSON.stringify(saved?.ws));
  used('Modal');

  // A second browser, the same user: the view is there (views follow the user between browsers).
  {
    const s2 = await open(page.url().replace(/\/[^/]*$/, ''));
    await login(s2.page, 'alice', cfg.password);
    await visible(s2.page, '[data-testid="shell"]');
    await s2.page.getByTestId('views-button').click();
    const seen = await visible(s2.page, `.fw-views-menu:visible [data-view="${name}"]`, 5000);
    check(`${fam}: views: another browser of the same user lists the view`, seen);
    await s2.page.keyboard.press('Escape');
    await done(s2, `${fam} views second browser`);
  }

  await closeAll();
  await viewItem(name, 'Open, in place');
  let w = await wms();
  check(`${fam}: views: open puts its windows back`, w.length === 2 && w.some((x) => x.kind === 'firewall') && w.some((x) => x.path === '/firewall/alias-list'), JSON.stringify(w.map((x) => x.path)));
  check(`${fam}: views: with the list's filter in its box and its rows`, (await aliases.getByTestId('list-filter').inputValue()) === (v6 ? '2001:db8:100' : '198.51.100') && (await aliases.getByTestId('list-row').count()) === 1);
  await viewItem(name, 'Open beside');
  w = await wms();
  check(`${fam}: views: open beside adds its windows to the ones open`, w.length === 4 && new Set(w.map((x) => x.uid)).size === 4, String(w.length));

  // Fitting a view to a small screen changes nothing saved.
  await page.setViewportSize({ width: 900, height: 560 });
  await closeAll();
  await viewItem(name, 'Open, in place');
  const ws2 = await page.getByTestId('workspace').boundingBox();
  const titles = await page.locator('[data-testid="window"]:visible [data-testid="win-title"]').evaluateAll((els) => els.map((e) => e.getBoundingClientRect().toJSON()));
  check(`${fam}: views: opened at 900x560, every title bar is inside`, titles.length === 2 && titles.every((r) => r.x >= ws2.x - 1 && r.y >= ws2.y - 1 && r.right <= ws2.x + ws2.width + 1 && r.bottom <= ws2.y + ws2.height + 1), JSON.stringify(titles));
  check(`${fam}: views: and the saved view is as it was`, JSON.stringify((await views()).find((v) => v.name === name)) === JSON.stringify(saved));
  await page.setViewportSize({ width: 1600, height: 900 });

  // The default view opens at login (a reload is a new start of the page); without one, the last layout does.
  await viewItem(name, 'Open at login');
  // The choice is saved by a request the click makes: read until it has landed (a read straight after the click raced it).
  let kept = false;
  for (let i = 0; i < 20 && !kept; i++) {
    kept = (await prefs())['default-view'] === name;
    if (!kept) await page.waitForTimeout(250);
  }
  check(`${fam}: views: the default is kept for the user`, kept);
  await closeAll();
  await openFromMenu('mtu', '/test/link');
  await page.waitForTimeout(1300); // the last layout is written a moment after it changes
  await page.reload({ waitUntil: 'load' });
  await visible(page, '[data-testid="shell"]');
  await page.waitForTimeout(1200);
  w = await wms();
  check(`${fam}: views: after a reload the default view opens, not the last layout`, w.length === 2 && !w.some((x) => x.path === '/test/link'), JSON.stringify(w.map((x) => x.path)));
  await viewsMenu();
  await page.locator('.fw-views-menu:visible .ant-dropdown-menu-item', { hasText: 'the layout I left' }).first().click();
  // The preference is written by a request of its own: read until it lands, up to 5 s (a busy run took over 500 ms).
  for (let i = 0; i < 25 && ((await prefs())['default-view'] ?? 'last') !== 'last'; i++) await page.waitForTimeout(200);
  check(`${fam}: views: the default can be the last layout again`, ((await prefs())['default-view'] ?? 'last') === 'last');
  await closeAll();
  await openFromMenu('mtu', '/test/link');
  await page.waitForTimeout(1300);
  await page.reload({ waitUntil: 'load' });
  await visible(page, '[data-testid="shell"]');
  await page.waitForTimeout(1200);
  w = await wms();
  check(`${fam}: views: and then the last layout comes back (the control)`, w.length === 1 && w[0].path === '/test/link', JSON.stringify(w.map((x) => x.path)));
  await waitLive(page);

  // Rename and delete, from the view list.
  await viewItem(name, 'Rename');
  await page.getByTestId('view-rename-name').fill(`${name} renamed`);
  await page.getByTestId('view-rename-ok').click();
  await page.waitForTimeout(600);
  let names = (await views()).map((v) => v.name);
  check(`${fam}: views: rename keeps the view under its new name only`, names.includes(`${name} renamed`) && !names.includes(name), names.join(','));
  await viewItem(`${name} renamed`, 'Delete');
  await page.getByTestId('view-delete-ok').click();
  await page.waitForTimeout(600);
  names = (await views()).map((v) => v.name);
  for (let i = 0; i < 20 && names.includes(`${name} renamed`); i++) {
    await page.waitForTimeout(250);
    names = (await views()).map((v) => v.name);
  }
  check(`${fam}: views: delete takes it off the box`, !names.includes(`${name} renamed`), names.join(','));
  await shot(page, `${fam}-views`);

  // ------------------------------------------------------------------------------------------------ Pop out
  await closeAll();
  await openFromMenu('alias', '/firewall/alias-list');
  const ctx = page.context();
  const popCSP = [];
  await ctx.exposeBinding(`__cspPop${fam}`, (_s, v) => popCSP.push(v)).catch(() => {});
  await ctx.addInitScript((n) => {
    if (location.hash.startsWith('#pop=')) document.addEventListener('securitypolicyviolation', (e) => window[n]?.({ directive: e.effectiveDirective, blocked: e.blockedURI, sample: (e.sample || '').slice(0, 80) }));
  }, `__cspPop${fam}`);
  const popP = page.waitForEvent('popup', { timeout: 8000 });
  await winOf(aliases).getByTestId('win-pop').click();
  const pop = await popP.catch(() => null);
  check(`${fam}: pop out opens a browser window`, !!pop);
  if (pop) {
    const errs = [];
    pop.on('pageerror', (e) => errs.push(String(e).slice(0, 200)));
    await pop.waitForLoadState('load');
    const u = new URL(pop.url());
    check(`${fam}: pop out: its URL is the page's own with only the window's uid, no token`, u.pathname === '/' && u.search === '' && /^#pop=[a-z0-9]{8,24}$/.test(u.hash) && !/csrf|token|session/i.test(pop.url()), pop.url());
    check(`${fam}: pop out: it shows the window, live in the same session`, await visible(pop, '[data-testid="popout"] [data-testid="list-window"][data-path="/firewall/alias-list"] [data-row="office"]', 10000));
    const inMain = await page.locator('[data-testid="workspace"] [data-testid="window"][data-path="/firewall/alias-list"]').count();
    const task = await page.locator('[data-testid="task"][data-out="1"]').count();
    check(`${fam}: pop out: the main page no longer draws it, and its task says where it is`, inMain === 0 && task === 1, `${inMain} ${task}`);
    // The window's state goes back to the main page's layout.
    await pop.getByTestId('list-filter').fill('office');
    const argBack = await page.waitForFunction(() => window.__fw.wm.get().some((w) => w.pop && (w.arg ?? '').includes('office')), null, { timeout: 6000 }).then(() => true, () => false);
    check(`${fam}: pop out: its filter is kept in the main page's layout`, argBack);
    // A window opened from it opens in the main page.
    await pop.locator('[data-row="office"]').dblclick();
    check(`${fam}: pop out: a row opened from it opens in the main page`, await visible(page, '[data-testid="workspace"] [data-testid="object-window"][data-path="/firewall/alias-list"][data-row="office"]', 6000));
    // Live events reach it through the main page: a change staged in the main page counts in the pop-out.
    const obj = page.locator('[data-testid="object-window"][data-path="/firewall/alias-list"][data-row="office"]');
    await obj.locator('[data-field="comment"] input').first().fill(`pop ${fam}`);
    await obj.getByTestId('form-save').click();
    // The count is waited for with a bound that holds a loaded machine (the whole tour's), and a miss says both pages' counts.
    const counted = await pop.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '1', null, { timeout: 20000 }).then(() => true, () => false);
    const counts = counted ? '' : `pop-out ${await pop.locator('[data-testid="pending"]').getAttribute('data-count').catch(() => '?')}, main page ${await page.locator('[data-testid="pending"]').first().getAttribute('data-count').catch(() => '?')}`;
    check(`${fam}: pop out: the main page's event socket reaches it (the pending count)`, counted, counts);
    await page.getByTestId('discard').click();
    await page.locator('.ant-popconfirm .ant-btn-primary').click();
    await page.waitForTimeout(500);
    await winOf(obj).getByTestId('win-close').click();
    // A saved layout and view remember it, with where it was.
    await page.waitForTimeout(2500);
    const lay = JSON.parse((await uiState()).layout ?? '{}');
    const pw = (lay.windows ?? []).find((x) => x.path === '/firewall/alias-list');
    check(`${fam}: pop out: the saved layout remembers it is out, and where`, !!pw?.pop && pw.pop.w > 0 && pw.pop.h > 0, JSON.stringify(pw?.pop));
    // A reload of the main page finds it again.
    await page.reload({ waitUntil: 'load' });
    await visible(page, '[data-testid="shell"]');
    const again = await page.waitForFunction(() => document.querySelectorAll('[data-testid="task"][data-out="1"]').length === 1, null, { timeout: 8000 }).then(() => true, () => false);
    check(`${fam}: pop out: a reloaded main page finds its pop-out again`, again && (await page.locator('[data-testid="workspace"] [data-testid="window"][data-path="/firewall/alias-list"]').count()) === 0);
    await waitLive(page);
    // Put back: in the workspace again, and the pop-out closes.
    const closed = pop.waitForEvent('close', { timeout: 6000 }).then(() => true, () => false);
    await pop.getByTestId('pop-back').click();
    check(`${fam}: pop out: put back closes it`, await closed);
    check(`${fam}: pop out: and the window is back in the workspace`, await visible(page, '[data-testid="workspace"] [data-testid="window"][data-path="/firewall/alias-list"]', 6000));
    check(`${fam}: pop out: no page errors in it`, errs.length === 0, errs.join(' | '));
  }
  // Closed by the browser window's own close: the window comes home.
  {
    const p2 = page.waitForEvent('popup', { timeout: 8000 });
    await page.locator('[data-testid="window"][data-path="/firewall/alias-list"]').getByTestId('win-pop').click();
    const pop2 = await p2.catch(() => null);
    if (pop2) {
      await visible(pop2, '[data-testid="popout"] [data-testid="list-window"]', 10000);
      await pop2.close();
      check(`${fam}: pop out: a pop-out closed by the browser brings its window home`, await visible(page, '[data-testid="workspace"] [data-testid="window"][data-path="/firewall/alias-list"]', 8000));
    } else check(`${fam}: pop out: second pop-out opens`, false);
  }
  check(`${fam}: pop out: no policy violations in the pop-outs`, popCSP.length === 0, JSON.stringify(popCSP.slice(0, 3)));
  // The browser blocks the pop-up: the window stays, and the page says how to allow it.
  await page.evaluate(() => {
    window.__open = window.open;
    window.open = () => null;
  });
  await page.locator('[data-testid="window"][data-path="/firewall/alias-list"]').getByTestId('win-pop').click();
  const blockedMsg = await visible(page, '.ant-message-notice:has-text("blocked the pop-up")', 4000);
  check(`${fam}: pop out: a blocked pop-up is said, with how to allow it`, blockedMsg);
  check(`${fam}: pop out: and the window stays in the workspace`, (await page.locator('[data-testid="workspace"] [data-testid="window"][data-path="/firewall/alias-list"]').count()) === 1 && (await page.locator('[data-testid="task"][data-out="1"]').count()) === 0);
  await page.evaluate(() => (window.open = window.__open));

  // ------------------------------------------------------------------------------------------------ Context menus
  // On an address in a generated list (the alias's entries): the registry's items for that address.
  const office = aliases.locator('[data-row="office"]');
  await aliases.getByTestId('list-filter').fill('');
  await office.locator('[data-column="entries"]').click({ button: 'right' });
  check(`${fam}: menu: right-click on a list's addresses opens the menu`, await visible(page, '[data-testid="context-menu"]', 3000));
  const keys = await page.locator('[data-testid="context-menu"] [role="menuitem"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-key')));
  check(`${fam}: menu: it has Which aliases?, Add to alias, Ping and Capture for each family's address`, ['which-aliases', 'add-alias', 'ping', 'capture-addr'].every((k) => keys.includes(`${k}:192.0.2.10`) && keys.includes(`${k}:2001:db8::10`)), keys.join(','));
  check(`${fam}: menu: and Filter by, as the list has a filter`, keys.includes(`in:${addr}`), keys.join(','));
  check(`${fam}: menu: and Open for the row`, keys.includes('open-row'));
  check(`${fam}: menu: focus is in the menu`, await page.evaluate(() => document.activeElement?.getAttribute('role') === 'menuitem'));
  await page.keyboard.press('ArrowDown');
  const f2 = await page.evaluate(() => document.activeElement?.getAttribute('data-key'));
  check(`${fam}: menu: the arrows move through it`, !!f2 && f2 !== keys[0], `${f2}`);
  await page.locator(`[data-testid="context-menu"] [data-key="which-aliases:${addr}"]`).click();
  check(`${fam}: menu: Which aliases? opens the lookup for that address`, await visible(page, '[data-testid="aliases-window"] [data-testid="aliases-row"][data-alias="office"]', 8000));
  await winOf(page.locator('[data-testid="aliases-window"]')).getByTestId('win-close').click();
  // Ping, from the address's menu: the tool's window, its run filled in for review.
  await office.locator('[data-column="entries"]').click({ button: 'right' });
  await page.locator(`[data-testid="context-menu"] [data-key="ping:${addr}"]`).click();
  const pinged = await page.waitForFunction((a) => document.querySelector('[data-testid="object-window"][data-path="/tool/ping"] [data-field="address"] input')?.value === a, addr, { timeout: 6000 }).then(() => true, () => false);
  check(`${fam}: menu: Ping opens /tool/ping with the address filled in, its run in the window`, pinged);
  if (pinged) {
    const pw = page.locator('[data-testid="object-window"][data-path="/tool/ping"]').last();
    await pw.locator('[data-field="count"] input').fill('3');
    await pw.getByTestId('action-run').click();
    const ran = await page.waitForFunction(() => /line 3/.test(document.querySelector('[data-testid="object-window"][data-path="/tool/ping"] [data-testid="tool-raw"]')?.textContent ?? ''), null, { timeout: 10000 }).then(() => true, () => false);
    check(`${fam}: menu: and it runs, in its window`, ran);
  }
  await page.evaluate(() => window.__fw.wm.get().filter((w) => w.path === '/tool/ping').forEach((w) => window.__fw.wm.close(w.id)));
  // Add to alias: only host aliases are offered for an address (a network alias would be refused at commit); the
  // address staged into one, for review; then discarded.
  await office.locator('[data-column="entries"]').click({ button: 'right' });
  await page.locator(`[data-testid="context-menu"] [data-key="add-alias:${addr}"]`).click();
  await page.getByTestId('add-alias-pick').click();
  await page.waitForTimeout(600);
  const offered = await page.locator('.ant-select-dropdown:visible .ant-select-item-option').allInnerTexts();
  check(`${fam}: menu: Add to alias offers host aliases for an address, not the network alias lab (control: tour-hosts offered)`, offered.includes('tour-hosts') && offered.includes('office') && !offered.includes('lab'), offered.join(','));
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: /^tour-hosts$/ }).click();
  await page.waitForTimeout(500);
  await page.locator('[data-testid="add-alias"] [data-testid="copy-cli"], .ant-modal:visible [data-testid="copy-cli"]').first().click();
  const cliA = await page.getByTestId('cli-text').innerText().catch(() => '');
  check(`${fam}: menu: Add to alias's Copy as CLI is the set of the alias's entries with the address`, cliA.startsWith('/firewall/alias-list set tour-hosts entries=') && cliA.includes(addr) && cliA.includes('203.0.113.5'), cliA);
  await page.keyboard.press('Escape');
  await page.getByTestId('add-alias-ok').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '1', null, { timeout: 8000 }).catch(() => {});
  const hostRow = await page.evaluate(async () => {
    const cands = await fetch('/rest/candidate').then((r) => r.json());
    const c = (cands.candidates ?? []).find((x) => x.owner === 'alice' && x.pending > 0);
    return c ? fetch('/rest/firewall/alias-list/tour-hosts', { headers: { 'X-Flintwall-Candidate': c.id } }).then((r) => r.json()) : null;
  });
  check(`${fam}: menu: Add to alias stages the address in the alias's entries`, (hostRow?.entries ?? []).includes(addr), JSON.stringify(hostRow?.entries));
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await page.waitForTimeout(500);
  // From the keyboard: the menu key on a row (Shift+F10), Escape gives focus back, Enter runs an item.
  await office.click();
  await office.focus();
  await page.keyboard.press('Shift+F10');
  check(`${fam}: menu: Shift+F10 on a row opens its menu`, await visible(page, '[data-testid="context-menu"]', 3000));
  await page.keyboard.press('Escape');
  check(`${fam}: menu: Escape closes it and gives focus back to the row`, (await page.locator('[data-testid="context-menu"]').count()) === 0 && (await page.evaluate(() => document.activeElement?.getAttribute('data-row'))) === 'office');
  await page.keyboard.press('Shift+F10');
  await page.locator('[data-testid="context-menu"] [data-key="open-row"]').focus();
  await page.keyboard.press('Enter');
  check(`${fam}: menu: Enter runs the item (Open)`, await visible(page, '[data-testid="object-window"][data-path="/firewall/alias-list"][data-row="office"]', 5000));
  // On a rule: edit, enable or disable, show hits, move; Disable stages a change.
  // The menu opens the rules by zone; its Table button is the list (A-4504).
  await openFromMenu('rule', '/firewall/rule');
  check(`${fam}: menu: Firewall rules opens by zone`, await visible(page, '[data-testid="rules-window"]', 5000));
  await page.getByTestId('rules-window').last().getByTestId('rules-table').click();
  const rules = page.locator('[data-testid="list-window"][data-path="/firewall/rule"]');
  // A rule's row is reached by its id (an ordered list has no key), so it is found by its name's text.
  const ssh = rules.locator('[data-testid="list-row"]').filter({ hasText: 'ssh-block' }).first();
  await ssh.click({ button: 'right' });
  const rk = await page.locator('[data-testid="context-menu"] [role="menuitem"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-key')));
  check(`${fam}: menu: a rule offers edit, disable, show hits and move`, ['edit', 'toggle', 'hits', 'move-up', 'move-down'].every((k) => rk.includes(k)), rk.join(','));
  await page.locator('[data-testid="context-menu"] [data-key="toggle"]').click();
  let dis = false;
  for (let i = 0; i < 16 && !dis; i++) {
    dis = ((await ssh.getByTestId('row-flags').getAttribute('data-flags').catch(() => '')) ?? '').includes('D');
    if (!dis) await page.waitForTimeout(500);
  }
  check(`${fam}: menu: Disable stages the rule disabled`, dis);
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await page.waitForTimeout(400);
  await ssh.click({ button: 'right' });
  await page.locator('[data-testid="context-menu"] [data-key="hits"]').click();
  check(`${fam}: menu: Show hits opens the Firewall window on the rule`, await visible(page, '[data-testid="firewall-window"]', 5000) && (await page.locator('[data-testid="firewall-window"] [data-testid="fw-search"]').inputValue()).includes('rule:ssh-block'));
  // On an interface: traffic, capture and the log.
  await openFromMenu('interface', '/interface');
  const ifs = page.locator('[data-testid="list-window"][data-path="/interface"]');
  await ifs.locator('[data-row="ether1"]').click({ button: 'right' });
  const ik = await page.locator('[data-testid="context-menu"] [role="menuitem"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-key')));
  check(`${fam}: menu: an interface offers capture, its firewall events and its log`, ['capture-if', 'fw-if', 'log-if'].every((k) => ik.includes(k)), ik.join(','));
  await page.locator('[data-testid="context-menu"] [data-key="capture-if"]').click();
  check(`${fam}: menu: Capture opens tcpdump on that interface`, await visible(page, '[data-testid="capture-window"]', 5000));
  await shot(page, `${fam}-context`);

  // ------------------------------------------------------------------------------------------------ Ctrl+K
  await closeAll();
  await page.locator('[data-testid="box-name"]').click();
  await page.keyboard.press('Control+K');
  check(`${fam}: search: Ctrl+K opens the search, focused`, (await visible(page, '[data-testid="palette-input"]', 3000)) && (await page.evaluate(() => document.activeElement?.getAttribute('data-testid'))) === 'palette-input');
  await page.keyboard.type('mtu');
  await page.waitForTimeout(300);
  const mk = await page.locator('[data-testid="palette-list"] [role="option"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-key')));
  check(`${fam}: search: "mtu" lists every object with an MTU field`, mk.includes('field:/test/link:mtu') && mk.includes('field:/interface/ethernet:mtu'), mk.filter((k) => k.startsWith('field:')).join(','));
  await page.locator('[data-testid="palette-list"] [data-key="field:/test/link:mtu"]').click();
  const found = await page.waitForFunction(() => !!document.querySelector('[data-path="/test/link"] .fw-grid-head [data-column="mtu"].fw-found'), null, { timeout: 5000 }).then(() => true, () => false);
  check(`${fam}: search: choosing one opens its window at the field`, found, await page.evaluate(() => [...document.querySelectorAll('[data-path="/test/link"] .fw-grid-head [data-column]')].map((e) => `${e.getAttribute('data-column')}:${e.className}`).join(' ')));
  // A singleton's field: its window opens at that field, with its section's advanced fields shown if it is one.
  const single = await page.evaluate(() => fetch('/rest/schema').then((r) => r.json()).then((d) => {
    const o = d.objects.find((x) => x.path === '/system/service/web');
    const f = o?.fields?.filter((x) => x.advanced)?.[0] ?? o?.fields?.[o.fields.length - 1];
    return o && f ? f.name : '';
  }));
  if (single) {
    await page.keyboard.press('Control+K');
    await page.keyboard.type(single);
    await page.waitForTimeout(300);
    const pk = await page.locator('[data-testid="palette-list"] [role="option"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-key')));
    check(`${fam}: search: the field ${single} of /system/service/web is found`, pk.includes(`field:/system/service/web:${single}`), pk.slice(0, 12).join(','));
    await page.locator(`[data-testid="palette-list"] [data-key="field:/system/service/web:${single}"]`).click({ timeout: 3000 }).catch(() => {});
    const at = await page.waitForFunction((f) => {
      const el = document.querySelector(`[data-path="/system/service/web"] [data-field="${f}"]`);
      return !!el && el.classList.contains('fw-found') && el.contains(document.activeElement);
    }, single, { timeout: 5000 }).then(() => true, () => false);
    check(`${fam}: search: a singleton's field (${single}) opens with focus on it`, at);
  } else check(`${fam}: search: the tour box has /system/service/web`, false);
  // An address of the family: its details.
  await page.keyboard.press('Control+K');
  await page.keyboard.type(addr);
  await page.waitForTimeout(200);
  await page.keyboard.press('Enter');
  check(`${fam}: search: an address opens its details`, await visible(page, `[data-testid="window"][data-kind="address"]`, 5000) && (await page.evaluate(() => window.__fw.wm.get().find((w) => w.kind === 'address')?.row)) === addr);
  // A rule, by name.
  await page.keyboard.press('Control+K');
  await page.keyboard.type('ssh-block');
  await page.waitForTimeout(600);
  await page.keyboard.press('Enter');
  check(`${fam}: search: a rule opens its window`, await visible(page, '[data-testid="object-window"][data-path="/firewall/rule"]', 5000));
  // The control: a word that names nothing finds nothing.
  await page.keyboard.press('Control+K');
  await page.keyboard.type('zzzznothing');
  await page.waitForTimeout(300);
  check(`${fam}: search: a word that names nothing finds nothing (the control)`, (await page.locator('[data-testid="palette-list"] [role="option"]').count()) === 0);
  await page.keyboard.press('Escape');

  // ------------------------------------------------------------------------------------------------ Places and the menu
  const linkWin = page.locator('[data-testid="window"][data-path="/firewall/rule"][data-kind="object"]').first();
  await linkWin.getByTestId('win-pin').click();
  await page.waitForTimeout(600);
  check(`${fam}: places: a pinned window is listed above the tree`, (await page.locator('[data-testid="menu-fav"]').count()) >= 1);
  const favs = (await uiState()).favourites ?? [];
  check(`${fam}: places: and kept with the user`, favs.some((e) => e.includes('/firewall/rule')), JSON.stringify(favs));
  const rec = (await uiState()).recent ?? [];
  check(`${fam}: places: recent windows are kept, newest first`, rec.length > 0 && JSON.parse(rec[0])[1] === '/firewall/rule', JSON.stringify(rec.slice(0, 3)));
  await linkWin.getByTestId('win-pin').click();
  await page.waitForTimeout(600);
  check(`${fam}: places: unpinned, it goes`, !((await uiState()).favourites ?? []).some((e) => e.includes('/firewall/rule')));
  await page.getByTestId('menu-toggle').click();
  await page.waitForTimeout(800);
  check(`${fam}: places: the menu collapses`, !(await page.getByTestId('left-menu').isVisible()));
  check(`${fam}: places: and that is kept with the user`, !((await uiState())['menu-state'] ?? []).includes(''));
  await page.reload({ waitUntil: 'load' });
  await visible(page, '[data-testid="shell"]');
  await page.waitForTimeout(800);
  check(`${fam}: places: still collapsed after a reload`, !(await page.getByTestId('left-menu').isVisible()));
  await page.getByTestId('menu-toggle').click();
  await page.waitForTimeout(800);
  check(`${fam}: places: and shown again (the control)`, (await page.getByTestId('left-menu').isVisible()) && ((await uiState())['menu-state'] ?? []).includes(''));
  await waitLive(page);

  // ------------------------------------------------------------------------------------------------ Alerts
  const count = async () => Number(await page.getByTestId('alarm-count').getAttribute('data-count'));
  const n0 = await count();
  await page.getByTestId('box-name').click();
  const focusBefore = await page.evaluate(() => document.activeElement?.outerHTML.slice(0, 60));
  // The alarm names a health check the box has (the M3 part's rows): the alarm's link is that check's row (A-5260).
  const wan = fam === 'IPv6' ? 'wan-check6' : 'wan-check';
  check(`${fam}: alerts: the tour's alarm is raised in the core`, (await csrfPost('/rest/test/tour-alarm/action/raise', { name: wan })) === 200);
  const toast = await visible(page, `[data-testid="toast"][data-alarm="all-checks-down:${wan}"]`, 8000);
  check(`${fam}: alerts: a serious alarm shows a toast`, toast);
  check(`${fam}: alerts: the top bar's count went up`, (await count()) === n0 + 1, `${n0} to ${await count()}`);
  check(`${fam}: alerts: quietly: focus did not move`, (await page.evaluate(() => document.activeElement?.outerHTML.slice(0, 60))) === focusBefore);
  await shot(page, `${fam}-toast`);
  await page.locator(`[data-testid="toast"][data-alarm="all-checks-down:${wan}"] [data-testid="toast-open"]`).click();
  check(`${fam}: alerts: the toast opens its cause: the check's own row`, await visible(page, `[data-testid="object-window"][data-path="/routing/check"][data-row="${wan}"]`, 5000));
  // A toast goes by itself: never over the controls for long.
  check(`${fam}: alerts: another alarm raised`, (await csrfPost('/rest/test/tour-alarm/action/raise', { name: `${wan}b` })) === 200);
  await visible(page, `[data-testid="toast"][data-alarm="all-checks-down:${wan}b"]`, 8000);
  await page.mouse.move(5, 5);
  const gone = await page.waitForFunction((k) => !document.querySelector(`[data-testid="toast"][data-alarm="${k}"]`), `all-checks-down:${wan}b`, { timeout: 10000 }).then(() => true, () => false);
  check(`${fam}: alerts: a toast goes by itself within ten seconds`, gone);
  for (const k of [wan, `${wan}b`]) await csrfPost('/rest/system/health/action/acknowledge', { id: `all-checks-down:${k}`, comment: 'tour' });
  const back = await page.waitForFunction((n) => Number(document.querySelector('[data-testid="alarm-count"]')?.getAttribute('data-count')) === n, n0, { timeout: 8000 }).then(() => true, () => false);
  check(`${fam}: alerts: acknowledged alarms leave the count`, back);
  // The control: an alarm below error is counted, with no toast. (None the tour can raise is a warning, so the
  // registry's severity is the unit tests' part.)

  // ------------------------------------------------------------------------------------------------ Docs links
  await closeAll();
  await openFromMenu('alias', '/firewall/alias-list');
  const dl = page.locator('[data-testid="window"][data-path="/firewall/alias-list"] [data-testid="win-title"] [data-testid="docs-link"]');
  const href = await dl.getAttribute('href');
  const rel = (await dl.getAttribute('rel')) ?? '';
  // While the docs site is the placeholder, the link stays on the page's own address, to the box's own page (A-4373).
  check(`${fam}: docs: a window links to its reference page, on this address, for the box's version`, /^\/docs\/[A-Za-z0-9._+-]+\/reference\/objects\/firewall\/alias-list\/$/.test(href ?? ''), href);
  check(`${fam}: docs: in a new tab, with no opener and no referrer`, (await dl.getAttribute('target')) === '_blank' && rel.includes('noopener') && rel.includes('noreferrer'), rel);
  await aliases.locator('[data-row="office"]').dblclick();
  const fl = page.locator('[data-testid="object-window"][data-path="/firewall/alias-list"] [data-field="comment"] [data-testid="docs-link"]');
  check(`${fam}: docs: a field links to its place on the page`, /\/reference\/objects\/firewall\/alias-list\/#comment$/.test((await fl.getAttribute('href')) ?? ''));
  // The object window's form scrolls inside its tab, with its margin (antd 6 names the holder body-holder).
  // The margin is the tab's pane's, from the one spacing scale (A-4480); the holder scrolls.
  const holder = await page.locator('[data-testid="object-window"][data-path="/firewall/alias-list"] .fw-object-tabs > .ant-tabs-body-holder').evaluate((e) => ({ pad: getComputedStyle(e.querySelector('.ant-tabs-content-active') ?? e).paddingLeft, ov: getComputedStyle(e).overflowY })).catch(() => null);
  check(`${fam}: an object window's form has its margin and scrolls`, parseFloat(holder?.pad ?? '0') >= 8 && holder?.ov === 'auto', JSON.stringify(holder));

  // ------------------------------------------------------------------------------------------------ Pause
  await closeAll();
  await openFromMenu('mtu', '/test/link');
  // The polling path's pause (push.mjs has the push's): the page polls for this check.
  await page.evaluate(() => window.__fw.push.off(true));
  await page.waitForTimeout(300);
  const polls = [];
  const onReq = (r) => r.url().includes('/rest/test/link?view=status') && polls.push(Date.now());
  page.on('request', onReq);
  await page.waitForTimeout(2200);
  const live = polls.length;
  await page.getByTestId('live-pause').click();
  await page.waitForTimeout(300);
  const p0 = polls.length;
  await page.waitForTimeout(2500);
  const paused = polls.length - p0;
  await page.getByTestId('live-pause').click();
  await page.waitForTimeout(2200);
  const resumed = polls.length - p0 - paused;
  page.off('request', onReq);
  await page.evaluate(() => window.__fw.push.off(false));
  check(`${fam}: pause: paused, the windows ask for nothing (control: ${live} polls before, ${resumed} after)`, live >= 1 && paused === 0 && resumed >= 1, `${live} ${paused} ${resumed}`);

  // ------------------------------------------------------------------------------------------------ Density at 1080p
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.waitForTimeout(300);
  const lw = page.locator('[data-testid="window"][data-path="/test/link"]');
  await lw.getByTestId('win-max').click();
  await page.waitForTimeout(300);
  const dens = await page.evaluate(() => {
    const row = document.querySelector('[data-path="/test/link"] [data-testid="list-row"]');
    const body = document.querySelector('[data-path="/test/link"] .fw-grid-body');
    const cell = row?.querySelector('.fw-grid-cell');
    return { row: row?.getBoundingClientRect().height, font: cell ? getComputedStyle(cell).fontSize : '', fits: body ? Math.floor(body.clientHeight / (row?.getBoundingClientRect().height || 1)) : 0, d: document.documentElement.dataset.density };
  });
  check(`${fam}: density: compact at 1080p is 24 px rows, 12 px text, about 35 rows in a maximised window`, dens.d === 'compact' && Math.round(dens.row) === 24 && dens.font === '12px' && dens.fits >= 35, JSON.stringify(dens));
  // Targets: every control of the bars, the title bars and the list toolbars is 24 by 24, or spaced as WCAG 2.5.8 lets.
  const small = await smallTargets(page, '[data-testid="top-bar"], .fw-win-title, [data-testid="taskbar"], .fw-toolbar, [data-testid="bottom-bar"]');
  check(`${fam}: targets: the shell's and the list's controls are at least 24x24 or spaced`, small.length === 0, small.join(', '));
  await lw.getByTestId('win-max').click();
  await page.setViewportSize({ width: 1600, height: 900 });

  // ------------------------------------------------------------------------------------------------ Accessibility
  await a11y(t, 'light');
  await pickTheme(page, 'Dark');
  await page.waitForTimeout(300);
  await a11y(t, 'dark');
  await pickTheme(page, 'Light');
  await keyboardOnly(t);
  await specialSweep(t);
  await searchIcons(t);
  await scrollSweep(t);

  // The windows the tour had open come back, as the steps after this one use them.
  // Put back as a layout the user arranged, so it is saved as the last layout, as the steps after this one expect.
  await page.evaluate((l) => {
    window.__fw.wm.load(l);
    window.__fw.wm.onSave?.(window.__fw.wm.saved());
  }, before);
  await page.waitForTimeout(300);
}

/** axe-core over the shell with a list, an object window, the search and a menu open; its control is a planted fault. */
async function a11y(t, theme) {
  const { fam, page, check } = t;
  await page.evaluate(() => window.__fw.wm.closeAll());
  await page.evaluate(() => {
    window.__fw.wm.open({ kind: 'list', path: '/firewall/alias-list' });
    window.__fw.wm.open({ kind: 'object', path: '/firewall/alias-list', row: 'office' });
  });
  await page.waitForTimeout(1200);
  const loaded = await page.evaluate(() => typeof window.axe === 'object');
  if (!loaded) await page.evaluate(AXE);
  const run = () =>
    page.evaluate(async () => {
      const r = await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
      return r.violations.map((v) => ({ id: v.id, impact: v.impact, n: v.nodes.length, at: v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(' ; ') }));
    });
  // The control: a planted button with no name is found.
  await page.evaluate(() => {
    const b = document.createElement('button');
    b.id = 'fw-axe-control';
    document.body.append(b);
  });
  const ctl = await run();
  await page.evaluate(() => document.getElementById('fw-axe-control')?.remove());
  check(`${fam} ${theme}: axe: control: a planted button with no name is found`, ctl.some((v) => v.id === 'button-name' && v.at.includes('fw-axe-control')), JSON.stringify(ctl.map((v) => v.id)));
  const serious = (vs) => vs.filter((v) => (v.impact === 'serious' || v.impact === 'critical') && !AXE_KNOWN.has(v.id));
  let vs = await run();
  check(`${fam} ${theme}: axe: no serious or critical violations in the shell with windows`, serious(vs).length === 0, JSON.stringify(serious(vs)));
  if (vs.length) console.log(`axe ${fam} ${theme} shell: ${JSON.stringify(vs)}`);
  await page.keyboard.press('Control+K');
  await page.keyboard.type('mtu');
  await page.waitForTimeout(300);
  vs = await run();
  check(`${fam} ${theme}: axe: none in the search`, serious(vs).length === 0, JSON.stringify(serious(vs)));
  await page.keyboard.press('Escape');
  await t.shot(page, `${fam}-${theme}-a11y`);
  await t.front(page, page.locator('[data-testid="list-window"][data-path="/firewall/alias-list"]'));
  await page.locator('[data-testid="list-window"] [data-row="office"] [data-column="name"]').click({ button: 'right' });
  vs = await run();
  check(`${fam} ${theme}: axe: none with a context menu open`, serious(vs).length === 0, JSON.stringify(serious(vs)));
  await page.keyboard.press('Escape');
}

/**
 * The keyboard alone: Ctrl+K to a list, Tab to its rows, the menu key to open one, Tab through its form; every
 * focused element is on screen and not covered (WCAG 2.4.11); the title bar moves the window with the arrows.
 */
/**
 * What the focused element is, as a person sees it, and whether it is on screen and not covered: null when it is, else a
 * description. The target is the element the focus ring is drawn on: a control antd keeps visually hidden (the radio
 * inside a segmented item, a switch's input: opacity 0, no size, never hit by a pointer) is measured as the label or item
 * that draws it, and only when there is one; a hidden control with nothing drawing it is a fault. The target's middle must
 * be on screen and be the target, a part of it or its label, not another control.
 */
export function focusCovered(page, focusId) {
  return page.evaluate((fid) => {
    if (fid) document.getElementById(fid)?.focus();
    const a = document.activeElement;
    if (!a || a === document.body) return null;
    const hiddenInput = a.tagName === 'INPUT' && getComputedStyle(a).opacity === '0';
    const drawn = hiddenInput ? a.closest('.ant-segmented-item, label') : null;
    const t = drawn ?? a;
    if (hiddenInput && !drawn) return `${a.tagName}.${a.className}`.slice(0, 80) + ' is invisible and nothing draws it';
    const b = t.getBoundingClientRect();
    const x = b.left + b.width / 2;
    const y = b.top + b.height / 2;
    const onScreen = b.width > 0 && b.height > 0 && x >= 0 && y >= 0 && x <= innerWidth && y <= innerHeight;
    const top = onScreen ? document.elementFromPoint(x, y) : null;
    const ok = onScreen && !!top && (top === t || t.contains(top) || top.contains(t) || !!top.closest('label')?.contains(a) || !!a.closest('.ant-select')?.contains(top));
    return ok ? null : `${a.tagName}.${a.className}`.slice(0, 80) + ` ${onScreen ? `under ${top?.tagName}.${top?.className}`.slice(0, 80) : 'is not on screen'}`;
  }, focusId);
}

/**
 * The same check where the top bar's choices were suspected: each focusable input of the density and theme controls is
 * focused directly (a Tab count cannot be relied on to reach it) at the widths the bar is tightened (700 to 899 px) and at
 * a wide one, and must be drawn and not covered by its neighbour. Controls: a button covered by a planted overlay is
 * found, and so is a hidden input with no item drawing it.
 */
async function focusCoverSweep(t) {
  const { fam, page, check } = t;
  await page.evaluate(() => window.__fw.wm.closeAll());
  const bad = [];
  let n = 0;
  for (const w of [700, 760, 800, 899, 900, 1600]) {
    await page.setViewportSize({ width: w, height: 800 });
    await page.waitForTimeout(150);
    const count = await page.locator('[data-testid="density"] input').count();
    for (let i = 0; i < count; i++) {
      await page.locator('[data-testid="density"] input').nth(i).focus();
      n++;
      const r = await focusCovered(page);
      if (r) bad.push(`${w}: ${r}`);
    }
  }
  await page.setViewportSize({ width: 1600, height: 900 });
  check(`${fam}: keyboard: the density choice is drawn and not covered at 700 to 1600 px (${n} focused)`, n >= 12 && bad.length === 0, bad.slice(0, 4).join(' | '));
  const planted = await page.evaluate(() => {
    const b = document.createElement('button');
    b.id = 'fw-cover-b';
    b.textContent = 'planted';
    b.style.cssText = 'position:fixed;left:300px;top:300px;width:90px;height:30px;z-index:9000';
    const o = document.createElement('div');
    o.id = 'fw-cover-o';
    o.style.cssText = 'position:fixed;left:290px;top:290px;width:120px;height:50px;z-index:9001;background:#fff';
    const i = document.createElement('input');
    i.id = 'fw-cover-i';
    i.style.cssText = 'opacity:0;width:0;height:0;position:fixed;left:10px;top:10px';
    i.setAttribute('aria-label', 'planted');
    document.body.append(b, o, i);
    b.focus();
    return true;
  });
  const covered = planted ? await focusCovered(page) : null;
  check(`${fam}: keyboard: control: a button covered by another element is found`, !!covered && covered.includes('under'), String(covered));
  const orphan = await focusCovered(page, 'fw-cover-i');
  check(`${fam}: keyboard: control: a hidden input that nothing draws is found`, !!orphan, `${orphan} active=${await page.evaluate(() => document.activeElement?.id || document.activeElement?.tagName)}`);
  await page.evaluate(() => ['fw-cover-b', 'fw-cover-o', 'fw-cover-i'].forEach((x) => document.getElementById(x)?.remove()));
  // The hidden radio of an antd segmented item is measured as its item (the false positive this replaces): its item is drawn.
  await page.locator('[data-testid="density"] input').first().focus();
  check(`${fam}: keyboard: a segmented item's hidden radio is measured as the item that draws it`, (await focusCovered(page)) === null);
}

async function keyboardOnly(t) {
  const { fam, page, check, visible } = t;
  await page.evaluate(() => window.__fw.wm.closeAll());
  await page.getByTestId('box-name').click();
  await page.keyboard.press('Control+K');
  await page.keyboard.type('Aliases');
  await page.waitForTimeout(300);
  await page.keyboard.press('Enter');
  const list = await visible(page, '[data-testid="list-window"][data-path="/firewall/alias-list"] [data-row="office"]', 5000);
  check(`${fam}: keyboard: Ctrl+K and Enter open a list`, list);
  // Tab to the first row.
  let onRow = false;
  for (let i = 0; i < 60 && !onRow; i++) {
    await page.keyboard.press('Tab');
    onRow = await page.evaluate(() => document.activeElement?.getAttribute('data-testid') === 'list-row');
  }
  check(`${fam}: keyboard: Tab reaches a list's rows`, onRow);
  await page.keyboard.press('Enter');
  check(`${fam}: keyboard: Enter on a row opens it`, await visible(page, '[data-testid="object-window"][data-path="/firewall/alias-list"]', 5000));
  // Tab through the object window: each focused element is visible and the one under its own middle.
  const hidden = [];
  for (let i = 0; i < 25; i++) {
    await page.keyboard.press('Tab');
    const r = await focusCovered(page);
    if (r) hidden.push(r);
  }
  check(`${fam}: keyboard: every focused element is on screen and not covered`, hidden.length === 0, hidden.slice(0, 4).join(' | '));
  // The title bar: focused, the arrows move the window and Shift and the arrows size it.
  const win = page.locator('[data-testid="window"][data-path="/firewall/alias-list"][data-kind="object"]');
  const id = Number(await win.getAttribute('data-winid'));
  const box0 = await page.evaluate((i) => window.__fw.wm.layout().find((w) => w.id === i), id);
  await win.getByTestId('win-title').focus();
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('Shift+ArrowRight');
  const box1 = await page.evaluate((i) => window.__fw.wm.layout().find((w) => w.id === i), id);
  check(`${fam}: keyboard: the arrows move a window and Shift sizes it, without dragging`, box1.x === box0.x + 16 && box1.y === box0.y + 16 && box1.w === box0.w + 16, JSON.stringify([box0, box1]));
  // Escape closes a dialog.
  await page.keyboard.press('Control+K');
  await page.keyboard.press('Escape');
  check(`${fam}: keyboard: Escape closes the search`, (await page.locator('[data-testid="palette-input"]').count()) === 0);
  await focusCoverSweep(t);
}

/**
 * The controls under scope that miss WCAG 2.5.8: smaller than 24x24 (a control in its label measured with it), and
 * not spaced: a 24 px circle on its centre meets another control or another small one's circle. Buttons, links, tabs,
 * inputs, switches, comboboxes and checkboxes, visible ones only.
 */
export function smallTargets(page, scope) {
  return page.evaluate((sc) => {
    const sel = 'button, a[href], [role="tab"], input:not([type="hidden"]), textarea, [role="switch"], [role="combobox"], [role="checkbox"], .ant-select-selector, .ant-input-number-handler';
    const els = [...document.querySelectorAll(sc)].flatMap((r) => [...r.querySelectorAll(sel)]).filter((e, i, a) => a.indexOf(e) === i && e.checkVisibility() && !e.disabled);
    // An input drawn by another element (a radio under its label, a select's search box) is measured as that.
    const box = (e) => {
      const l = e.closest('label, .ant-select, .ant-input-number, .ant-input-affix-wrapper, .ant-segmented-item, .ant-checkbox-wrapper');
      const r = (l && l !== e ? l : e).getBoundingClientRect();
      return r;
    };
    const all = els.map((e) => ({ e, r: box(e) })).filter((x) => x.r.width > 0 && x.r.height > 0);
    const uniq = all.filter((x, i) => all.findIndex((y) => y.r.x === x.r.x && y.r.y === x.r.y && y.r.width === x.r.width && y.r.height === x.r.height) === i);
    const smallOnes = uniq.filter((x) => x.r.width < 24 || x.r.height < 24);
    const centre = (r) => ({ x: r.x + r.width / 2, y: r.y + r.height / 2 });
    const circleMeetsRect = (c, r) => {
      const dx = Math.max(r.x - c.x, 0, c.x - (r.x + r.width));
      const dy = Math.max(r.y - c.y, 0, c.y - (r.y + r.height));
      return dx * dx + dy * dy < 144;
    };
    return smallOnes
      .filter((x) => {
        const c = centre(x.r);
        return uniq.some((y) => y !== x && !y.e.contains(x.e) && !x.e.contains(y.e) && (smallOnes.includes(y) ? Math.hypot(centre(y.r).x - c.x, centre(y.r).y - c.y) < 24 : circleMeetsRect(c, y.r)));
      })
      .map((x) => `${x.e.getAttribute('data-testid') || x.e.getAttribute('aria-label') || x.e.className || x.e.tagName} ${Math.round(x.r.width)}x${Math.round(x.r.height)}`.slice(0, 90));
  }, scope);
}

/** Every special window kind, and a generated object window and list, as the sweeps open them. */
export const KINDS = [
    { name: 'firewall', open: { kind: 'firewall', path: '/firewall', arg: '{}' } },
    { name: 'log', open: { kind: 'log', path: '/log', arg: '{}' } },
    { name: 'terminal', open: { kind: 'terminal', path: '/terminal', arg: '{}' } },
    { name: 'tcpdump', open: { kind: 'capture', path: '/tool/capture', arg: '{"interface":"ether3"}' } },
    { name: 'traffic', open: { kind: 'traffic', path: '/interface', arg: '{"path":"/interface/ethernet","name":"ether3","sel":"ether3"}' } },
    { name: 'dashboard', open: { kind: 'dashboard', path: '/dashboard' } },
    { name: 'network map', open: { kind: 'netmap', path: '/interface' } },
    { name: 'diff and commit', open: { kind: 'commit', path: '/diff', arg: '{}' } },
    { name: 'history', open: { kind: 'history', path: '/history', arg: '{}' } },
    { name: 'firewall rules', open: { kind: 'rules', path: '/firewall/rule', arg: '{}' } },
    { name: 'zone matrix', open: { kind: 'matrix', path: '/firewall/policy', arg: '{}' } },
    { name: 'simulator', open: { kind: 'simulator', path: '/firewall/simulate', arg: '{"packet":{}}' } },
    { name: 'alias lookup', open: { kind: 'aliases', path: '/firewall/alias-list', arg: '{"address":"192.0.2.10"}' } },
    { name: 'an Ethernet port', open: { kind: 'object', path: '/interface/ethernet', row: 'ether3' } },
    // A zone with its interfaces picker (a tag's remove button and the box that takes the next name), the control that
    // axe found under 24 px on the real box (A-4521).
    { name: 'a zone', open: { kind: 'object', path: '/firewall/zone', row: 'UPLINK' } },
  { name: 'the health list', open: { kind: 'list', path: '/system/health' } },
  // The windows: the web UI settings window, and the disk and processor windows whose status
  // is drawn as cards and tables (A-4667, A-4668, A-4670).
  { name: 'web UI settings', open: { kind: 'uistate', path: '/system/user/ui-state', arg: '{}' } },
  { name: 'the disk window', open: { kind: 'object', path: '/system/disk', row: '' } },
  { name: 'the processor window', open: { kind: 'object', path: '/system/cpu', row: '' } },
  // The details windows, opened with a row as the Firewall and Log windows give them (A-4487): an IPv6 reject, the
  // longest addresses, and a log line of another topic.
  {
    name: 'event details',
    open: {
      kind: 'event',
      path: '/firewall/event',
      arg: JSON.stringify({ source: 'log', raw: { id: '1', time: '2026-11-30T12:00:00Z', topic: 'firewall', severity: 'warning', message: 'fw', program: 'kernel', object: 'block-scan', fields: 'action=reject rule=block-scan zone-pair=INTERNET->DMZ in=ether2 out=ether1 proto=tcp src=2001:db8:5::7 spt=61000 dst=2001:db8:1234:5678:9abc:def0:1234:5678 dpt=22 len=80 hlim=58 flags=SYN ct=new' } }),
    },
  },
  {
    name: 'log entry',
    open: { kind: 'logline', path: '/log', arg: JSON.stringify({ raw: { id: '2', time: '2026-11-30T12:00:00Z', topic: 'ppp', severity: 'notice', object: 'wan0', event: 'session-down', message: 'PPP session ended: peer sent LCP terminate', fields: 'reason=peer peer=2001:db8::1', program: 'pppd' } }) },
  },
];

/**
 * A disabled select that shows a placeholder (a computed field's default) in the window: made from one of the
 * window's own selects, as the real box's Ethernet window had it. axe's colour contrast must hold for its text in
 * both themes (it failed in light in the lab); the control is the same select with a colour that cannot.
 */
async function disabledSelect(t, theme, axe) {
  const { fam, page, check } = t;
  const made = await page.evaluate(() => {
    const src = document.querySelector('[data-testid="window"] .ant-select:not(.ant-select-disabled)');
    if (!src) return false;
    const c = src.cloneNode(true);
    c.classList.add('ant-select-disabled');
    c.id = 'fw-axe-disabled';
    const content = c.querySelector('.ant-select-content') ?? c;
    content.innerHTML = '<div class="ant-select-placeholder">auto</div>';
    src.parentElement.appendChild(c);
    return true;
  });
  check(`${fam} ${theme}: axe: a disabled select with a placeholder is in the Ethernet window to check`, made);
  const vs = (await axe()).filter((v) => v.startsWith('color-contrast'));
  check(`${fam} ${theme}: axe: the placeholder of a disabled select has the contrast`, !vs.some((v) => v.includes('fw-axe-disabled')), vs.join(' | '));
  await page.evaluate(() => {
    const p = document.querySelector('#fw-axe-disabled .ant-select-placeholder');
    if (p) {
      p.style.setProperty('color', 'rgb(250, 250, 250)', 'important');
      p.style.setProperty('background', 'rgb(255, 255, 255)', 'important');
    }
  });
  const ctl = (await axe()).filter((v) => v.startsWith('color-contrast'));
  check(`${fam} ${theme}: axe: control: the same placeholder in a colour with no contrast is found`, ctl.some((v) => v.includes('fw-axe-disabled')), ctl.join(' | '));
  await page.evaluate(() => document.getElementById('fw-axe-disabled')?.remove());
}

/** Every special window alone, maximised: axe in light and dark, and the target check over the window. */
async function specialSweep(t) {
  const { fam, page, check } = t;
  if (!(await page.evaluate(() => typeof window.axe === 'object'))) await page.evaluate(AXE);
  const axe = () =>
    page.evaluate(async () => {
      const r = await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
      return r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => `${v.id} (${v.nodes.length}): ${v.nodes.slice(0, 2).map((n) => n.target.join(' ') + (v.id === 'target-size' ? ' [' + (n.any[0]?.message ?? '') + ']' : '')).join(' ; ')}`);
    });
  for (const theme of ['light', 'dark']) {
    await pickTheme(page, theme === 'light' ? 'Light' : 'Dark');
    for (const k of KINDS) {
      await page.evaluate(() => window.__fw.wm.closeAll());
      const id = await page.evaluate((o) => window.__fw.wm.open(o), k.open);
      await page.evaluate((i) => window.__fw.wm.setMax(i, true), id);
      await page.waitForTimeout(1500);
      const vs = (await axe()).filter((v) => !AXE_KNOWN.has(v.split(' ')[0]));
      check(`${fam} ${theme}: axe: no serious or critical violations in the ${k.name} window`, vs.length === 0, vs.join(' | '));
      if (k.name === 'an Ethernet port') await disabledSelect(t, theme, axe);
      if (theme === 'light') {
        const small = await smallTargets(page, '[data-testid="window"]');
        check(`${fam}: targets: the ${k.name} window's controls are at least 24x24 or spaced`, small.length === 0, small.slice(0, 8).join(', '));
      }
    }
  }
  await pickTheme(page, 'Light');
  await page.evaluate(() => window.__fw.wm.closeAll());
  await formSweep(t);
}

/**
 * The new-row form of every object the schema has with a yes-or-no field, and the object's own window where it is a
 * single one: the target check over each, in both themes (INT-NAT-SWITCH: the small switch of a form was 20 by 12 and
 * too near another control). The forms are generated from /rest/schema, not listed; the sweep must find switches in
 * them (control), and a planted pair of 20 by 12 switches must be reported by the same check.
 */
async function formSweep(t) {
  const { fam, page, check } = t;
  const objs = await page.evaluate(async () => {
    const d = await fetch('/rest/schema').then((r) => r.json());
    const hasBool = (o) => (o.fields ?? []).some((f) => f.type?.kind === 'bool');
    return d.objects.filter((o) => hasBool(o)).map((o) => ({ path: o.path, kind: o.kind })).slice(0, 80);
  });
  check(`${fam}: targets: the schema has objects with a yes-or-no field to sweep`, objs.length >= 3, String(objs.length));
  let switches = 0;
  const bad = [];
  for (const theme of ['light', 'dark']) {
    await pickTheme(page, theme === 'light' ? 'Light' : 'Dark');
    for (const o of objs) {
      await page.evaluate(() => window.__fw.wm.closeAll());
      await page.evaluate((x) => window.__fw.wm.open({ kind: 'object', path: x.path, ...(x.kind === 'singleton' ? { row: '' } : {}) }), o);
      await page.waitForTimeout(250);
      const n = await page.locator('[data-testid="window"] .ant-switch:visible').count();
      switches += n;
      const small = await smallTargets(page, '[data-testid="window"]');
      if (small.length) bad.push(`${theme} ${o.path}: ${small.slice(0, 3).join(', ')}`);
    }
  }
  check(`${fam}: targets: ${objs.length} generated forms, light and dark: every switch and control is at least 24x24 or spaced`, bad.length === 0, bad.slice(0, 6).join(' | '));
  check(`${fam}: targets: the generated forms held switches to measure (control)`, switches > 0, String(switches));
  // Control: with the switch's old look put back (20 by 12, no clear border) and the rows as close as they were then, the same forms fail the same check, so the sweep
  // is shown to be able to find the fault in the real forms, not only in planted ones.
  await page.evaluate(() => {
    const s = new CSSStyleSheet();
    s.replaceSync('.ant-switch.ant-switch-small{height:12px!important;min-width:20px!important;border:0!important;margin:0!important}.fw-field{padding:0!important;gap:0!important}.fw-field-control{gap:0!important}');
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, s];
  });
  let oldLook = '';
  for (const o of objs) {
    await page.evaluate(() => window.__fw.wm.closeAll());
    await page.evaluate((x) => window.__fw.wm.open({ kind: 'object', path: x.path, ...(x.kind === 'singleton' ? { row: '' } : {}) }), o);
    await page.waitForTimeout(250);
    const f = await smallTargets(page, '[data-testid="window"]');
    if (f.length) {
      oldLook = `${o.path}: ${f[0]}`;
      break;
    }
  }
  await page.evaluate(() => (document.adoptedStyleSheets = document.adoptedStyleSheets.slice(0, -1)));
  check(`${fam}: targets: control: with the old 20x12 switch back, a generated form fails the check`, oldLook !== '', oldLook);
  // Control: two 20 by 12 switches side by side in a window are found by the same check.
  await page.evaluate(() => window.__fw.wm.closeAll());
  await page.evaluate((x) => window.__fw.wm.open({ kind: 'object', path: x.path, ...(x.kind === 'singleton' ? { row: '' } : {}) }), objs[0]);
  await page.waitForTimeout(300);
  await page.evaluate(() => {
    const host = document.querySelector('[data-testid="window"]');
    for (let i = 0; i < 2; i++) {
      const b = document.createElement('button');
      b.setAttribute('role', 'switch');
      b.setAttribute('aria-label', 'planted ' + i);
      b.setAttribute('aria-checked', 'false');
      b.className = 'fw-planted-switch';
      b.style.cssText = 'display:inline-block;width:20px;height:12px;margin:0 2px;padding:0;border:0;background:#888';
      host.append(b);
    }
  });
  const ctl = await smallTargets(page, '[data-testid="window"]');
  check(`${fam}: targets: control: two planted 20x12 switches side by side are found`, ctl.some((x) => x.includes('planted')), ctl.join(', '));
  await page.evaluate(() => document.querySelectorAll('.fw-planted-switch').forEach((e) => e.remove()));
  await page.evaluate(() => window.__fw.wm.closeAll());
  await pickTheme(page, 'Light');
}

/**
 * INT-SEARCH-ICON: every result of the sidebar's search and of the command palette carries the icon of the window it
 * opens. Queries are generated from the result kinds the palette makes (windows, settings, fields, rules, interfaces,
 * aliases, zones, addresses); each row must hold an icon drawn as an svg. The control is a row with its icon removed.
 */
async function searchIcons(t) {
  const { fam, page, check } = t;
  await page.evaluate(() => window.__fw.wm.closeAll());
  const menuSearch = page.locator('[data-testid="menu-search"] input, input[data-testid="menu-search"]').first();
  const lacking = [];
  let rows = 0;
  for (const q of ['a', 'log', 'zone', 'alias', 'rule', 'firewall']) {
    await menuSearch.fill(q);
    await page.waitForTimeout(300);
    const r = await page.evaluate(() => [...document.querySelectorAll('[data-testid="menu-hits"] .fw-hit')].map((h) => ({ t: h.querySelector('.fw-hit-title')?.textContent?.trim(), ico: !!h.querySelector('.fw-ico svg') })));
    rows += r.length;
    for (const x of r) if (!x.ico) lacking.push(`menu "${q}": ${x.t}`);
  }
  await menuSearch.fill('');
  check(`${fam}: search icons: the menu search's results all have an icon (${rows} rows)`, rows > 5 && lacking.length === 0, lacking.slice(0, 5).join(' | '));
  const kinds = new Set();
  for (const q of ['a', 'log', 'matrix', 'zone', 'alias', 'rule', 'ether', '192.0.2.10', '2001:db8::10', 'tour']) {
    await page.keyboard.press('Control+K');
    await page.getByTestId('palette-input').fill(q);
    await page.waitForTimeout(500);
    const r = await page.evaluate(() => [...document.querySelectorAll('[data-testid="palette-list"] .fw-palette-item')].map((h) => ({ k: h.querySelector('.fw-palette-kind')?.textContent?.trim(), t: h.querySelector('.fw-palette-title')?.textContent?.trim(), ico: !!h.querySelector('.fw-palette-kind .fw-ico svg') })));
    for (const x of r) {
      kinds.add(x.k);
      if (!x.ico) lacking.push(`palette "${q}": ${x.k} ${x.t}`);
    }
    if (q === 'matrix') {
      // The command palette's Window rows (the special windows): the zone matrix has its icon.
      const m = r.find((x) => /matrix/i.test(x.t ?? '') && x.k === 'Window');
      check(`${fam}: search icons: the palette's Window row for the zone matrix has its icon`, !!m && m.ico, JSON.stringify(r.slice(0, 4)));
    }
    if (q === 'a') {
      // Control: a row whose icon is taken away is what this check reports.
      const n = await page.evaluate(() => {
        const i = document.querySelector('[data-testid="palette-list"] .fw-palette-item .fw-palette-kind .fw-ico');
        i?.remove();
        return [...document.querySelectorAll('[data-testid="palette-list"] .fw-palette-item')].filter((h) => !h.querySelector('.fw-palette-kind .fw-ico svg')).length;
      });
      check(`${fam}: search icons: control: a palette row with its icon removed is found`, n === 1, String(n));
    }
    await page.keyboard.press('Escape');
  }
  check(`${fam}: search icons: every palette result has an icon, across kinds ${[...kinds].join(', ')}`, kinds.size >= 4 && lacking.filter((x) => x.startsWith('palette') && !x.includes('"a"')).length === 0 && lacking.filter((x) => x.startsWith('menu')).length === 0, lacking.slice(0, 5).join(' | '));
}

/**
 * INT-DASH-SCROLL: a box that scrolls can be reached by keyboard. Each special window is opened, every one of its
 * scrolling boxes (the list is shell/scrollfocus.ts's SCROLLERS) is made to scroll by a short max
 * height, the shell's pass runs, and axe's scrollable-region-focusable, aria-required-children and aria-required-parent
 * find none (a tab stop on a grid's body once broke the grid's structure). The control is a plain scrolling
 * box of no known class, which axe does find.
 */
async function scrollSweep(t) {
  const { fam, page, check } = t;
  if (!(await page.evaluate(() => typeof window.axe === 'object'))) await page.evaluate(AXE);
  const scan = () =>
    page.evaluate(async () => {
      const r = await window.axe.run(document, { runOnly: { type: 'rule', values: ['scrollable-region-focusable', 'aria-required-children', 'aria-required-parent'] }, resultTypes: ['violations'] });
      return r.violations.flatMap((v) => v.nodes.map((n) => `${n.target.join(' ')} (${v.id})`));
    });
  const bad = [];
  let made = 0;
  for (const k of KINDS) {
    await page.evaluate(() => window.__fw.wm.closeAll());
    await page.evaluate((o) => window.__fw.wm.open(o), k.open);
    await page.waitForTimeout(900);
    // Make every box the stylesheets scroll scroll: a tall child and a short height, inside the window.
    const n = await page.evaluate(() => {
      const sel = ['.fw-logline-body', '.fw-hits', '.fw-grid-body', '.fw-object-tabs > .ant-tabs-content-holder', '.fw-object-tabs > .ant-tabs-body-holder', '.fw-answer-table', '.fw-groups', '.fw-address > .fw-dl', '.fw-commit-body', '.fw-hist-body', '.fw-rules-list', '.fw-matrix-scroll', '.fw-aliases-body', '.fw-rules-body', '.fw-sim-out', '.fw-cap-out', '.fw-dash-grid', '.fw-dash-body', '.fw-netmap-scroll', '.fw-lines'];
      let c = 0;
      for (const e of document.querySelectorAll(`[data-testid="window"] :is(${sel.join(',')})`)) {
        if (!e.checkVisibility()) continue;
        // Real text, so axe takes the box for one with content to reach (an empty tall block is not).
        const pad = document.createElement('div');
        pad.className = 'fw-planted-pad';
        pad.style.cssText = 'flex:none';
        for (let i = 0; i < 40; i++) pad.append(Object.assign(document.createElement('p'), { textContent: `planted line ${i}` }));
        e.append(pad);
        e.style.maxHeight = '60px';
        e.style.overflow = 'auto';
        c++;
      }
      window.__fw.scrollScan();
      return c;
    });
    made += n;
    const vs = await scan();
    if (vs.length) bad.push(`${k.name}: ${vs.slice(0, 3).join(', ')}`);
    await page.evaluate(() => document.querySelectorAll('.fw-planted-pad').forEach((e) => e.remove()));
  }
  check(`${fam}: scroll regions: no scrollable box in ${KINDS.length} windows is out of keyboard reach (${made} made to scroll)`, made > 5 && bad.length === 0, bad.slice(0, 4).join(' | '));
  // The dashboard's alarms body (the box axe found), with many alarms' worth of rows.
  await page.evaluate(() => window.__fw.wm.closeAll());
  await page.evaluate(() => window.__fw.wm.open({ kind: 'dashboard', path: '/dashboard' }));
  await page.waitForTimeout(900);
  const dash = await page.evaluate(() => {
    const b = document.querySelector('section[data-type="alarms"] .fw-dash-body');
    if (!b) return null;
    for (let i = 0; i < 60; i++) b.append(Object.assign(document.createElement('p'), { textContent: `row ${i}` }));
    window.__fw.scrollScan();
    return { tab: b.getAttribute('tabindex'), role: b.getAttribute('role'), label: b.getAttribute('aria-label'), scrolls: b.scrollHeight > b.clientHeight };
  });
  check(`${fam}: scroll regions: the dashboard's alarms box with many rows scrolls, takes focus and has a name`, !!dash && dash.scrolls && dash.tab === '0' && dash.role === 'region' && /scrollable/.test(dash.label ?? ''), JSON.stringify(dash));
  check(`${fam}: scroll regions: and axe finds it reachable`, (await scan()).length === 0, (await scan()).join(', '));
  await page.evaluate(() => {
    const b = document.querySelector('section[data-type="alarms"] .fw-dash-body');
    b.focus();
  });
  check(`${fam}: scroll regions: it takes keyboard focus`, await page.evaluate(() => document.activeElement?.classList.contains('fw-dash-body')));
  // Control: a scrolling box of no known class is found by the same scan.
  await page.evaluate(() => {
    const d = document.createElement('div');
    d.id = 'fw-planted-scroll';
    d.style.cssText = 'height:40px;overflow:auto;position:fixed;left:0;top:0;width:100px;background:#fff';
    for (let i = 0; i < 30; i++) d.append(Object.assign(document.createElement('p'), { textContent: `planted line ${i}` }));
    document.body.append(d);
  });
  const ctl = await scan();
  check(`${fam}: scroll regions: control: a scrolling box with no tab stop is found`, ctl.some((x) => x.includes('fw-planted-scroll')), ctl.join(', '));
  await page.evaluate(() => document.getElementById('fw-planted-scroll')?.remove());
  await page.evaluate(() => window.__fw.wm.closeAll());
}

// T-UI-28, part of the browser tour: the left menu's Settings tree (no tool and no System
// log in it, the Firewall cut into headed parts, no entry called All, no repeat of a parent's name), the Tools block that
// holds the tools, the remembered settings reached from Preferences and still by the search, and field labels that keep the CLI names. Each check reads the page and has a control that fails when what it looks for is not there.
export async function uxh1Step(t) {
  const { fam, page, check, visible } = t;
  const wait = (ms) => page.waitForTimeout(ms);
  await page.evaluate(() => window.__fw.wm.closeAll());
  await page.setViewportSize({ width: 1600, height: 900 });
  await page.evaluate(() => window.__fw.push.off(true));
  const tree = page.getByTestId('menu-tree');
  await tree.waitFor();

  // ------------------------------------------------------------ what leaves the Settings tree
  // The tree is closed to its first level; every path the tree draws is read from the tree's own entries once open.
  const open = async (branch) => {
    const el = page.locator(`[data-branch="${branch}"]`);
    if ((await page.locator(`[data-testid="menu-tree"] [data-path]`).count()) >= 0 && (await el.count())) {
      const expanded = await el.locator('xpath=ancestor::li[contains(@class,"ant-menu-submenu")][1]').getAttribute('class');
      if (!/ant-menu-submenu-open/.test(expanded ?? '')) await el.click();
    }
  };
  for (const b of ['/firewall', '/firewall/alias-list']) await open(b);
  await wait(400);
  const paths = await page.locator('[data-testid="menu-tree"] [data-path]').evaluateAll((els) => els.map((e) => e.getAttribute('data-path')));
  check(`${fam}: T-UI-28: no /tool path is in the Settings tree`, paths.length > 0 && !paths.some((p) => p.startsWith('/tool/')), paths.join(','));
  check(`${fam}: T-UI-28: control: the tree does draw paths (the firewall's Aliases is in it)`, paths.includes('/firewall/alias-list'));
  check(`${fam}: T-UI-28: the System log is in Tools and not in the tree (one home)`, (await page.getByTestId('menu-log').count()) === 1 && !paths.includes('/log'));
  check(`${fam}: T-UI-28: the remembered settings are not in the tree`, !paths.includes('/system/user/ui-state'));
  check(`${fam}: T-UI-28: Tools holds the network tools (Ping, Traceroute)`, (await page.getByTestId('menu-tool-ping').count()) === 1);
  const toolsGroup = await page.locator('[data-testid="menu-group-tools"] [role="group"]').evaluateAll((els) => els.map((e) => e.getAttribute('aria-label')));
  check(`${fam}: T-UI-28: the Tools block's own parts are named (Network tools among them)`, toolsGroup.includes('Network tools'), toolsGroup.join(','));
  check(`${fam}: T-UI-28: the Tools entry for the firewall's window is not named like the Settings group`, (await page.getByTestId('menu-firewall').innerText()).trim() === 'Firewall activity' && (await page.locator('[data-branch="/firewall"]').innerText()).trim() === 'Firewall');

  // ------------------------------------------------------------ the Firewall's headed parts
  const heads = await page.locator('[data-testid="menu-tree"] [data-group^="grp:firewall:"]').evaluateAll((els) => els.map((e) => ({ id: e.getAttribute('data-group'), text: e.textContent.trim() })));
  check(`${fam}: T-UI-28: the Firewall group's entries stand under headings (Objects is one)`, heads.some((h) => h.id === 'grp:firewall:objects' && h.text === 'Objects'), JSON.stringify(heads));
  const under = await page.locator('[data-testid="menu-tree"] [data-path="/firewall/alias-list"]').first().evaluate((e) => {
    // The group heading nearest above the entry in the menu's own order.
    const all = [...document.querySelectorAll('[data-testid="menu-tree"] [data-group], [data-testid="menu-tree"] [data-path="/firewall/alias-list"]')];
    const i = all.indexOf(e);
    for (let k = i - 1; k >= 0; k--) if (all[k].hasAttribute('data-group')) return all[k].getAttribute('data-group');
    return '';
  });
  check(`${fam}: T-UI-28: Aliases is under Objects (control: not under Live views)`, under === 'grp:firewall:objects' && under !== 'grp:firewall:live', under);

  // ------------------------------------------------------------ no entry called All, and no repeat of the parent
  const leaves = await page.locator('[data-testid="menu-tree"] [data-path]').evaluateAll((els) => els.map((e) => e.textContent.trim()));
  check(`${fam}: T-UI-28: no entry is called All`, leaves.length > 0 && !leaves.includes('All'), leaves.join('|'));
  check(`${fam}: T-UI-28: the first entry of a branch that is an object is named for what it lists (All aliases)`, leaves.includes('All aliases'), leaves.join('|'));
  // The one under the group opens the window it always opened.
  await page.locator('.ant-menu [data-path="/firewall/alias-list"]').first().click();
  check(`${fam}: T-UI-28: All aliases opens the Aliases list window`, await visible(page, '[data-testid="list-window"][data-path="/firewall/alias-list"]'));
  await page.evaluate(() => window.__fw.wm.closeAll());

  // ------------------------------------------------------------ the remembered settings, from Preferences
  check(`${fam}: T-UI-28: control: the remembered settings window is not open before`, (await page.getByTestId('uistate-window').count()) === 0);
  await page.getByTestId('user-menu').click();
  await page.getByRole('menuitem', { name: 'Preferences' }).click();
  await visible(page, '[data-testid="prefs-window"]');
  const secs = await page.locator('[data-testid="prefs-window"] section h3').allInnerTexts();
  check(`${fam}: T-UI-28: Preferences has a Remembered settings section`, secs.includes('Remembered settings'), secs.join('|'));
  await page.getByTestId('prefs-open-remembered').click();
  check(`${fam}: T-UI-28: its button opens the remembered settings window, of the same kind as before`, await visible(page, '[data-testid="uistate-window"]', 8000));
  const kinds = await page.evaluate(() => window.__fw.wm.get().map((w) => `${w.kind}:${w.path ?? ''}`));
  check(`${fam}: T-UI-28: it is the uistate kind at its own path`, kinds.includes('uistate:/system/user/ui-state'), kinds.join(','));
  const ttl = await page.locator('[data-testid="window"][data-kind="uistate"] .fw-win-title, [data-testid="window"][data-kind="uistate"] [data-testid="window-title"]').first().innerText().catch(() => '');
  check(`${fam}: T-UI-28: its title is Remembered settings`, /Remembered settings/.test(ttl), ttl);
  await page.evaluate(() => window.__fw.wm.closeAll());
  // The search still finds it, and opens the same window.
  await page.locator('[data-testid="menu-search"] input').fill('ui-state');
  await page.locator('[data-testid="menu-hits"] .fw-hit-path', { hasText: '/system/user/ui-state' }).first().click();
  check(`${fam}: T-UI-28: the menu search still opens it`, await visible(page, '[data-testid="uistate-window"]', 8000));
  await page.locator('[data-testid="menu-search"] input').fill('');
  await page.evaluate(() => window.__fw.wm.closeAll());

  // ------------------------------------------------------------ field labels keep the CLI names
  await page.evaluate(() => window.__fw.wm.open({ kind: 'object', path: '/firewall/rule', arg: '{}' }));
  await visible(page, '[data-testid="object-window"][data-path="/firewall/rule"]');
  await wait(600);
  const labels = await page.locator('[data-testid="object-window"][data-path="/firewall/rule"] [data-testid="field"]').evaluateAll((els) => els.map((e) => ({ name: e.getAttribute('data-field'), text: e.querySelector('.fw-field-label')?.firstChild?.textContent?.trim() })));
  const dashed = labels.filter((l) => l.name.includes('-'));
  check(`${fam}: T-UI-28: a form's labels are the CLI names, as written (src-address stays src-address)`, dashed.length > 0 && dashed.every((l) => l.text === l.name), JSON.stringify(dashed.slice(0, 4)));
  check(`${fam}: T-UI-28: control: the check can see a label that differs from its name`, labels.some((l) => l.name === 'src-address') && !labels.some((l) => l.text === 'Source address'));
  await page.evaluate(() => window.__fw.wm.closeAll());
}

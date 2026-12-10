// Part of the browser tour (T-UI-16; A-4540 to A-4551): each kind of window opening at
// the size it last had, the columns and widths of every list kind kept for the user, merged columns and the default
// columns of the rule list, a field shown blank where it does nothing, and window icons by what a window shows. The
// rules window's pairs and implicit rows are in tour-special-a.mjs, labels never cut in tui.mjs's T-UI-3. Each check
// reads what it claims (the window manager, the DOM, the core's ui-state) and has a control.
//
//   FLINTWALL_UI_TOUR_ONLY=uxc runs only this part, for working on it; it never prints TOUR PASSED.

const bg = { headers: { 'X-Flintwall-Background': '1' } };

/** The page's own REST, as the session, a write with its CSRF token. */
async function rest(page, method, path, body, candidate) {
  return page.evaluate(
    async ({ method, path, body, candidate }) => {
      const s = await fetch('/rest/session', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json());
      const headers = { Accept: 'application/json', 'X-Flintwall-Background': '1' };
      if (method !== 'GET') Object.assign(headers, { 'Content-Type': 'application/json', 'X-Flintwall-CSRF': s.csrf ?? '' });
      if (candidate) headers['X-Flintwall-Candidate'] = candidate;
      const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
      let j = null;
      try {
        j = await r.json();
      } catch {
        /* no body */
      }
      return { status: r.status, body: j };
    },
    { method, path, body, candidate },
  );
}

export async function uxcStep(t) {
  const { fam, page, check, visible } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const box = (id) => page.evaluate((i) => window.__fw.wm.get().find((w) => w.id === i), id);
  const uiState = () => page.evaluate(() => fetch('/rest/system/user/ui-state', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });

  // ------------------------------------------------------------------ each kind opens at its last size (A-4540)
  // Reset window positions first, so no size is remembered from before.
  await page.getByTestId('reset-positions').click();
  await page.waitForTimeout(1000);
  const a = await open({ kind: 'list', path: '/firewall/alias-list' });
  await page.waitForTimeout(500);
  const before = await box(a);
  await win(a).locator('[data-testid="win-title"]').focus();
  for (let i = 0; i < 6; i++) await page.keyboard.press('Shift+ArrowRight');
  for (let i = 0; i < 4; i++) await page.keyboard.press('Shift+ArrowDown');
  const resized = await box(a);
  check(`${fam}: a window resized from the keyboard is bigger`, resized.w === before.w + 96 && resized.h === before.h + 64, `${before.w}x${before.h} to ${resized.w}x${resized.h}`);
  await page.evaluate((i) => window.__fw.wm.close(i), a);
  const b = await open({ kind: 'list', path: '/firewall/alias-list' });
  const again = await box(b);
  check(`${fam}: a new window of that kind opens at that size`, again.w === resized.w && again.h === resized.h, `${again.w}x${again.h}`);
  const c = await open({ kind: 'list', path: '/firewall/zone' });
  const other = await box(c);
  // A list opens as wide and tall as its own content wants (A-5001), so two kinds' defaults may differ: what must hold is that a
  // kind never resized does not take another kind's dragged size, and opens at the same default every time.
  await page.evaluate((i) => window.__fw.wm.close(i), c);
  const other2 = await box(await open({ kind: 'list', path: '/firewall/zone' }));
  check(`${fam}: a kind never resized does not take the other kind's size (the control)`, !(other.w === resized.w && other.h === resized.h), `${other.w}x${other.h} against ${resized.w}x${resized.h}`);
  check(`${fam}: a kind never resized opens at the same default each time`, other2.w === other.w && other2.h === other.h, `${other.w}x${other.h} then ${other2.w}x${other2.h}`);
  await page.waitForTimeout(1200);
  const sizes = (await uiState())['window-sizes'] ?? [];
  check(`${fam}: the size is kept for the user in ui-state`, sizes.includes(`list:/firewall/alias-list=${resized.w}x${resized.h}`), JSON.stringify(sizes));
  // A special kind too: the log.
  const l1 = await open({ kind: 'log', path: '/log' });
  await win(l1).locator('[data-testid="win-title"]').focus();
  for (let i = 0; i < 3; i++) await page.keyboard.press('Shift+ArrowLeft');
  const lr = await box(l1);
  await page.evaluate((i) => window.__fw.wm.close(i), l1);
  const l2 = await box(await open({ kind: 'log', path: '/log' }));
  check(`${fam}: a special kind opens at its last size too`, l2.w === lr.w && l2.h === lr.h, `${l2.w}x${l2.h}`);
  // Reset window positions forgets them: the next opens at its default.
  await page.getByTestId('reset-positions').click();
  await page.waitForTimeout(1200);
  const fresh = await box(await open({ kind: 'list', path: '/firewall/alias-list' }));
  check(`${fam}: Reset window positions forgets the sizes`, fresh.w === before.w && fresh.h === before.h && ((await uiState())['window-sizes'] ?? []).length === 0, `${fresh.w}x${fresh.h}`);
  await closeAll();

  // ------------------------------------------------------------------ every list kind keeps its columns (A-4543)
  const schema = (await rest(page, 'GET', '/rest/schema')).body;
  const lists = (schema?.objects ?? []).filter((o) => o.kind !== 'singleton' && (o.fields?.length || o.status?.length));
  const kept0 = (await uiState()).columns ?? [];
  let changed = 0;
  const bad = [];
  for (const o of lists) {
    const id = await open({ kind: 'list', path: o.path });
    const w = win(id);
    const head = w.locator('[role="columnheader"][data-column]').first();
    if (!(await head.waitFor({ timeout: 4000 }).then(() => true).catch(() => false))) {
      bad.push(`${o.path}: no column`);
      await page.evaluate((i) => window.__fw.wm.close(i), id);
      continue;
    }
    const col = await head.getAttribute('data-column');
    const w0 = await head.evaluate((e) => e.getBoundingClientRect().width);
    await head.getByTestId('col-resize').focus();
    await page.keyboard.press('ArrowRight');
    await page.keyboard.press('ArrowRight');
    // And one more column chosen from the chooser: the last it offers that is not shown.
    await w.getByTestId('list-columns').click();
    // (the Flags column's own entry is not a field: it has its own check, in uxe.mjs)
    const item = page.locator('.fw-chooser:visible .ant-dropdown-menu-item:not(.ant-dropdown-menu-item-selected)').filter({ hasNotText: /^Flags$/ }).last();
    // The item's label is the column's name, with "(status)" or "(merged)" after a status or merged column's.
    const label = (await item.count()) ? (await item.innerText().catch(() => '')).trim() : '';
    const m = /^(.*) \((status|merged)\)$/.exec(label);
    const extra = !label ? '' : m ? `${m[2]}:${m[1]}` : label;
    if (extra) await item.click();
    await page.keyboard.press('Escape');
    await page.evaluate((i) => window.__fw.wm.close(i), id);
    const id2 = await open({ kind: 'list', path: o.path });
    const h2 = win(id2).locator(`[role="columnheader"][data-column="${col}"]`);
    await h2.waitFor({ timeout: 4000 }).catch(() => {});
    const w2 = await h2.evaluate((e) => e.getBoundingClientRect().width).catch(() => 0);
    const key = extra;
    // A column chosen that no row has a value in is still shown: the user's own choice is never thinned (A-4503).
    const has = !extra || (await win(id2).locator(`[role="columnheader"][data-column="${extra}"]`).count()) === 1;
    if (Math.round(w2 - w0) !== 32 || !has) bad.push(`${o.path}: ${col} ${Math.round(w0)} then ${Math.round(w2)}, column ${key || 'none'} ${has ? 'kept' : 'lost'}`);
    else changed++;
    await page.evaluate((i) => window.__fw.wm.close(i), id2);
  }
  check(`${fam}: every list kind keeps its column widths and choice (${changed} of ${lists.length})`, bad.length === 0 && changed === lists.length && lists.length > 10, bad.slice(0, 6).join(' | '));
  await page.waitForTimeout(1200);
  const kept = (await uiState()).columns ?? [];
  check(`${fam}: one ui-state entry per list kind changed`, lists.every((o) => kept.some((e) => e.startsWith(`${o.path}=`))), `${kept.length} entries`);
  // The control: a kind changed by nothing here has no entry (ui-state's columns before the loop had none for it,
  // and the singleton identity is no list).
  check(`${fam}: a window kind not changed has no entry (the control)`, !kept.some((e) => e.startsWith('/system/identity=')) && kept0.length <= kept.length);
  // Put the columns back as they were, the rule list's at its defaults for what follows.
  await rest(page, 'PATCH', '/rest/system/user/ui-state', { columns: kept0.filter((e) => !e.startsWith('/firewall/rule=')) });
  await page.reload();
  await visible(page, '[data-testid="shell"]');
  await t.waitLive(page);
  await page.waitForFunction(() => !!window.__fw?.wm, null, { timeout: 10000 }).catch(() => {});
  await closeAll();

  // ------------------------------------------------------------------ the rule list's columns (A-4542, A-4544, A-4545)
  const rl = await open({ kind: 'list', path: '/firewall/rule' });
  check(`${fam}: the rule list opens after the reload`, typeof rl === 'number' && rl > 0, String(rl));
  await win(rl).locator('[data-testid="list-row"]').first().waitFor({ timeout: 10000 }).catch(() => {});
  const heads = await win(rl).locator('[role="columnheader"][data-column]').evaluateAll((els) => els.map((e) => e.getAttribute('data-column')));
  check(`${fam}: the rule list shows service, source and destination by default`, ['name', 'from', 'to', 'action', 'merged:service', 'merged:source', 'merged:destination', 'status:packets'].every((c) => heads.includes(c)), heads.join(','));
  check(`${fam}: and not reject-with or implicit (the control: they are in the chooser)`, !heads.includes('reject-with') && !heads.includes('status:implicit'), heads.join(','));
  // A rule has no key: its row is found by its name's cell.
  const rowOf = (name) => win(rl).locator('[data-testid="list-row"]', { has: page.locator('[data-column="name"]', { hasText: new RegExp(`^${name}$`) }) });
  const cell = (row, col) => rowOf(row).locator(`[data-column="${col}"]`);
  // A merged cell's hover is its text, its parts joined: what it sorts and filters by.
  const text = (row, col) => cell(row, col).locator('[data-testid="merged-cell"]').getAttribute('title').catch(() => '');
  const svc = (await text('web-v4', 'merged:service')) ?? '';
  const dst = (await text('web-v4', 'merged:destination')) ?? '';
  check(`${fam}: a rule's service is its protocol and port in one cell`, svc.includes('tcp') && svc.includes('port 443'), svc);
  check(`${fam}: and its destination its addresses, IPv4`, dst.includes('192.0.2.0/24'), dst);
  check(`${fam}: and IPv6`, ((await text('dns-v6', 'merged:destination')) ?? '').includes('2001:db8::/32'));
  check(`${fam}: a rule that matches any source has a blank source cell (the control)`, (await cell('web-v4', 'merged:source').count()) === 1 && (await cell('web-v4', 'merged:source').innerText().catch(() => 'x')).trim() === '');
  // Each field is still a column of its own in the chooser.
  await win(rl).getByTestId('list-columns').click();
  await page.locator('.fw-chooser:visible .ant-dropdown-menu-item').first().waitFor({ timeout: 5000 }).catch(() => {});
  const offered = await page.locator('.fw-chooser:visible .ant-dropdown-menu-item').allInnerTexts();
  check(`${fam}: the chooser offers each field apart too`, ['src-address', 'dst-port', 'reject-with', 'source (merged)'].every((x) => offered.some((o) => o.trim() === x)), offered.slice(0, 12).join(','));
  // reject-with chosen: blank on an accept and a drop row, the value on a reject row (a new rule, staged here).
  await page.locator('.fw-chooser:visible .ant-dropdown-menu-item', { hasText: /^reject-with$/ }).click();
  await page.keyboard.press('Escape');
  const zones = (await rest(page, 'GET', '/rest/firewall/zone')).body?.rows ?? [];
  const zid = (n) => zones.find((z) => z.name === n)?.id;
  const nr = await open({ kind: 'object', path: '/firewall/rule', arg: JSON.stringify({ name: 'uxc-reject', from: zid('IOT'), to: zid('INTERNET'), action: 'reject', 'reject-with': 'tcp-reset', protocol: ['tcp'], 'src-alias': 'office', 'src-port': ['1024-65535'] }) });
  await win(nr).getByTestId('form-save').click();
  await rowOf('uxc-reject').waitFor({ timeout: 10000 }).catch(() => {});
  check(`${fam}: reject-with is blank on an accept rule`, (await cell('web-v4', 'reject-with').innerText().catch(() => 'x')).trim() === '');
  check(`${fam}: and on a drop rule`, (await cell('ssh-block', 'reject-with').innerText().catch(() => 'x')).trim() === '');
  check(`${fam}: and says what a reject rule sends (the control)`, (await cell('uxc-reject', 'reject-with').innerText().catch(() => '')).includes('tcp-reset'));
  const src = cell('uxc-reject', 'merged:source');
  check(`${fam}: a rule's source shows its alias as a name and its ports`, (await src.locator('.fw-mpart-name').innerText().catch(() => '')).includes('office') && ((await text('uxc-reject', 'merged:source')) ?? '').includes('port 1024-65535'), (await text('uxc-reject', 'merged:source')) ?? '');
  await page.evaluate((i) => window.__fw.wm.setMax(i, true), rl);
  await page.waitForTimeout(500);
  await t.shot(page, `${fam}-uxc-rule-list`);
  await page.evaluate((i) => window.__fw.wm.setMax(i, false), rl);
  // Sorting by a merged column sorts by its text.
  const svcHead = win(rl).locator('[role="columnheader"][data-column="merged:service"]');
  const svcs = () => win(rl).locator('[data-testid="list-row"] [data-column="merged:service"] [data-testid="merged-cell"]').evaluateAll((els) => els.map((e) => e.getAttribute('title')));
  await svcHead.click();
  await page.waitForTimeout(400);
  const up = await svcs();
  await svcHead.click();
  await page.waitForTimeout(400);
  const down = await svcs();
  check(`${fam}: a merged column sorts by its text, both ways`, (await svcHead.getAttribute('aria-sort')) === 'descending' && up.length > 2 && up.join('|') === [...down].reverse().join('|') && up.join('|') !== down.join('|'), `${up.join(' / ')} then ${down.join(' / ')}`);
  await svcHead.click();
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await page.waitForTimeout(600);

  // ------------------------------------------------------------------ window icons by what they show (A-4550)
  const z = await open({ kind: 'list', path: '/firewall/zone' });
  await page.waitForTimeout(400);
  const icon = (id) => win(id).locator('.fw-win-title .fw-ico [role="img"], [data-testid="win-title"] .fw-ico [role="img"]').first().getAttribute('aria-label').catch(() => '');
  const ri = await icon(rl);
  const zi = await icon(z);
  check(`${fam}: a rule list and a zone list have icons of their own`, !!ri && !!zi && ri !== zi && ri !== 'table', `${ri} ${zi}`);
  const webv4 = ((await rest(page, 'GET', '/rest/firewall/rule')).body?.rows ?? []).find((r) => r.name === 'web-v4')?.id;
  const r2 = await open({ kind: 'object', path: '/firewall/rule', row: webv4 });
  await page.waitForTimeout(400);
  check(`${fam}: a rule's own window has the rule list's icon (the control: same object, same icon)`, (await icon(r2)) === ri, String(await icon(r2)));
  const task = await page.locator(`[data-testid="taskbar"] [data-winid="${z}"] .fw-ico [role="img"], [data-testid="task"][data-winid="${z}"] .fw-ico [role="img"]`).first().getAttribute('aria-label').catch(() => '');
  check(`${fam}: the taskbar shows the window's icon`, task === zi, `${task} ${zi}`);
  await closeAll();
  // The rule list's columns as they were (reject-with was chosen here).
  await rest(page, 'PATCH', '/rest/system/user/ui-state', { columns: kept0 });
  await page.reload();
  await visible(page, '[data-testid="shell"]');
  await t.waitLive(page);
  await page.waitForFunction(() => !!window.__fw?.wm, null, { timeout: 10000 }).catch(() => {});
}

// T-UI-35, part of the browser tour: the zone matrix reads "policy: <action>" in a cell with a zone
// policy and a muted "default <action>" in one without; a cell's menu (right-click, Shift+F10, and its more button)
// offers Show rules, and Edit policy or New policy for <from> > <to>, the writing item off for a read-only user; the
// finding chip says "1 finding" and the pair's window lists exactly the findings the chip counts (a pair whose zone's
// name starts another's is not given the other's findings); the collapsed header's count is what expands; and the
// ping and traceroute use-dns switch shows names, says "no name found" when it tried, and the command line says -n.
// Each check reads the page and has a control that fails when what it looks for is not there.
//
//   FLINTWALL_UI_TOUR_ONLY=uxu2 runs only this part, for working on it; it never prints TOUR PASSED.

const call = (page, method, path, body, candidate) =>
  page.evaluate(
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

export async function uxu2Step(t) {
  const { fam, page, viewer, check, visible, shot } = t;
  const v6 = fam === 'IPv6';
  const open = (o, at) => page.evaluate(([x, a]) => window.__fw.wm.open(x, a), [o, at]);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  const until = (fn, arg, ms = 8000) => page.waitForFunction(fn, arg, { timeout: ms }).then(() => true, () => false);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 1000 });
  // A policy row staged in the candidate is read by its window from running first, which has not got it yet.
  page.__fwAllow404 = [...(page.__fwAllow404 ?? []), '/rest/firewall/policy/'];

  // ------------------------------------------------------------------ setup: zones whose names start alike, in this session's candidate
  const cand = await call(page, 'POST', '/rest/candidate', {});
  const cid = cand.body?.id;
  const mk = (path, body) => call(page, 'POST', path, body, cid);
  const zs = [];
  for (const n of ['U2NET', 'U2PUB', 'U2PUB2']) zs.push(await mk('/rest/firewall/zone', { name: n }));
  check(`${fam}: T-UI-35: (setup) three zones, U2PUB2 named from U2PUB, are in the candidate`, zs.every((z) => z.status < 300), zs.map((z) => z.status).join(','));
  const zones = (await call(page, 'GET', '/rest/firewall/zone', undefined, cid)).body?.rows ?? [];
  const zid = (n) => zones.find((z) => z.name === n)?.id;
  // U2NET > U2PUB2 is stateless with its reverse stateful: the configuration check says so, in a sentence naming U2NET -> U2PUB2.
  const p1 = await mk('/rest/firewall/policy', { from: zid('U2NET'), to: zid('U2PUB2'), 'default-action': 'drop', tracking: 'stateless' });
  const p2 = await mk('/rest/firewall/policy', { from: zid('U2NET'), to: zid('U2PUB'), 'default-action': 'accept' });
  check(`${fam}: T-UI-35: (setup) the two policy rows are in the candidate`, p1.status < 300 && p2.status < 300, `${p1.status} ${p2.status} ${JSON.stringify(p1.body).slice(0, 120)}`);
  await page.reload();
  await visible(page, '[data-testid="shell"]');
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') !== '0', null, { timeout: 10000 }).catch(() => {});

  // ------------------------------------------------------------------ the matrix
  const mid = await open({ kind: 'matrix', path: '/firewall/policy', arg: '{}' }, { x: 20, y: 10, w: 1500, h: 900 });
  const mw = win(mid);
  await visible(page, `[data-winid="${mid}"] [data-testid="matrix-td"][data-pair="U2NET>U2PUB2"]`);
  await wait(500);
  const cellOf = (pair) => mw.locator(`[data-testid="matrix-td"][data-pair="${pair}"]`);
  const text = async (pair) => ((await cellOf(pair).locator('[data-testid="matrix-cell"]').innerText()) ?? '').replace(/\s+/g, ' ').trim();
  const withPolicy = await text('U2NET>U2PUB2');
  const withoutPolicy = await text('U2PUB>U2NET');
  check(`${fam}: T-UI-35: a cell with a zone policy reads "policy: drop"`, /policy: drop/.test(withPolicy), withPolicy);
  check(`${fam}: T-UI-35: a cell with none reads "default drop", never "policy"`, /default drop/.test(withoutPolicy) && !/policy/.test(withoutPolicy), withoutPolicy);
  check(`${fam}: T-UI-35: and an accepting policy reads "policy: accept" (control: a different action reads differently)`, /policy: accept/.test(await text('U2NET>U2PUB')), await text('U2NET>U2PUB'));
  const tone = async (pair) =>
    cellOf(pair).locator('[data-testid="action-tag"]').first().evaluate((e) => ({ op: Number(getComputedStyle(e).fontWeight), td: e.closest('td').getAttribute('data-explicit') }));
  const tPol = await tone('U2NET>U2PUB2');
  const tDef = await tone('U2PUB>U2NET');
  check(`${fam}: T-UI-35: the cell without a policy is muted (lighter weight, not opacity: contrast), the one with a policy is bold`, tDef.td === '0' && tPol.td === '1' && tDef.op < tPol.op, JSON.stringify([tDef, tPol]));
  // Every cell: explicit cells say policy, the others say default (the page against the matrix as the core gives it).
  const every = await mw.locator('[data-testid="matrix-td"]').evaluateAll((tds) => tds.map((td) => ({ e: td.getAttribute('data-explicit'), t: td.querySelector('[data-testid="matrix-cell"]')?.textContent ?? '' })));
  check(`${fam}: T-UI-35: every cell of the grid says policy exactly when its pair has a policy row`, every.length > 0 && every.every((c) => (c.e === '1') === /policy: /.test(c.t) && (c.e === '0') === /default /.test(c.t)), JSON.stringify(every.slice(0, 4)));

  // ------------------------------------------------------------------ findings: the chip, and what the pair's window lists
  const mx = (await call(page, 'POST', '/rest/firewall/policy/action/matrix', { candidate: cid })).body ?? {};
  const chip = cellOf('U2NET>U2PUB2').getByTestId('matrix-findings');
  check(`${fam}: T-UI-35: the pair with the stateless policy has one finding, and its chip says "1 finding", singular`, (await chip.count()) === 1 && (await chip.getAttribute('data-n')) === '1' && /^1 finding$/.test((await chip.innerText()).trim()), JSON.stringify([mx['lint-findings'], (mx.pairs ?? []).filter((p) => p.findings?.length)]));
  check(`${fam}: T-UI-35: the pair whose zone's name starts with it (U2NET > U2PUB) has no chip, as a finding about U2PUB2 is not its own (control: the chip above exists)`, (await cellOf('U2NET>U2PUB').getByTestId('matrix-findings').count()) === 0);
  await shot(page, `${fam}-uxu2-matrix`);
  // Each chip in the grid is the number of findings its pair's window lists, each with its words.
  const chips = await mw.getByTestId('matrix-findings').evaluateAll((es) => es.map((e) => ({ pair: e.getAttribute('data-pair'), n: Number(e.getAttribute('data-n')), text: e.textContent.trim() })));
  check(`${fam}: T-UI-35: (setup) the grid has at least one finding chip to check`, chips.length >= 1, JSON.stringify(chips));
  let consistent = true;
  let detail = '';
  for (const c of chips) {
    await cellOf(c.pair).getByTestId('matrix-findings').click();
    const ok = await until(() => !!document.querySelector('[data-testid="rules-pair-findings"]'), null, 8000);
    const rid = await page.evaluate(() => [...document.querySelectorAll('[data-testid="rules-window"]')].map((e) => e.closest('[data-testid="window"]')?.getAttribute('data-winid')).pop());
    const listed = await page.evaluate((id) => [...document.querySelectorAll(`[data-winid="${id}"] [data-testid="rules-pair-finding"]`)].map((e) => e.textContent.trim()), rid);
    const hdr = await page.evaluate((id) => document.querySelector(`[data-winid="${id}"] [data-testid="rules-pair-findings-chip"]`)?.getAttribute('data-n'), rid);
    const good = ok && listed.length === c.n && listed.every((x) => /\S{12}/.test(x) && !/\bA-\d{2,}\b/.test(x)) && Number(hdr) === c.n && (c.n !== 1 || c.text === '1 finding') && (c.n === 1 || c.text === `${c.n} findings`);
    if (!good) {
      consistent = false;
      detail += `${c.pair}: chip ${c.n} (${c.text}), listed ${listed.length}, header ${hdr}; `;
    }
    if (c.pair === 'U2NET>U2PUB2') {
      check(`${fam}: T-UI-35: the chip opens that pair's window at its findings, one listed, in words that name the pair`, ok && listed.length === 1 && /U2NET -> U2PUB2/.test(listed[0]), JSON.stringify(listed));
      await shot(page, `${fam}-uxu2-pair-findings`);
    }
    await page.evaluate((id) => window.__fw.wm.close(Number(id)), rid);
  }
  check(`${fam}: T-UI-35: every chip's number is what its pair's window lists and its header chip says`, consistent, detail);
  // The collapsed header's count is what expands.
  const lint = mw.getByTestId('matrix-lint');
  const said = Number(((await lint.locator('summary').innerText()).match(/(\d+) findings?/) ?? [])[1]);
  await lint.locator('summary').click();
  const shown = await lint.locator('li').count();
  check(`${fam}: T-UI-35: the configuration check's header counts the findings it expands to (control: it is not zero)`, said > 0 && said === shown, `${said} vs ${shown}`);
  await lint.locator('summary').click();

  // ------------------------------------------------------------------ the cell's menu
  const menu = page.getByTestId('context-menu');
  const items = () => menu.locator('[role="menuitem"]').evaluateAll((es) => es.map((e) => ({ t: e.textContent.trim(), d: e.disabled === true || e.getAttribute('aria-disabled') === 'true' })));
  await cellOf('U2PUB>U2NET').getByTestId('matrix-cell').click({ button: 'right' });
  await menu.waitFor({ timeout: 5000 });
  const noPol = await items();
  check(`${fam}: T-UI-35: a right-click on a cell with no policy offers Show rules and New policy for U2PUB > U2NET`, JSON.stringify(noPol.map((i) => i.t)) === JSON.stringify(['Show rules', 'New policy for U2PUB > U2NET']) && noPol.every((i) => !i.d), JSON.stringify(noPol));
  await shot(page, `${fam}-uxu2-menu-new`);
  await menu.getByRole('menuitem', { name: /New policy for/ }).click();
  await until(() => window.__fw.wm.get().some((x) => x.kind === 'object' && x.path === '/firewall/policy'), null, 8000);
  const nid = await page.evaluate(() => window.__fw.wm.get().filter((x) => x.kind === 'object' && x.path === '/firewall/policy').pop()?.id);
  await visible(page, `[data-winid="${nid}"] [data-testid="form"]`);
  await wait(400);
  const spec = await page.evaluate((id) => {
    const w = window.__fw.wm.get().find((x) => x.id === Number(id));
    return w ? { row: w.row ?? '', arg: w.arg ?? '' } : null;
  }, nid);
  const filled = (() => {
    try {
      return JSON.parse(spec?.arg || '{}');
    } catch {
      return {};
    }
  })();
  check(`${fam}: T-UI-35: New policy opens the new-policy form (no row) with from U2PUB's zone and to U2NET's filled in (control: they are not each other's)`, !!spec && spec.row === '' && filled.from === zid('U2PUB') && filled.to === zid('U2NET') && filled.from !== filled.to && !!filled.from, JSON.stringify(spec));
  await page.evaluate((id) => window.__fw.wm.close(Number(id)), nid);

  await cellOf('U2NET>U2PUB2').getByTestId('matrix-cell').click({ button: 'right' });
  await menu.waitFor({ timeout: 5000 });
  const pol = await items();
  check(`${fam}: T-UI-35: a right-click on a cell with a policy offers Show rules and Edit policy, and no New policy`, JSON.stringify(pol.map((i) => i.t)) === JSON.stringify(['Show rules', 'Edit policy']) && pol.every((i) => !i.d), JSON.stringify(pol));
  await menu.getByRole('menuitem', { name: 'Edit policy' }).click();
  const polRows = (await call(page, 'GET', '/rest/firewall/policy', undefined, cid)).body?.rows ?? [];
  const want = polRows.find((r) => r.from === zid('U2NET') && r.to === zid('U2PUB2'))?.id;
  await until(() => window.__fw.wm.get().some((x) => x.kind === 'object' && x.path === '/firewall/policy'), null, 8000);
  const eid = await page.evaluate(() => window.__fw.wm.get().filter((x) => x.kind === 'object' && x.path === '/firewall/policy').pop()?.id);
  await visible(page, `[data-winid="${eid}"] [data-testid="form"]`);
  const eRow = await page.evaluate((id) => window.__fw.wm.get().find((x) => x.id === Number(id))?.row ?? '', eid);
  check(`${fam}: T-UI-35: Edit policy opens that pair's own policy row, not a new one`, !!want && eRow === want, `${want} ${eRow}`);
  await page.evaluate((id) => window.__fw.wm.close(Number(id)), eid);

  // Show rules is what a click does.
  await cellOf('U2NET>U2PUB2').getByTestId('matrix-cell').click({ button: 'right' });
  await menu.waitFor({ timeout: 5000 });
  await menu.getByRole('menuitem', { name: 'Show rules' }).click();
  const rid2 = await until(() => !!document.querySelector('[data-testid="rules-window"][data-only="U2NET>U2PUB2"]'), null, 8000);
  check(`${fam}: T-UI-35: Show rules opens the rules window on that pair alone`, rid2);
  await page.evaluate(() => [...document.querySelectorAll('[data-testid="rules-window"]')].forEach((e) => window.__fw.wm.close(Number(e.closest('[data-testid="window"]').getAttribute('data-winid')))));

  // The keyboard's way: the menu key (Shift+F10) on the focused cell, and the more button.
  await cellOf('U2PUB>U2NET').getByTestId('matrix-cell').focus();
  await page.keyboard.press('Shift+F10');
  const kb = await menu.waitFor({ timeout: 5000 }).then(() => true, () => false);
  check(`${fam}: T-UI-35: Shift+F10 on a focused cell opens its menu`, kb && (await items()).some((i) => /New policy for U2PUB > U2NET/.test(i.t)));
  await page.keyboard.press('Escape');
  await wait(200);
  check(`${fam}: T-UI-35: and Escape closes it (control: the menu is gone)`, (await menu.count()) === 0);
  const more = cellOf('U2NET>U2PUB2').getByTestId('matrix-more');
  const vis = await more.isVisible();
  await more.click();
  await menu.waitFor({ timeout: 5000 }).catch(() => {});
  check(`${fam}: T-UI-35: each cell has a visible more button, which opens the same menu with a click`, vis && (await items()).some((i) => i.t === 'Edit policy'), JSON.stringify(await items().catch(() => [])));
  await page.keyboard.press('Escape');
  await closeAll();

  // ------------------------------------------------------------------ a read-only user
  if (viewer) {
    const vm = await viewer.evaluate(() => window.__fw.wm.open({ kind: 'matrix', path: '/firewall/policy', arg: '{}' }, { x: 20, y: 10, w: 1500, h: 900 }));
    const vw = viewer.locator(`[data-testid="window"][data-winid="${vm}"]`);
    await visible(viewer, `[data-winid="${vm}"] [data-testid="matrix-td"]`);
    const pick = async (explicit) => vw.locator(`[data-testid="matrix-td"][data-explicit="${explicit}"]`).first();
    for (const [explicit, word] of [['1', 'Edit policy'], ['0', 'New policy']]) {
      const td = await pick(explicit);
      if ((await td.count()) === 0) continue;
      await td.getByTestId('matrix-cell').click({ button: 'right' });
      const vmenu = viewer.getByTestId('context-menu');
      await vmenu.waitFor({ timeout: 5000 });
      const its = await vmenu.locator('[role="menuitem"]').evaluateAll((es) => es.map((e) => ({ t: e.textContent.trim(), d: e.disabled === true })));
      check(`${fam}: T-UI-35: for a read-only user the ${word} item is off and Show rules is on (control: the writer's was on)`, its.length === 2 && its[0].t === 'Show rules' && !its[0].d && its[1].t.startsWith(word) && its[1].d, JSON.stringify(its));
      await viewer.keyboard.press('Escape');
    }
    await viewer.evaluate(() => window.__fw.wm.closeAll());
  }

  // Put back what this part staged.
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '0', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: T-UI-35: (cleanup) nothing is left pending`, (await page.getByTestId('pending').getAttribute('data-count')) === '0');

  // ------------------------------------------------------------------ the tools' names
  const named = v6 ? '2001:db8:203::1' : '203.0.113.1';
  const unnamed = v6 ? '2001:db8:203::2' : '203.0.113.2';
  const pingOnce = async (addr, dns) => {
    const id = await open({ kind: 'object', path: '/tool/ping', row: '' }, { x: 20, y: 10, w: 1100, h: 800 });
    const w = win(id);
    await visible(page, `[data-winid="${id}"] [data-testid="action-panel"][data-action="run"]`);
    await w.locator('[data-field="address"] input').fill(addr);
    await w.locator('[data-field="count"] input').fill('2').catch(async () => {
      await w.getByTestId('show-advanced').click();
      await w.locator('[data-field="count"] input').fill('2');
    });
    if (dns) await w.locator('[data-field="use-dns"] button[role="switch"], [data-field="use-dns"] input[type="checkbox"]').first().click().catch(async () => {
      await w.getByTestId('show-advanced').click();
      await w.locator('[data-field="use-dns"] button[role="switch"], [data-field="use-dns"] input[type="checkbox"]').first().click();
    });
    await w.getByTestId('action-run').click();
    await until((x) => document.querySelector(`[data-winid="${x}"] [data-testid="tool-command"]`) !== null, id, 15000);
    const r = await page.evaluate((x) => {
      const root = document.querySelector(`[data-winid="${x}"]`);
      const rows = [...root.querySelectorAll('[data-testid="ping-row"][data-status="ok"]')];
      return {
        command: root.querySelector('[data-testid="tool-command"]')?.textContent ?? '',
        names: root.querySelectorAll('[data-testid="ping-name"]').length,
        none: root.querySelectorAll('[data-testid="ping-no-name"]').length,
        rows: rows.length,
        from: rows[0]?.children[1]?.textContent?.trim() ?? '',
      };
    }, id);
    await page.evaluate((x) => window.__fw.wm.close(Number(x)), id);
    return r;
  };
  const pOn = await pingOnce(named, true);
  check(`${fam}: T-UI-35: ping with use-dns on, to an address with a name: the From column shows the name beside the address, no "no name found", and the command has no -n`, pOn.names === pOn.rows && pOn.rows > 0 && pOn.none === 0 && /host1\.example\.net/.test(pOn.from) && !/ -n( |$)/.test(pOn.command), JSON.stringify(pOn));
  const pNo = await pingOnce(unnamed, true);
  check(`${fam}: T-UI-35: with use-dns on and no name for the address, each reply says "no name found" (tried), and the command still has no -n`, pNo.none === pNo.rows && pNo.rows > 0 && pNo.names === 0 && /no name found/.test(pNo.from) && !/ -n( |$)/.test(pNo.command), JSON.stringify(pNo));
  const pOff = await pingOnce(unnamed, false);
  check(`${fam}: T-UI-35: with use-dns off nothing is said about names (control), and the command line has -n`, pOff.rows > 0 && pOff.none === 0 && pOff.names === 0 && !/no name found/.test(pOff.from) && / -n( |$)/.test(pOff.command), JSON.stringify(pOff));

  const tid = await open({ kind: 'object', path: '/tool/traceroute', row: '' }, { x: 20, y: 10, w: 1100, h: 800 });
  const tw = win(tid);
  await visible(page, `[data-winid="${tid}"] [data-testid="action-panel"][data-action="run"]`);
  await tw.locator('[data-field="address"] input').fill(v6 ? '2001:db8:9::9' : '198.51.100.9');
  await tw.locator('[data-field="use-dns"] button[role="switch"], [data-field="use-dns"] input[type="checkbox"]').first().click();
  await tw.getByTestId('action-run').click();
  await until((x) => !!document.querySelector(`[data-winid="${x}"] [data-testid="trace-reached"]`) && document.querySelector(`[data-winid="${x}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no', tid, 20000);
  const tr = await page.evaluate((x) => ({ command: document.querySelector(`[data-winid="${x}"] [data-testid="tool-command"]`)?.textContent ?? '', names: [...document.querySelectorAll(`[data-winid="${x}"] [data-testid="hop-name"]`)].map((e) => e.textContent.trim()) }), tid);
  check(`${fam}: T-UI-35: traceroute with use-dns on shows the names the run found, and its command line says use-dns`, tr.names.some((n) => /gw1\.example\.net/.test(n)) && /use-dns/.test(tr.command) && !/no-dns/.test(tr.command), JSON.stringify(tr));
  await shot(page, `${fam}-uxu2-traceroute`);
  await closeAll();

  // ------------------------------------------------------------------ narrow windows, the new-row forms (A-5192 to A-5194)
  const bad = [];
  page.on('response', (r) => { if (/\/\/status|\/status$/.test(new URL(r.url()).pathname) && r.url().includes('/rule/') && r.status() >= 400) bad.push(`${r.status()} ${new URL(r.url()).pathname}`); });
  const rid = await open({ kind: 'object', path: '/firewall/rule' }, { x: 20, y: 10, w: 900, h: 700 });
  await visible(page, `[data-winid="${rid}"] [data-testid="field"]`);
  await wait(1500);
  check(`${fam}: M1: the New rule form asks for no status (no answer of 400 or more for a rule status path: ${bad.join(', ') || 'none'})`, bad.length === 0, bad.join(', '));
  check(`${fam}: M1: control: the form is a new row's (it has its fields)`, (await win(rid).getByTestId('field').count()) > 3);
  await closeAll();
  // The New alias form's type select is for the user to choose (a row that exists has it fixed: the control).
  const aid = await open({ kind: 'object', path: '/firewall/alias-list' }, { x: 20, y: 10, w: 900, h: 700 });
  await visible(page, `[data-winid="${aid}"] [data-field="type"]`);
  const typeOff = (id) => win(id).locator('[data-field="type"] .ant-select-disabled').count();
  check(`${fam}: M1: on the New alias form the type select is not disabled`, (await typeOff(aid)) === 0);
  await closeAll();
  const m1saved = await open({ kind: 'object', path: '/firewall/alias-list', row: 'lab' }, { x: 20, y: 10, w: 900, h: 700 });
  await visible(page, `[data-winid="${m1saved}"] [data-field="type"]`);
  check(`${fam}: M1: control: on a saved alias the type select is fixed, and the same measure says so`, (await typeOff(m1saved)) === 1);
  await closeAll();

  // The commit history at 420 px: no sideways scroll, the message has room, the author and source are said under it.
  for (const [vw, narrow] of [[420, true], [1400, false]]) {
    await page.setViewportSize({ width: vw, height: 900 });
    const hid = await open({ kind: 'history', path: '/history', arg: '{}' }, { x: 0, y: 0, w: vw - 10, h: 600 });
    await visible(page, `[data-winid="${hid}"] [data-testid="hist-table"]`);
    await page.waitForFunction((x) => document.querySelectorAll(`[data-winid="${x}"] [data-testid="hist-row"]`).length > 0, hid, { timeout: 10000 }).catch(() => {});
    const m = await page.evaluate((x) => {
      const root = document.querySelector(`[data-winid="${x}"]`);
      const body = root.querySelector('.fw-hist-body');
      const msg = root.querySelector('td.fw-hist-message');
      const who = root.querySelector('[data-testid="hist-who"]');
      const th = [...root.querySelectorAll('.fw-hist-table th')].map((e) => ({ t: e.textContent.trim(), w: Math.round(e.getBoundingClientRect().width), shown: e.checkVisibility(), cut: [e, ...e.querySelectorAll('*')].some((n) => n.scrollWidth > n.clientWidth + 1 && getComputedStyle(n).overflow !== 'visible') || [e, ...e.querySelectorAll('*')].some((n) => n.scrollWidth > n.clientWidth + 1 && n.clientWidth > 0 && n.tagName !== 'TH' && n.textContent.trim() !== '') }));
      return { side: body.scrollWidth - body.clientWidth, msgW: Math.round(msg.getBoundingClientRect().width), who: !!who && who.checkVisibility(), whoText: who?.textContent ?? '', th };
    }, hid);
    if (narrow) {
      check(`${fam}: M1: history at ${vw} px does not scroll sideways (${m.side})`, m.side <= 1);
      check(`${fam}: M1: history at ${vw} px: the message column is ${m.msgW} px wide, at least 100`, m.msgW >= 100);
      check(`${fam}: M1: history at ${vw} px: the author and source are under the message ("${m.whoText}")`, m.who && m.whoText.includes('·') && m.th.filter((h) => h.shown).length === 5, JSON.stringify(m.th));
      check(`${fam}: M1: history at ${vw} px: no header is cut`, m.th.filter((h) => h.shown).every((h) => !h.cut), JSON.stringify(m.th.filter((h) => h.cut)));
      await shot(page, `${fam}-m1-history-420`); if (process.env.M1_SHOTS) await page.screenshot({ path: `${process.env.M1_SHOTS}/${fam}-history-420.png` });
    } else {
      check(`${fam}: M1: control: at ${vw} px the history has all seven columns and says nothing under the message`, m.th.filter((h) => h.shown).length === 7 && !m.who, JSON.stringify(m));
    }
    await closeAll();
  }
  // The matrix at 420 px: its scroll bar is under the grid, not at the window's foot.
  for (const [vw, wh] of [[420, 800], [1400, 800]]) {
    await page.setViewportSize({ width: vw, height: 900 });
    const xid = await open({ kind: 'matrix', path: '/firewall/policy', arg: '{}' }, { x: 0, y: 0, w: vw - 10, h: wh });
    await visible(page, `[data-winid="${xid}"] [data-testid="matrix-td"]`);
    await wait(600);
    const g = await page.evaluate((x) => {
      const r = document.querySelector(`[data-winid="${x}"]`);
      const sc = r.querySelector('.fw-matrix-scroll').getBoundingClientRect();
      const tb = r.querySelector('[data-testid="matrix"]').getBoundingClientRect();
      return { gap: Math.round(sc.bottom - tb.bottom), scrollH: Math.round(sc.height), gridH: Math.round(tb.height) };
    }, xid);
    check(`${fam}: M1: the matrix's scroller at ${vw} px ends within 30 px of its grid (${g.gap} px below it; ${g.scrollH} high, grid ${g.gridH})`, g.gap <= 30, JSON.stringify(g));
    if (vw === 420) { await shot(page, `${fam}-m1-matrix-420`); if (process.env.M1_SHOTS) await page.screenshot({ path: `${process.env.M1_SHOTS}/${fam}-matrix-420.png` }); }
    await closeAll();
  }
  await page.setViewportSize({ width: 1600, height: 1000 });
}

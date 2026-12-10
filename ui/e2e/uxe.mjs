// Part of the browser tour (T-UI-19; A-4750 to A-4759): a rule shown or edited from where
// an event, a connection, the Why tab, the simulator or an address names it; the address window's cards at several
// sizes in both themes; and the list's flags column. Each check reads what it claims (the DOM, the window manager)
// and has a control.
//
//   FLINTWALL_UI_TOUR_ONLY=uxe runs only this part, for working on it; it never prints TOUR PASSED.

import { pickTheme } from './theme.mjs';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { layoutFaults, textFaults } from './tui.mjs';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');

export async function uxeStep(t) {
  const { fam, page, check, visible, cfg } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const wins = (kind) => page.evaluate((k) => window.__fw.wm.get().filter((w) => w.kind === k).map((w) => ({ id: w.id, arg: w.arg, path: w.path, row: w.row })), kind);
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const theme = (name) => pickTheme(page, name);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  await theme('Light');
  await page.getByTestId('density').getByText('Compact').click();

  // ------------------------------------------------------------------ show a rule from a log row's menu
  const fwId = await open({ kind: 'firewall', path: '/firewall', arg: '{}' });
  const fw = win(fwId);
  const rows = fw.locator('[data-testid="ev-row"]');
  const search = async (w, q) => {
    await w.getByTestId('fw-search').fill(q);
    await w.getByTestId('fw-search').press('Enter');
    await page.waitForTimeout(600);
  };
  await search(fw, 'rule:web-out');
  check(`${fam}: the log has a line of rule web-out to open the menu on`, (await rows.count()) > 0, String(await rows.count()));
  await rows.first().locator('[data-column="time"]').click({ button: 'right' });
  const keys = await page.locator('[data-testid="context-menu"] [data-key]').evaluateAll((els) => els.map((e) => e.getAttribute('data-key')));
  check(`${fam}: a log row's menu has Show rule and Edit rule`, keys.includes('rule-show') && keys.includes('rule-edit'), keys.join(','));
  const nRules0 = (await wins('rules')).length;
  await page.locator('[data-testid="context-menu"] [data-key="rule-show"]').click();
  const rwSel = '[data-testid="rules-window"]';
  check(`${fam}: Show rule opens the Firewall rules window`, await visible(page, `${rwSel} [data-testid="rules-rule"][data-name="web-out"]`), String((await wins('rules')).length));
  check(`${fam}: and it is a new window of the by-zone view`, (await wins('rules')).length === nRules0 + 1 && (await page.locator(rwSel).last().getAttribute('data-view')) === 'zone');
  const rw = page.locator(rwSel).last();
  await page.waitForFunction(() => document.querySelector('[data-testid="rules-rule"][data-name="web-out"]')?.getAttribute('data-flash') === '1', null, { timeout: 8000 }).catch(() => {});
  const row = rw.locator('[data-testid="rules-rule"][data-name="web-out"]');
  check(`${fam}: the rule is marked`, (await row.getAttribute('data-flash')) === '1');
  const pairOf = await row.evaluate((e) => `${e.closest('[data-testid="rules-pair"]')?.getAttribute('data-pair')}:${e.closest('[data-testid="rules-pair"]')?.getAttribute('data-open')}`);
  check(`${fam}: its pair is open (the rule is in DMZ>INTERNET, not the event's pair)`, pairOf === 'DMZ>INTERNET:1', pairOf);
  const inView = await row.evaluate((e) => {
    const r = e.getBoundingClientRect();
    const l = e.closest('.fw-rules-list').getBoundingClientRect();
    return r.top >= l.top - 1 && r.bottom <= l.bottom + 1;
  });
  check(`${fam}: and scrolled into view`, inView);
  check(`${fam}: the other rules are not marked (the control)`, (await rw.locator('[data-testid="rules-rule"][data-flash="1"]').count()) === 1);
  await page.waitForFunction(() => !document.querySelector('[data-testid="rules-rule"][data-flash="1"]'), null, { timeout: 9000 }).catch(() => {});
  check(`${fam}: the mark goes after a few seconds`, (await rw.locator('[data-flash="1"]').count()) === 0);
  check(`${fam}: the window keeps no leftover focus in its state`, !((await wins('rules')).at(-1)?.arg ?? '').includes('"focus"'), (await wins('rules')).at(-1)?.arg);
  await page.screenshot({ path: join(cfg.out, `uxe-${fam}-rules-shown.png`) });

  // ------------------------------------------------------------------ edit it
  await page.evaluate((i) => window.__fw.wm.focus(i), fwId);
  await rows.first().locator('[data-column="time"]').click({ button: 'right' });
  const nObj0 = (await wins('object')).filter((w) => w.path === '/firewall/rule').length;
  await page.locator('[data-testid="context-menu"] [data-key="rule-edit"]').click();
  await page.waitForTimeout(800);
  const objs = (await wins('object')).filter((w) => w.path === '/firewall/rule');
  check(`${fam}: Edit rule opens the rule's own window`, objs.length === nObj0 + 1 && (await visible(page, '[data-testid="object-window"][data-path="/firewall/rule"]')), String(objs.length));

  // ------------------------------------------------------------------ a rule that is not there any more says so
  await closeAll();
  const fw2 = win(await open({ kind: 'firewall', path: '/firewall', arg: '{}' }));
  await search(fw2, 'rule:block-scan');
  const rows2 = fw2.locator('[data-testid="ev-row"]');
  check(`${fam}: the log has a line of a rule the rules do not have (block-scan)`, (await rows2.count()) > 0);
  const nRules1 = (await wins('rules')).length;
  await rows2.first().locator('[data-column="time"]').click({ button: 'right' });
  await page.locator('[data-testid="context-menu"] [data-key="rule-show"]').click();
  const said = await page.locator('.ant-message-notice', { hasText: 'block-scan' }).last().innerText({ timeout: 5000 }).catch(() => '');
  check(`${fam}: Show rule of a rule that is gone says so`, said.includes('block-scan') && said.includes('exists now'), said);
  check(`${fam}: and opens no window (the control for the one that opened above)`, (await wins('rules')).length === nRules1);

  // ------------------------------------------------------------------ event details: the rule is a link, and the Why tab's too
  await closeAll();
  const evArg = (id, rule, action, src, dport) =>
    JSON.stringify({ source: 'log', raw: { id, time: new Date(Date.now() - 60_000).toISOString(), topic: 'firewall', severity: 'info', message: 'fw', program: 'kernel', object: rule, fields: `action=${action} rule=${rule} zone-pair=TRUST->INTERNET in=ether1 out=ether2 proto=tcp src=${src} spt=40022 dst=203.0.113.9 dpt=${dport} len=60 ttl=64 flags=SYN ct=new` } });
  const ev = await open({ kind: 'event', path: '/firewall/event', arg: evArg('ux-e1', 'web-out', 'accept', '192.0.2.80', 443) });
  const ew = win(ev);
  check(`${fam}: the event's Rule row is a link`, await visible(page, '[data-testid="ev-rule-link"][data-rule="web-out"]'));
  check(`${fam}: and the footer has Show rule and Edit rule`, (await ew.getByTestId('ev-show').count()) === 1 && (await ew.getByTestId('ev-edit').count()) === 1);
  await ew.locator('.ant-tabs-tab', { hasText: 'Why' }).click();
  check(`${fam}: Why's Decided by names the rule as a link`, await visible(page, '[data-testid="why-rule-link"][data-rule="web-out"]'));
  const nRules2 = (await wins('rules')).length;
  await ew.getByTestId('why-rule-link').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="rules-rule"][data-name="web-out"][data-flash="1"]'), null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: clicking it shows the rule`, (await wins('rules')).length === nRules2 + 1 && (await page.locator('[data-testid="rules-rule"][data-name="web-out"][data-flash="1"]').count()) === 1);
  check(`${fam}: Why has no "no longer exists" note for a rule that exists (the control)`, (await ew.getByTestId('why-rule-gone').count()) === 0);
  // A drop decided by the default action: the pair's default row is the one marked.
  await closeAll();
  const ev2 = await open({ kind: 'event', path: '/firewall/event', arg: evArg('ux-e2', 'default-drop', 'drop', '192.0.2.99', 22) });
  await win(ev2).getByTestId('ev-rule-link').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="rules-default"][data-flash="1"]'), null, { timeout: 8000 }).catch(() => {});
  const def = page.locator('[data-testid="rules-default"][data-flash="1"]');
  check(`${fam}: a default action's name shows the pair's default row`, (await def.count()) === 1 && (await def.evaluate((e) => e.closest('[data-testid="rules-pair"]')?.getAttribute('data-pair'))) === 'TRUST>INTERNET');
  check(`${fam}: and no rule is marked with it (the control)`, (await page.locator('[data-testid="rules-rule"][data-flash="1"]').count()) === 0);
  // The details' rule link of a rule gone since: block-scan is not in the rules.
  await closeAll();
  const ev3 = await open({ kind: 'event', path: '/firewall/event', arg: evArg('ux-e3', 'block-scan', 'drop', '192.0.2.80', 22) });
  const nRules3 = (await wins('rules')).length;
  await win(ev3).getByTestId('ev-rule-link').click();
  const said3 = await page.locator('.ant-message-notice', { hasText: 'block-scan' }).last().innerText({ timeout: 5000 }).catch(() => '');
  check(`${fam}: the details' rule link of a rule that is gone says so and opens nothing`, said3.includes('exists now') && (await wins('rules')).length === nRules3, said3);

  // ------------------------------------------------------------------ the simulator's result
  await closeAll();
  const sim = await open({ kind: 'simulator', path: '/firewall/simulate', arg: JSON.stringify({ packet: { src: '192.0.2.80', dst: '203.0.113.9', proto: 'tcp', dport: '443', 'in-interface': 'ether1' } }) });
  const sw = win(sim);
  await sw.getByTestId('sim-run').click();
  check(`${fam}: the simulator's Decided by is a link, with Show rule and Edit rule`, (await visible(page, '[data-testid="sim-rule-link"][data-rule="web-out"]', 6000)) && (await sw.getByTestId('sim-rule-show').count()) === 1 && (await sw.getByTestId('sim-rule-edit').count()) === 1, (await sw.innerText().catch(() => '')).replace(/\s+/g, ' ').slice(0, 400));
  const nRules4 = (await wins('rules')).length;
  await sw.getByTestId('sim-rule-show').click().catch(() => {});
  await page.waitForFunction(() => document.querySelector('[data-testid="rules-rule"][data-name="web-out"][data-flash="1"]'), null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: the simulator's Show rule marks the rule`, (await wins('rules')).length === nRules4 + 1 && (await page.locator('[data-testid="rules-rule"][data-name="web-out"][data-flash="1"]').count()) === 1);

  // ------------------------------------------------------------------ the address window: its rules link too, and its layout
  await closeAll();
  await page.route('**/rest/firewall/alias-list/action/lookup', async (r) => {
    const addr = JSON.parse(r.request().postData() ?? '{}').address ?? '';
    await r.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        address: addr,
        country: 'GB',
        'country-name': 'United Kingdom',
        'as-number': 64500,
        organisation: 'Example Network Operations With A Rather Long Name Ltd',
        network: addr.includes(':') ? '2001:db8:30::/48' : '198.51.100.0/24',
        aliases: [
          { alias: 'public-servers', type: 'host', why: `an entry: ${addr}` },
          { alias: 'lab', type: 'network', why: 'in 198.51.100.0/24' },
        ],
        rules: [
          { rule: 'web-out', pairs: ['DMZ -> INTERNET'], action: 'accept' },
          { rule: 'block-scan', pairs: ['TRUST -> INTERNET', 'GUEST -> INTERNET'], action: 'drop' },
        ],
      }),
    });
  });
  const v6 = '2001:db8:1234:5678:9abc:def0:1234:5678';
  const addrWin = async (addr) => {
    const id = await open({ kind: 'address', path: '/firewall/alias-list', row: addr });
    await page.locator(`[data-testid="address-window"][data-addr="${addr}"] [data-testid="addr-country"]`).waitFor({ timeout: 8000 }).catch(() => {});
    await page.waitForTimeout(900);
    return id;
  };
  for (const addr of ['198.51.100.20', v6]) {
    const fam6 = addr.includes(':');
    const a = await addrWin(addr);
    const aw = page.locator(`[data-testid="address-window"][data-addr="${addr}"]`);
    check(`${fam} ${addr}: the address is big, with its family as a chip and a copy button`, (await aw.getByTestId('addr-big').innerText()).includes(addr) && (await aw.getByTestId('addr-family').innerText()) === (fam6 ? 'IPv6' : 'IPv4') && (await aw.getByTestId('addr-copy').count()) === 1);
    const cards = await aw.locator('[data-testid^="addr-card-"]').evaluateAll((e) => e.map((x) => x.getAttribute('data-testid').slice(10)));
    check(`${fam} ${addr}: the sections are cards: Location, Names, Firewall, Activity`, cards.join(',') === 'location,names,firewall,activity', cards.join(','));
    check(`${fam} ${addr}: the country, the network and the organisation are in Location`, (await aw.getByTestId('addr-card-location').innerText()).includes('United Kingdom (GB)') && (await aw.getByTestId('addr-org').innerText()).includes('Example Network') && (await aw.getByTestId('addr-prefix').innerText()).includes(fam6 ? '2001:db8:30::/48' : '198.51.100.0/24'));
    const rr = await aw.locator('[data-testid="addr-rules"] .fw-addr-item[data-rule]').evaluateAll((e) => e.map((x) => `${x.getAttribute('data-rule')}:${x.querySelectorAll('[data-testid="zone-chip"]').length}`));
    check(`${fam} ${addr}: each rule is a row with its action and its pairs' chips`, rr.join(',') === 'web-out:2,block-scan:4', rr.join(','));
    check(`${fam} ${addr}: aliases are chips with their type and why`, (await aw.locator('[data-testid="addr-aliases"] .fw-addr-alias').count()) === 2 && (await aw.getByTestId('addr-aliases').innerText()).includes('an entry'));
    check(`${fam} ${addr}: the toolbar is at the top, above the cards`, await aw.evaluate((e) => e.querySelector('[data-testid="addr-toolbar"]').getBoundingClientRect().bottom <= e.querySelector('[data-testid="address-facts"]').getBoundingClientRect().top + 1));
    // No big gaps: the rows of a card sit together (the old layout spread each over 40 px or more).
    const gaps = await aw.locator('[data-testid="addr-card-location"] dt').evaluateAll((els) => els.slice(1).map((e, i) => Math.round(e.getBoundingClientRect().top - Math.max(els[i].getBoundingClientRect().bottom, els[i].nextElementSibling.getBoundingClientRect().bottom))));
    check(`${fam} ${addr}: the rows of a card are close (no gap over 24 px)`, gaps.length > 0 && gaps.every((g) => g <= 24), gaps.join(','));
    check(`${fam} ${addr}: the whole address is on screen and the window does not scroll sideways`, await aw.evaluate((e) => {
      const big = e.querySelector('[data-testid="addr-big"]');
      const body = e.querySelector('.fw-addr-body');
      return big.scrollWidth <= big.clientWidth + 1 && body.scrollWidth <= body.clientWidth + 1;
    }));
    // The rule link shows the rule.
    const nR = (await wins('rules')).length;
    await aw.locator('[data-testid="addr-rule-link"][data-rule="web-out"]').click();
    await page.waitForFunction(() => document.querySelector('[data-testid="rules-rule"][data-name="web-out"][data-flash="1"]'), null, { timeout: 8000 }).catch(() => {});
    check(`${fam} ${addr}: a rule in the address window shows it in the rules`, (await wins('rules')).length === nR + 1 && (await page.locator('[data-testid="rules-rule"][data-name="web-out"][data-flash="1"]').count()) === 1);
    // History opens filtered to the address.
    const nF = (await wins('firewall')).length;
    await page.evaluate((i) => window.__fw.wm.focus(i), a);
    await aw.getByTestId('addr-history-open').click({ timeout: 5000 }).catch(() => {});
    const fws = await wins('firewall');
    const lastArg = fws.at(-1)?.arg ?? '';
    check(`${fam} ${addr}: the history link opens the history on this address`, fws.length === nF + 1 && lastArg.includes('"tab":"history"') && lastArg.includes(addr), lastArg);
    await closeAll();
  }

  // The layout at several sizes, in both themes: no text cut, nothing over anything, labels whole, no sideways scroll,
  // targets 24 px, and axe (control: a planted button with no name).
  const sizes = [
    ['phone', 360, 640],
    ['narrow', 520, 460],
    ['small', 760, 560],
    ['medium', 1100, 700],
    ['maximised', 1500, 840],
  ];
  for (const th of ['light', 'dark']) {
    await theme(th === 'light' ? 'Light' : 'Dark');
    await page.waitForTimeout(250);
    for (const [label, w, h] of sizes) {
      for (const addr of ['198.51.100.20', v6]) {
        await closeAll();
        await page.setViewportSize(label === 'phone' ? { width: 390, height: 760 } : { width: 1600, height: 900 });
        const id = await addrWin(addr);
        if (label === 'maximised') await page.evaluate((i) => window.__fw.wm.setMax(i, true), id);
        else if (label !== 'phone') await page.evaluate(([i, ww, hh]) => window.__fw.wm.place(i, { x: 10, y: 10, w: ww, h: hh }), [id, w, h]);
        await page.waitForTimeout(500);
        const sel = `[data-testid="window"][data-winid="${id}"]`;
        const tag = `${fam} ${th} ${label} ${addr.includes(':') ? 'IPv6' : 'IPv4'}`;
        const f = await layoutFaults(page, sel);
        const tf = await textFaults(page, sel);
        check(`${tag}: the address window has no clipped text`, f.clipped.length === 0, f.clipped.slice(0, 3).join(' | '));
        check(`${tag}: no control over another`, f.overlap.length === 0, f.overlap.slice(0, 3).join(' | '));
        check(`${tag}: button, tab and chip labels are whole`, f.labels.length === 0, f.labels.slice(0, 3).join(' | '));
        check(`${tag}: no text over other text, no sideways scroll`, tf.over.length === 0 && tf.wide.length === 0, [...tf.over, ...tf.wide].slice(0, 3).join(' | '));
        const small = await page.locator(`${sel} button, ${sel} a[href]`).evaluateAll((els) => els.filter((e) => e.checkVisibility()).map((e) => ({ r: e.getBoundingClientRect(), n: e.getAttribute('data-testid') || e.getAttribute('aria-label') || e.textContent.trim().slice(0, 20) })).filter((x) => x.r.width > 0 && (x.r.height < 23.5 || x.r.width < 23.5)).map((x) => `${x.n} ${Math.round(x.r.width)}x${Math.round(x.r.height)}`));
        check(`${tag}: every button is at least 24 px`, small.length === 0, small.slice(0, 4).join(' | '));
        if (fam === 'IPv4') await page.screenshot({ path: join(cfg.out, `uxe-address-${th}-${label}-${addr.includes(':') ? 'v6' : 'v4'}.png`) });
      }
    }
  }
  // The screen sizes the owner reads it at: a laptop and a desktop, the window as it opens.
  for (const [w, h] of [[1366, 768], [1920, 1080]]) {
    await closeAll();
    await page.setViewportSize({ width: w, height: h });
    const id = await addrWin(v6);
    const sel = `[data-testid="window"][data-winid="${id}"]`;
    const f = await layoutFaults(page, sel);
    const tf = await textFaults(page, sel);
    check(`${fam} ${w}x${h}: the address window as it opens has no clipped text, nothing over anything, no sideways scroll`, f.clipped.length === 0 && f.overlap.length === 0 && f.labels.length === 0 && tf.over.length === 0 && tf.wide.length === 0, [...f.clipped, ...f.overlap, ...tf.over, ...tf.wide].slice(0, 3).join(' | '));
    await page.screenshot({ path: join(cfg.out, `uxe-address-${w}x${h}-${fam}.png`) });
    // The window as it opens holds its four cards, the Firewall card whole, with no scrolling of its body (a laptop and a
    // desktop). Read from the page: the body's scroll height against its own, and the last card's bottom against the body's.
    for (const addr of [v6, '198.51.100.20']) {
      await closeAll();
      const aid = await addrWin(addr);
      const m = await page.evaluate((i) => {
        const w = document.querySelector(`[data-testid="window"][data-winid="${i}"]`);
        const body = w.querySelector('.fw-addr-body');
        const cards = [...w.querySelectorAll('.fw-addr-cards > .fw-card')];
        const fwCard = w.querySelector('[data-testid="addr-card-firewall"]');
        const bb = body.getBoundingClientRect();
        return { cards: cards.length, scroll: body.scrollHeight - body.clientHeight, fwBottomOver: Math.round(fwCard.getBoundingClientRect().bottom - bb.bottom), win: Math.round(w.getBoundingClientRect().height), vh: innerHeight };
      }, aid);
      check(`${fam} ${w}x${h} ${addr.includes(':') ? 'IPv6' : 'IPv4'}: the address window opens with its ${m.cards} cards whole, the Firewall card not scrolled`, m.cards >= 4 && m.scroll <= 1 && m.fwBottomOver <= 0, JSON.stringify(m));
      await page.screenshot({ path: join(cfg.out, `uxe-address-open-${w}x${h}-${addr.includes(':') ? 'v6' : 'v4'}-${fam}.png`) });
    }
    // Control: the same window made short does scroll, so the measure can fail.
    {
      await closeAll();
      const cid = await addrWin(v6);
      await page.evaluate((i) => window.__fw.wm.place(i, { x: 10, y: 10, w: 560, h: 260 }), cid);
      await page.waitForTimeout(300);
      const sc = await page.evaluate((i) => { const b = document.querySelector(`[data-testid="window"][data-winid="${i}"] .fw-addr-body`); return b.scrollHeight - b.clientHeight; }, cid);
      check(`${fam} ${w}x${h}: control: the address window made short scrolls its body`, sc > 1, String(sc));
    }
  }
  await page.setViewportSize({ width: 1600, height: 900 });
  // axe over the address window, in each theme, with its planted control.
  for (const th of ['light', 'dark']) {
    await theme(th === 'light' ? 'Light' : 'Dark');
    await closeAll();
    await addrWin(v6);
    if (!(await page.evaluate(() => typeof window.axe === 'object'))) await page.evaluate(AXE);
    const run = () =>
      page.evaluate(async () => {
        const r = await window.axe.run(document.querySelector('[data-testid="address-window"]'), { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
        return r.violations.map((v) => ({ id: v.id, impact: v.impact, at: v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(' ; ') }));
      });
    await page.evaluate(() => {
      const b = document.createElement('button');
      b.id = 'fw-axe-control-e';
      document.querySelector('[data-testid="address-window"]').append(b);
    });
    const ctl = await run();
    await page.evaluate(() => document.getElementById('fw-axe-control-e')?.remove());
    check(`${fam} ${th}: axe: control: a planted button with no name is found in the address window`, ctl.some((v) => v.id === 'button-name'), JSON.stringify(ctl.map((v) => v.id)));
    const vs = (await run()).filter((v) => v.impact === 'serious' || v.impact === 'critical');
    check(`${fam} ${th}: axe: no serious or critical violations in the address window`, vs.length === 0, JSON.stringify(vs));
  }
  await theme('Light');

  // The notice about no database is a compact banner at the top of Location, and can be dismissed.
  await closeAll();
  await page.route('**/rest/firewall/ip-database/status', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ status: { state: 'country: no-database, asn: no-database' } }) }));
  await addrWin('203.0.113.77');
  const aw2 = page.locator('[data-testid="address-window"][data-addr="203.0.113.77"]');
  await page.waitForTimeout(600);
  const inLoc = await aw2.locator('[data-testid="addr-card-location"] [data-testid="addr-nodb"]').count();
  check(`${fam}: no database: the notice is a banner inside Location, not a footer`, inLoc === 1 && (await aw2.locator('footer').count()) === 0);
  await page.screenshot({ path: join(cfg.out, `uxe-${fam}-address-nodb.png`) });
  await aw2.locator('[data-testid="addr-nodb"] .ant-alert-close-icon').click();
  await page.waitForTimeout(400);
  check(`${fam}: and dismissing it removes it (the control: it was there before)`, (await aw2.getByTestId('addr-nodb').count()) === 0 && (await aw2.getByTestId('addr-card-location').count()) === 1);
  await page.unroute('**/rest/firewall/ip-database/status');
  await page.unroute('**/rest/firewall/alias-list/action/lookup');
  await closeAll();

  // ------------------------------------------------------------------ the flags column
  // The user's column choice for the list is cleared first (an earlier run of this step leaves one), then the page
  // reads it again.
  const cur = (await t.uiState(page)).columns ?? [];
  await page.evaluate(async (keep) => {
    const s = await fetch('/rest/session', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json());
    await fetch('/rest/system/user/ui-state', { method: 'PATCH', headers: { 'Content-Type': 'application/json', 'X-Flintwall-CSRF': s.csrf ?? '', 'X-Flintwall-Background': '1' }, body: JSON.stringify({ columns: keep }) });
  }, cur.filter((e) => !e.startsWith('/firewall/alias-list=')));
  await page.reload({ waitUntil: 'load' });
  await visible(page, '[data-testid="shell"]');
  await t.waitLive(page);
  const link = await open({ kind: 'list', path: '/test/link' });
  const lw = win(link);
  await lw.locator('[data-testid="list-row"]').first().waitFor({ timeout: 8000 }).catch(() => {});
  await page.waitForTimeout(1800);
  check(`${fam}: a list with a running link has the flags column, with its tooltip`, (await lw.getByTestId('flags-head').count()) === 1 && ((await lw.getByTestId('flags-head').getAttribute('title')) ?? '').includes('hover a mark for its meaning'));
  const mark = lw.locator('[data-row="ether1"] [data-testid="row-flags"] [data-flag="R"]');
  check(`${fam}: a running link shows R, and the mark says running on hover`, (await mark.count()) === 1 && (await mark.getAttribute('title')) === 'running');
  await page.screenshot({ path: join(cfg.out, `uxe-${fam}-flags-links.png`) });
  await closeAll();
  // The alias list has no flags on any row: the column leaves itself out. A disabled row brings it, with D.
  const al = await open({ kind: 'list', path: '/firewall/alias-list' });
  const aw3 = win(al);
  await aw3.locator('[data-testid="list-row"]').first().waitFor({ timeout: 8000 }).catch(() => {});
  await page.waitForTimeout(500);
  check(`${fam}: a list where no row has a flag leaves the column out`, (await aw3.getByTestId('flags-head').count()) === 0 && (await aw3.getByTestId('row-flags').count()) === 0);
  await aw3.locator('[data-row="office"]').click();
  await aw3.locator('button[aria-label="Disable"]:not([disabled])').click();
  await page.waitForTimeout(1200);
  const fl = (await aw3.locator('[data-row="office"] [data-testid="row-flags"]').getAttribute('data-flags').catch(() => '')) ?? '';
  check(`${fam}: a disabled row brings the column, with D`, (await aw3.getByTestId('flags-head').count()) === 1 && fl.includes('D'), `${fl}, pending ${await page.getByTestId('pending').getAttribute('data-count')}, ${(await aw3.locator('[data-row="office"]').getAttribute('class').catch(() => ''))}`);
  const other = await aw3.locator('[data-testid="list-row"]:not([data-row="office"]) [data-testid="row-flags"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-flags')));
  check(`${fam}: and another row of it shows none (the control)`, other.length > 0 && other.every((x) => x === ''), other.join('|'));
  // The user can hide it, and bring it back, from the column chooser; the choice is kept for the user.
  await aw3.getByTestId('list-columns').click();
  await page.locator('.fw-chooser:visible .ant-dropdown-menu-item', { hasText: /^Flags$/ }).click();
  await page.keyboard.press('Escape');
  await page.waitForTimeout(400);
  check(`${fam}: the chooser hides the column`, (await aw3.getByTestId('flags-head').count()) === 0);
  await page.waitForTimeout(1500);
  const cols = ((await t.uiState(page)).columns ?? []).find((e) => e.startsWith('/firewall/alias-list='));
  check(`${fam}: and the choice is kept for the user in ui-state`, !!cols && cols.includes('-flags'), cols);
  await aw3.getByTestId('list-columns').click();
  await page.locator('.fw-chooser:visible .ant-dropdown-menu-item', { hasText: /^Flags$/ }).click();
  await page.keyboard.press('Escape');
  await page.waitForTimeout(400);
  check(`${fam}: and brings it back`, (await aw3.getByTestId('flags-head').count()) === 1);
  await page.waitForTimeout(1800);
  // Discard the staged disable: nothing is left pending.
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '0', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: discarded, nothing is pending`, (await page.getByTestId('pending').getAttribute('data-count')) === '0');
  await closeAll();
}

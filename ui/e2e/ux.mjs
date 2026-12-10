// Part of the browser tour (T-UI-15; A-4480 to A-4489): Esc closing the focused window and what takes Esc
// first, the event details' header saying the action once, Related rows that are buttons, a log line's own window,
// the menu's headed groups kept for the user, and the help links on the page's own address with the box's own
// reference page. Each check reads what it claims from the page (the window manager's list of windows, the DOM,
// computed styles) or from the core (ui-state), and each has a control that shows it can fail.
//
//   FLINTWALL_UI_TOUR_ONLY=ux runs only this part, for working on it; it never prints TOUR PASSED.

import { judgeDocsPage } from './docsopen.mjs';

const bg = { headers: { 'X-Flintwall-Background': '1' } };

export async function uxStep(t) {
  const { fam, page, check, visible } = t;
  const ids = () => page.evaluate(() => window.__fw.wm.get().map((w) => w.id));
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const focusTitle = (id) => win(id).locator('[data-testid="win-title"]').focus();
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });

  // ------------------------------------------------------------------ Esc closes the focused window (A-4481)
  const list = await open({ kind: 'list', path: '/firewall/alias-list' });
  const obj = await open({ kind: 'object', path: '/firewall/alias-list', row: 'office' });
  await page.waitForTimeout(600);
  await focusTitle(obj);
  await page.keyboard.press('Escape');
  await page.waitForTimeout(250);
  let now = await ids();
  check(`${fam}: Esc closes the focused window, and only it`, !now.includes(obj) && now.includes(list), JSON.stringify(now));
  const focusIn = await page.evaluate(() => document.activeElement?.closest('[data-testid="window"]')?.getAttribute('data-winid'));
  check(`${fam}: and focus goes to the window now in front`, Number(focusIn) === list, String(focusIn));
  // A menu open in a window takes Esc first, whether or not it claims the key itself: the list's column chooser is
  // open, Esc closes it, and the list stays (read in the capture phase, A-4481).
  // Esc at once, while the menu is still fading in: it is open already, and the key is its.
  await win(list).getByTestId('list-columns').click();
  await page.waitForSelector('.ant-dropdown', { state: 'attached', timeout: 3000 }).catch(() => {});
  const chooser = (await page.locator('.ant-dropdown').count()) > 0;
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);
  check(`${fam}: Esc with a menu open closes the menu, not the window`, chooser && (await ids()).includes(list) && (await page.locator('.ant-dropdown:visible').count()) === 0, JSON.stringify(await ids()));
  // A dropdown open in a window takes Esc first: it closes, the window stays.
  const o2 = await open({ kind: 'object', path: '/firewall/alias-list', row: 'office' });
  await page.waitForTimeout(600);
  await win(o2).locator('[data-field="family"] .ant-select').click();
  await visible(page, '.ant-select-dropdown');
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);
  now = await ids();
  check(`${fam}: Esc with a dropdown open closes the dropdown, not the window`, now.includes(o2) && (await page.locator('.ant-select-dropdown:visible').count()) === 0, JSON.stringify(now));
  // A window with changes not saved asks first; Keep editing keeps it and the change; Close drops it, staging nothing.
  const pending0 = await page.getByTestId('pending').getAttribute('data-count');
  await win(o2).locator('[data-field="comment"] input').fill('an edit not saved');
  await focusTitle(o2);
  await page.keyboard.press('Escape');
  check(`${fam}: Esc on a window with changes not saved asks first`, await visible(page, '[data-testid="esc-unsaved"]', 3000));
  check(`${fam}: and the window is still open while it asks`, (await ids()).includes(o2));
  await page.getByTestId('esc-keep').click();
  await page.waitForTimeout(300);
  check(`${fam}: Keep editing keeps the window and the change`, (await ids()).includes(o2) && (await win(o2).locator('[data-field="comment"] input').inputValue()) === 'an edit not saved');
  await focusTitle(o2);
  await page.keyboard.press('Escape');
  await visible(page, '[data-testid="esc-unsaved"]', 3000);
  await page.getByTestId('esc-discard').click();
  await page.waitForTimeout(300);
  check(`${fam}: Close drops the change and closes it, staging nothing`, !(await ids()).includes(o2) && (await page.getByTestId('pending').getAttribute('data-count')) === pending0);
  // A list's selected row takes the first Esc (the selection goes), the next closes the window.
  const lw = win(list);
  await lw.locator('[data-row="office"]').click();
  await lw.locator('[data-row="office"]').press('Escape');
  await page.waitForTimeout(200);
  check(`${fam}: Esc on a selected row clears the selection and keeps the window`, (await ids()).includes(list) && (await lw.locator('.fw-selected').count()) === 0);
  await lw.locator('[data-row="office"]').focus();
  await page.keyboard.press('Escape');
  await page.waitForTimeout(250);
  check(`${fam}: and the next Esc closes it`, !(await ids()).includes(list));
  // The terminal keeps Esc: the shell needs it.
  await page.getByTestId('menu-terminal').click();
  await page.waitForTimeout(1500);
  const term = await page.evaluate(() => window.__fw.wm.get().find((w) => w.kind === 'terminal')?.id);
  await win(term).locator('.xterm').click().catch(() => {});
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);
  check(`${fam}: Esc in the terminal does not close it`, (await ids()).includes(term));
  // From its title bar too: a terminal is never closed by Esc, as a key meant for the shell must never lose it.
  await focusTitle(term);
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);
  check(`${fam}: nor from its title bar`, (await ids()).includes(term));
  await closeAll();

  // ------------------------------------------------------------------ Event details: the header, Related
  const fw = await open({ kind: 'firewall', path: '/firewall', arg: '{}' });
  await page.waitForTimeout(1500);
  // The stand-in's three drops from one source (shown as one row of three), so Related has the others.
  await win(fw).getByTestId('fw-search').fill('src:192.0.2.10');
  await win(fw).getByTestId('fw-search').press('Enter');
  await page.waitForTimeout(800);
  await win(fw).locator('[data-testid="ev-row"] [data-column="time"]').first().dblclick();
  const ev = page.locator('[data-testid="event-window"]').last();
  await visible(page, '[data-testid="event-window"]');
  const head = await ev.getByTestId('ev-headline').innerText();
  const said = (head.match(/\b(accept|drop|reject|allowed|denied|open)\b/gi) ?? []).length;
  check(`${fam}: the event's header says its action once (A-4482)`, said === 1, head);
  check(`${fam}: as a badge in its colour`, (await ev.locator('[data-testid="ev-headline"] .fw-act-badge').count()) === 1);
  // Details: no two pieces of text over each other in the sections, wide or narrow (the fault of the 2026-11-30 run).
  const evId = Number(await ev.locator('xpath=ancestor::div[@data-testid="window"]').getAttribute('data-winid'));
  for (const w of [1000, 520]) {
    await page.evaluate(([i, ww]) => window.__fw.wm.place(i, { x: 20, y: 20, w: ww, h: 620 }), [evId, w]);
    await page.waitForTimeout(300);
    const f = await textOverlaps(page, '[data-testid="ev-details"]');
    check(`${fam}: event details at ${w} px: no text over other text`, f.length === 0, f.slice(0, 3).join(' | '));
    const sx = await ev.locator('.ant-tabs-content-holder, .ant-tabs-body-holder').first().evaluate((e) => e.scrollWidth > e.clientWidth + 1);
    check(`${fam}: event details at ${w} px: no sideways scroll`, !sx);
  }
  await ev.locator('.ant-tabs-tab', { hasText: 'Why' }).click();
  await visible(page, '[data-testid="ev-why"]');
  const whyPad = await ev.locator('[data-testid="ev-why"]').evaluate((e) => {
    const r = e.getBoundingClientRect();
    const p = e.closest('.fw-event').getBoundingClientRect();
    return Math.round(r.left - p.left);
  });
  check(`${fam}: the Why tab's content has its margin (A-4480)`, whyPad >= 8, String(whyPad));
  await ev.locator('.ant-tabs-tab', { hasText: 'Related' }).click();
  const row = ev.getByTestId('ev-related-row').first();
  if (await row.waitFor({ timeout: 8000 }).then(() => true, () => false)) {
    const look = await row.evaluate((e) => ({ tag: e.tagName, cursor: getComputedStyle(e).cursor, chevron: !!e.querySelector('.fw-rel-go') }));
    check(`${fam}: a Related row is a button that looks it (A-4484)`, look.tag === 'BUTTON' && look.cursor === 'pointer' && look.chevron, JSON.stringify(look));
    const n0 = await page.locator('[data-testid="event-window"]').count();
    await row.focus();
    await page.keyboard.press('Enter');
    await page.waitForTimeout(500);
    check(`${fam}: and Enter on it opens that event in its own window`, (await page.locator('[data-testid="event-window"]').count()) === n0 + 1);
  } else check(`${fam}: Related has rows to check`, false);
  await closeAll();

  // ------------------------------------------------------------------ A log line opens in a window (A-4487)
  // Narrowed to the stand-in's PPP line by its topic: later in a long tour the firewall's lines push it off the list.
  const lg = await open({ kind: 'log', path: '/log', arg: JSON.stringify({ topic: ['ppp'] }) });
  await page.waitForTimeout(1500);
  const line = win(lg).locator('[data-testid="ev-row"]', { hasText: 'session-down' }).first();
  if (await line.count()) {
    await line.locator('[data-column="time"]').dblclick();
    await page.waitForTimeout(600);
    const lw2 = page.locator('[data-testid="window"][data-kind="logline"]');
    check(`${fam}: a log line opens in a window of its own, not a dialog over the log`, (await lw2.count()) === 1 && (await page.locator('.ant-modal-wrap:visible').count()) === 0);
    check(`${fam}: which shows its message and its fields`, (await lw2.getByTestId('log-line-message').innerText()).includes('LCP terminate') && (await lw2.getByTestId('log-line-fields').innerText()).includes('reason'));
    check(`${fam}: and the log stays usable beside it`, (await ids()).includes(lg));
  } else check(`${fam}: the log has a line of another topic to open`, false);
  await closeAll();

  // ------------------------------------------------------------------ The menu's groups (A-4485)
  const heads = await page.locator('[data-testid="left-menu"] .fw-menu-ghead').allInnerTexts();
  check(`${fam}: the menu's groups have headings: Tools and Settings`, heads.some((h) => /tools/i.test(h)) && heads.some((h) => /settings/i.test(h)), heads.join(' | '));
  check(`${fam}: each group says what it holds`, (await page.locator('[data-testid="menu-group-tools"] .fw-menu-ghint').count()) === 1 && (await page.locator('[data-testid="menu-group-settings"] .fw-menu-ghint').count()) === 1);
  check(`${fam}: Log is the first tool`, (await page.locator('[data-testid="menu-group-tools"] .fw-menu-item').first().getAttribute('data-testid')) === 'menu-log');
  await page.getByTestId('menu-group-tools-head').click();
  await page.waitForTimeout(1200);
  const st = await page.evaluate((h) => fetch('/rest/system/user/ui-state', h).then((r) => r.json()), bg);
  check(`${fam}: a group closed is closed, and kept for the user`, (await page.getByTestId('menu-log').count()) === 0 && (st['menu-state'] ?? []).includes('~closed:tools'), JSON.stringify(st['menu-state']));
  await page.getByTestId('menu-group-tools-head').click();
  await page.waitForTimeout(1200);
  const st2 = await page.evaluate((h) => fetch('/rest/system/user/ui-state', h).then((r) => r.json()), bg);
  check(`${fam}: and opened again (the control)`, (await page.getByTestId('menu-log').count()) === 1 && !(st2['menu-state'] ?? []).includes('~closed:tools'));

  // ------------------------------------------------------------------ Help links stay on this address (A-4373)
  const al = await open({ kind: 'object', path: '/firewall/alias-list', row: 'office' });
  await page.waitForTimeout(800);
  const href = await win(al).locator('[data-field="comment"] [data-testid="docs-link"]').getAttribute('href');
  check(`${fam}: a field's help link is on the page's own address, not a placeholder name`, /^\/docs\/[A-Za-z0-9._+-]+\/reference\/objects\/firewall\/alias-list\/#comment$/.test(href ?? ''), href);
  const ref = await page.context().newPage();
  const csp = [];
  await ref.exposeBinding('__uxCsp', (_s, v) => csp.push(v));
  await ref.addInitScript(() => document.addEventListener('securitypolicyviolation', (e) => window.__uxCsp(`${e.effectiveDirective} ${e.blockedURI}`)));
  await ref.goto(new URL(href, page.url()).toString());
  // The page the link opens is the docs site on a box that has it in its image (the field's anchor is on the page), and the
  // interface's own reference page on one that has not (this tour's stand-in): each is judged by what it must hold.
  await ref.waitForLoadState('load');
  await ref.locator('[data-testid="ref-page"], .tree, main').first().waitFor({ timeout: 10000 }).catch(() => {});
  const facts = await ref.evaluate(async () => {
    const refPage = !!document.querySelector('[data-testid="ref-page"]');
    const wait = async (f) => { for (let i = 0; i < 40; i++) { if (f()) return; await new Promise((r) => setTimeout(r, 250)); } };
    if (refPage) await wait(() => document.querySelector('[data-testid="ref-page"] [data-testid="ref-field"][data-field="comment"]'));
    const text = (s) => document.querySelector(s)?.textContent?.trim() ?? '';
    return {
      refPage,
      refHeading: text('[data-testid="ref-page"] h1'),
      refField: !!document.querySelector('[data-testid="ref-page"] [data-testid="ref-field"][data-field="comment"]'),
      docsHeading: refPage ? '' : text('main h1'),
      docsPath: (document.querySelector('main')?.textContent.match(/Path:\s*(\/[a-z0-9/-]+)/) ?? [])[1] ?? '',
      docsAnchor: !!document.getElementById('comment') && location.hash === '#comment',
    };
  });
  const judged = judgeDocsPage('/firewall/alias-list', facts);
  check(`${fam}: the help link opens the reference page (${judged.kind}), at the field`, judged.ok, judged.why);
  check(`${fam}: it is a page of this box's address, under /docs/`, new URL(ref.url()).pathname.startsWith('/docs/') && new URL(ref.url()).origin === new URL(page.url()).origin, ref.url());
  check(`${fam}: drawn under the same policy, with no violation`, csp.length === 0, csp.join(' | '));
  // The control: a path the box has no settings at says so (the stand-in's page), or is not found (the docs site's).
  const none = await ref.goto(new URL('/docs/development/reference/objects/no/such/', page.url()).toString());
  if (judged.kind === 'fallback') check(`${fam}: a path with no settings says so (the control)`, await ref.locator('[data-testid="ref-page"] .ant-alert').waitFor({ timeout: 8000 }).then(() => true, () => false));
  else check(`${fam}: a docs page that does not exist is not found (the control)`, none?.status() === 404 || (await ref.locator('[data-testid="ref-page"] .ant-alert').count()) > 0, String(none?.status()));
  await ref.close();
  await closeAll();

  // ------------------------------------------------------------------ A pasted credential is trimmed, a password is not (A-4582)
  // The save's request is read as the page sends it (a PATCH answered in place, so nothing is staged): the licence key
  // typed with a space before and a newline after goes out trimmed and the note says so; the control is a password
  // typed with a trailing space, which goes out exactly as typed and gets no note.
  const sent = [];
  await page.route(/\/rest\/(firewall\/ip-database|system\/user\/alice)(\?|$)/, (r) => {
    if (r.request().method() !== 'PATCH') return r.continue();
    sent.push({ url: r.request().url(), body: JSON.parse(r.request().postData() ?? '{}') });
    return r.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
  });
  const saveWith = async (path, field, text, row = '') => {
    // The messages of the one before are gone, so what is read is this save's.
    await page.waitForFunction(() => !document.querySelector('.ant-message-notice'), null, { timeout: 10000 }).catch(() => {});
    const w = await open({ kind: 'object', path, row });
    await page.waitForTimeout(800);
    const have = await win(w).locator('[data-field]').evaluateAll((els) => els.map((e) => e.getAttribute('data-field')));
    if (!have.includes(field)) throw new Error(`${path} shows no ${field}: it shows ${have.join(',')}`);
    const input = win(w).locator(`[data-field="${field}"] input`).first();
    await input.fill(text);
    await win(w).locator('[data-testid="form-save"]').click();
    await page.waitForTimeout(800);
    const note = await page.locator('.ant-message-notice').allInnerTexts();
    await closeAll();
    return note.join(' | ');
  };
  const keyNote = await saveWith('/firewall/ip-database', 'license-key', '  KEY-0123456789abcdef  ');
  const passNote = await saveWith('/system/user', 'password', 'pass word ', 'alice');
  const keySent = sent.find((x) => x.url.includes('ip-database'))?.body['license-key'];
  const passSent = sent.find((x) => x.url.includes('system/user/alice'))?.body.password;
  check(`${fam}: a pasted licence key is sent with the spaces around it taken off`, keySent === 'KEY-0123456789abcdef', JSON.stringify(keySent));
  check(`${fam}: and the user is told it was trimmed`, /taken off/.test(keyNote) && keyNote.includes('license-key'), keyNote);
  check(`${fam}: a password with a trailing space is sent as typed (the control)`, passSent === 'pass word ', JSON.stringify(sent.map((x) => [x.url, Object.keys(x.body)])));
  check(`${fam}: and no note is shown for it (the control)`, !/taken off/.test(passNote), passNote);
  await page.unroute(/\/rest\/(firewall\/ip-database|system\/user\/alice)(\?|$)/);
}

/**
 * Text over other text inside the elements sel finds: each text node's line boxes, from a Range, cut to what its
 * clipping ancestors let be seen (a cell's ellipsis, a scrolled list under its footer), against those of every
 * other text node not in the same element; a share of more than 2 px each way that is drawn is a fault. Pure DOM
 * geometry, so it says nothing about how the page was built.
 */
export function textOverlaps(page, sel) {
  return page.evaluate((s) => {
    const out = [];
    const boxes = [];
    // What an element's clipping ancestors let be seen of a box: cut by each one whose overflow is not visible.
    const clipsOf = (el) => {
      const cs = [];
      for (let a = el.parentElement; a; a = a.parentElement) {
        const st = getComputedStyle(a);
        if (st.overflowX !== 'visible' || st.overflowY !== 'visible') {
          const r = a.getBoundingClientRect();
          cs.push({ left: r.left + a.clientLeft, top: r.top + a.clientTop, right: r.left + a.clientLeft + a.clientWidth, bottom: r.top + a.clientTop + a.clientHeight });
        }
      }
      return cs;
    };
    for (const root of document.querySelectorAll(s)) {
      const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, { acceptNode: (n) => (n.textContent.trim() ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT) });
      for (let n = walk.nextNode(); n; n = walk.nextNode()) {
        const el = n.parentElement;
        if (!el || !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) continue;
        const clips = [...(getComputedStyle(el).overflowX !== 'visible' ? [el] : []).map((e) => {
          const r = e.getBoundingClientRect();
          return { left: r.left, top: r.top, right: r.right, bottom: r.bottom };
        }), ...clipsOf(el)];
        const r = document.createRange();
        r.selectNodeContents(n);
        for (const raw of r.getClientRects()) {
          const b = { left: raw.left, top: raw.top, right: raw.right, bottom: raw.bottom };
          for (const c of clips) {
            b.left = Math.max(b.left, c.left);
            b.top = Math.max(b.top, c.top);
            b.right = Math.min(b.right, c.right);
            b.bottom = Math.min(b.bottom, c.bottom);
          }
          if (b.right - b.left > 1 && b.bottom - b.top > 1) boxes.push({ el, b, text: n.textContent.trim().slice(0, 24) });
        }
      }
    }
    boxes.sort((a, b) => a.b.top - b.b.top);
    for (let i = 0; i < boxes.length; i++)
      for (let j = i + 1; j < boxes.length && boxes[j].b.top < boxes[i].b.bottom; j++) {
        const a = boxes[i];
        const c = boxes[j];
        if (a.el === c.el) continue;
        const w = Math.min(a.b.right, c.b.right) - Math.max(a.b.left, c.b.left);
        const h = Math.min(a.b.bottom, c.b.bottom) - Math.max(a.b.top, c.b.top);
        if (w > 2 && h > 2) out.push(`"${a.text}" over "${c.text}" (${Math.round(w)}x${Math.round(h)})`);
      }
    return out;
  }, sel);
}

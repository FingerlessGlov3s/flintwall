// The Firewall window's History and the rules' last hit (T-UI-20; A-4721, A-4722, A-4800 to A-4810): one row a
// decision, merged in the core from the connection log and the packet log; the kinds as chips; an open connection
// and its age; an ended one's duration and bytes; the kernel's log text only in the details; a rule link; a custom
// range; the empty state; the last hit in the rules window with its Hit filter; and the window's layout at several
// sizes in both themes with axe. Each check reads what it claims and has a control. The rows are the tour stand-in's
// (internal/web/fwtour_test.go): records and lines of both families, dated from the moment each read is made.
//
//   FLINTWALL_UI_TOUR_ONLY=history runs only this part, for working on it; it never prints TOUR PASSED.

import { pickTheme } from './theme.mjs';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { layoutFaults, textFaults } from './tui.mjs';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');

export async function historyStep(t) {
  const { fam, page, check, visible, cfg } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const theme = (name) => pickTheme(page, name);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  await theme('Light');

  const id = await open({ kind: 'firewall', path: '/firewall', arg: '{}' });
  await page.evaluate((i) => window.__fw.wm.setMax(i, true), id);
  const fw = win(id);
  const rows = fw.locator('[data-testid="fw-table"] [data-testid="ev-row"]');
  // Rows hold still under the pointer (a row that went stays, marked), so the pointer is moved off the table before
  // the rows are read.
  const settle = async () => {
    await page.getByTestId('box-name').hover();
    await page.waitForTimeout(500);
  };
  const search = async (q) => {
    await fw.getByTestId('fw-search').fill(q);
    await fw.getByTestId('fw-search').press('Enter');
    await page.waitForTimeout(700);
    await settle();
  };
  const keys = () => rows.evaluateAll((rs) => rs.map((r) => r.getAttribute('data-key')));
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="fw-table"] [data-testid="ev-row"]').length >= 5, null, { timeout: 10000 }).catch(() => {});
  check(`${fam}: history: the window opens on History, of two tabs`, (await fw.getAttribute('data-tab').catch(() => null)) === null && (await fw.locator('[data-testid="firewall-window"]').getAttribute('data-tab')) === 'history' && (await fw.locator('[role="tab"]').count()) === 2);

  // One row a decision: the DMZ's connection, whose rule also logged its first packet, is its record's row alone.
  await search('rule:web-out');
  const k1 = await keys();
  check(`${fam}: history: a connection its rule logged is one row (the record's), not two`, k1.includes('history:c9006') && !k1.includes('history:p1002'), k1.join(','));
  check(`${fam}: history: control: the line alone is a row when there is no record (no search narrows it away)`, (await (async () => { await search('rule:block-scan'); return (await keys()).includes('history:p1003'); })()));
  await search('rule:web-out');
  const c9006 = fw.locator('[data-testid="ev-row"][data-key="history:c9006"]');
  check(`${fam}: history: its decision is allowed, as a badge with its word`, (await c9006.getByTestId('decision-tag').getAttribute('data-decision')) === 'allowed' && (await c9006.getByTestId('decision-tag').innerText()).includes('allowed'));
  // Its details: the kernel's text, under Kernel log only, and that this rule logged it.
  await c9006.locator('[data-column="time"]').dblclick();
  const ev = page.locator('[data-testid="event-window"]').last();
  await visible(page, '[data-testid="event-window"] [data-testid="ev-kernel-log"]');
  const kl = await ev.getByTestId('ev-kernel-log').innerText().catch(() => '');
  check(`${fam}: history: the details say the rule logged it, with the prefix under Kernel log`, kl.includes('Logged by this rule') && kl.includes('fw:DMZ>INTERNET:web-out') && (await ev.getByTestId('ev-logged').count()) === 1, kl);
  check(`${fam}: history: the list row itself has no log prefix`, !(await c9006.innerText()).includes('fw:DMZ'));
  await page.evaluate(() => window.__fw.wm.close(window.__fw.wm.get().filter((w) => w.kind === 'event').at(-1).id));
  // Control: a connection with no log line has no "logged" in its details.
  await search('kind:allowed nat:source');
  await fw.locator('[data-testid="ev-row"][data-key="history:c9003"] [data-column="time"]').dblclick();
  const ev2 = page.locator('[data-testid="event-window"]').last();
  await page.waitForTimeout(600);
  check(`${fam}: history: control: a connection no rule logged says nothing of a log`, (await ev2.getByTestId('ev-logged').count()) === 0 && (await ev2.getByTestId('ev-kernel-log').count()) === 0);
  await page.evaluate(() => window.__fw.wm.close(window.__fw.wm.get().filter((w) => w.kind === 'event').at(-1).id));

  // Open and ended: the open connection's age, the ended one's duration and bytes.
  await search('kind:allowed');
  const open3 = fw.locator('[data-testid="ev-row"][data-key="history:c9003"]');
  check(`${fam}: history: a connection still tracked is open, with its age`, (await open3.getAttribute('data-state')) === 'open' && /open \d+m/.test(await open3.locator('[data-column="life"]').innerText()), await open3.innerText().catch(() => ''));
  const ended = fw.locator('[data-testid="ev-row"][data-key="history:c9001"]');
  const lifeText = await ended.locator('[data-column="life"]').innerText().catch(() => '');
  check(`${fam}: history: an ended one shows how long and how much`, (await ended.getAttribute('data-state').catch(() => '')) === 'ended' && /30m/.test(lifeText) && /MiB/.test(lifeText), `${lifeText} | ${(await keys()).join(',')}`);
  // The open one is in Connections too, live.
  await fw.getByTestId('fw-tab-conn').click();
  await page.waitForTimeout(1200);
  check(`${fam}: history: and the open one is in Connections, now`, (await fw.locator('[data-testid="ev-row"][data-key="conn:7002"]').count()) === 1);
  await fw.getByTestId('fw-tab-history').click();
  await page.waitForTimeout(800);

  // The kinds as chips: each sets one term of the search; on together, either.
  await search('');
  await fw.getByTestId('fw-kind-denied').click();
  await page.waitForTimeout(700);
  await settle();
  const kd = await rows.evaluateAll((rs) => rs.map((r) => r.getAttribute('data-kind')));
  check(`${fam}: history: Denied shows only denied attempts`, (await fw.getByTestId('fw-search').inputValue()) === 'kind:denied' && kd.length > 0 && kd.every((k) => k === 'denied') && (await fw.getByTestId('fw-kind-denied').getAttribute('aria-pressed')) === 'true', kd.join(','));
  await fw.getByTestId('fw-kind-packet').click();
  await page.waitForTimeout(500);
  check(`${fam}: history: Denied and Packet only, together, are one term of both`, (await fw.getByTestId('fw-search').inputValue()) === 'kind:denied,packet');
  await fw.getByTestId('fw-kind-denied').click();
  await fw.getByTestId('fw-kind-packet').click();
  await fw.getByTestId('fw-kind-open').click();
  await page.waitForTimeout(700);
  await settle();
  const ko = await rows.evaluateAll((rs) => rs.map((r) => r.getAttribute('data-state')));
  check(`${fam}: history: Open shows only connections still open`, ko.length >= 1 && ko.every((s) => s === 'open'), ko.join(','));
  await fw.getByTestId('fw-kind-open').click();
  await page.waitForTimeout(500);
  await settle();
  const shownAll = Number(await fw.getByTestId('fw-count').getAttribute('data-shown'));
  check(`${fam}: history: control: with no chip on, the search is empty and more is listed than the open alone`, (await fw.getByTestId('fw-search').inputValue()) === '' && shownAll > ko.length, `${shownAll} shown, ${ko.length} open`);

  // A denied attempt the connection log counted: one row with its count.
  await search('kind:denied rule:default-drop zone:INTERNET>self dst:198.51.100.1');
  check(`${fam}: history: a counted denied attempt is one row, x3`, (await rows.count()) === 1 && (await rows.first().locator('[data-column="repeats"]').innerText()).includes('×3'));

  // The rule is a link: it shows the rule in the rules window.
  await search('rule:web-out');
  const nRules = await page.evaluate(() => window.__fw.wm.get().filter((w) => w.kind === 'rules').length);
  await fw.locator('[data-testid="ev-row"][data-key="history:c9006"] [data-testid="hist-rule-link"]').click();
  await page.waitForTimeout(900);
  check(`${fam}: history: the rule's name is a link that shows it in the rules`, (await page.evaluate(() => window.__fw.wm.get().filter((w) => w.kind === 'rules').length)) === nRules + 1);
  await page.evaluate(() => {
    for (const w of window.__fw.wm.get()) if (w.kind === 'rules') window.__fw.wm.close(w.id);
  });

  // A range of one's own: two times, and the window is no longer live.
  await search('');
  await fw.getByTestId('fw-range').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: 'Choose a range' }).first().click();
  check(`${fam}: history: a range of one's own is asked for, from and to`, await visible(page, '[data-testid="fw-custom"]'));
  const now = Date.now();
  // In the page's own time zone, which the tour may set apart from this process's.
  const local = (ms) => page.evaluate((x) => new Date(x - new Date(x).getTimezoneOffset() * 60_000).toISOString().slice(0, 16), ms);
  await page.getByTestId('fw-custom-from').fill(await local(now - 50 * 60_000));
  await page.getByTestId('fw-custom-to').fill(await local(now - 30 * 60_000));
  await page.getByTestId('fw-custom-ok').click();
  await page.waitForTimeout(900);
  await settle();
  const kr = await keys();
  const liveState = await fw.getByTestId('fw-live').getAttribute('data-state');
  const rtext = `${await fw.getByTestId('fw-range').innerText()} [${await fw.getByTestId('fw-notes').innerText().catch(() => '')}] [${await fw.getByTestId('fw-count').getAttribute('data-read')}] [${await page.evaluate((i) => window.__fw.wm.get().find((w) => w.id === i)?.arg, id)}]`;
  check(`${fam}: history: the range holds what happened in it, and is fixed`, liveState === 'fixed' && kr.includes('history:c9006') && kr.includes('history:p1001') && !kr.includes('history:c9003'), `${liveState} ${rtext}: ${kr.join(',')}`);
  // Control: a range that really excludes those rows, an hour and more before them, returns none of them.
  await fw.getByTestId('fw-range').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: 'Choose a range' }).first().click();
  await page.getByTestId('fw-custom-from').fill(await local(now - 180 * 60_000));
  await page.getByTestId('fw-custom-to').fill(await local(now - 120 * 60_000));
  await page.getByTestId('fw-custom-ok').click();
  await page.waitForTimeout(900);
  await settle();
  const kx = await keys();
  check(`${fam}: history: control: a range that excludes them returns none of those rows`, !kx.includes('history:c9006') && !kx.includes('history:p1001') && !kx.includes('history:c9003'), kx.join(','));
  // Control: a start after the end is refused.
  await fw.getByTestId('fw-range').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: 'Choose a range' }).first().click();
  await page.getByTestId('fw-custom-from').fill(await local(now));
  await page.getByTestId('fw-custom-to').fill(await local(now - 3_600_000));
  check(`${fam}: history: control: a start after its end can't be applied`, await page.getByTestId('fw-custom-ok').isDisabled());
  await page.locator('.ant-modal:visible .ant-btn', { hasText: 'Cancel' }).first().click();
  await page.waitForTimeout(400);
  await fw.getByTestId('fw-range').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: 'Last 1h' }).first().click();
  await page.waitForTimeout(700);

  // Nothing matches: the window says so.
  await search('src:203.0.113.250');
  check(`${fam}: history: an empty History says nothing in the range matches`, (await fw.getByTestId('fw-empty').innerText().catch(() => '')).includes('Nothing allowed or denied'));
  await search('');
  await page.screenshot({ path: join(cfg.out, `history-${fam}.png`) });

  // The layout at several sizes, in both themes: nothing over anything, labels whole, no sideways scroll, targets.
  for (const th of ['light', 'dark']) {
    await theme(th === 'light' ? 'Light' : 'Dark');
    for (const [label, w, h] of [['narrow', 560, 460], ['small', 820, 560], ['wide', 1400, 760]]) {
      await page.evaluate(([i, ww, hh]) => {
        window.__fw.wm.setMax(i, false);
        window.__fw.wm.place(i, { x: 10, y: 10, w: ww, h: hh });
      }, [id, w, h]);
      await page.waitForTimeout(500);
      const sel = `[data-testid="window"][data-winid="${id}"]`;
      const tag = `${fam} ${th} ${label}`;
      const f = await layoutFaults(page, sel);
      const tf = await textFaults(page, `${sel} .fw-toolbar, ${sel} .fw-kind-chips, ${sel} [data-testid="fw-tab-about"]`);
      check(`${tag}: history: no control over another`, f.overlap.length === 0, f.overlap.slice(0, 3).join(' | '));
      check(`${tag}: history: button, tab and chip labels are whole`, f.labels.length === 0, f.labels.slice(0, 3).join(' | '));
      check(`${tag}: history: no text over other text in the bars`, tf.over.length === 0, tf.over.slice(0, 3).join(' | '));
      const small = await page.locator(`${sel} .fw-kind-chip, ${sel} [role="tab"]`).evaluateAll((els) => els.filter((e) => e.checkVisibility()).map((e) => ({ r: e.getBoundingClientRect(), n: e.textContent.trim().slice(0, 20) })).filter((x) => x.r.height < 23.5 || x.r.width < 23.5).map((x) => `${x.n} ${Math.round(x.r.width)}x${Math.round(x.r.height)}`));
      check(`${tag}: history: the chips and tabs are at least 24 px`, small.length === 0, small.join(' | '));
    }
    // axe over the window, with its planted control.
    if (!(await page.evaluate(() => typeof window.axe === 'object'))) await page.evaluate(AXE);
    const run = () =>
      page.evaluate(async (sel) => {
        const r = await window.axe.run(document.querySelector(sel), { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
        return r.violations.map((v) => ({ id: v.id, impact: v.impact, at: v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(' ; ') }));
      }, `[data-testid="window"][data-winid="${id}"] [data-testid="firewall-window"]`);
    await page.evaluate((i) => {
      const b = document.createElement('button');
      b.id = 'fw-axe-control-h';
      document.querySelector(`[data-testid="window"][data-winid="${i}"] [data-testid="fw-kinds"]`)?.append(b);
    }, id);
    const ctl = await run();
    await page.evaluate(() => document.getElementById('fw-axe-control-h')?.remove());
    check(`${fam} ${th}: history: axe: control: a planted button with no name is found`, ctl.some((v) => v.id === 'button-name'), JSON.stringify(ctl.map((v) => v.id)));
    const vs = (await run()).filter((v) => v.impact === 'serious' || v.impact === 'critical');
    check(`${fam} ${th}: history: axe: no serious or critical violations`, vs.length === 0, JSON.stringify(vs));
  }
  await theme('Light');
  await closeAll();

  // The rules' last hit: in the rules window, beside each rule's counter, and its Hit filter.
  // The Hit filter named as unset: the rules window remembers the user's last filter (A-4890), and the first family's
  // run of this step leaves it on Never hit.
  const rid = await open({ kind: 'rules', path: '/firewall/rule', arg: JSON.stringify({ view: 'global', hit: '' }) });
  const rw = win(rid);
  await page.waitForTimeout(2500);
  const states = await rw.locator('[data-testid="last-hit"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-state')));
  const hitText = await rw.locator('[data-testid="last-hit"][data-state="hit"]').first().innerText().catch(() => '');
  const neverText = await rw.locator('[data-testid="last-hit"][data-state="never"]').first().innerText().catch(() => '');
  check(`${fam}: last hit: a rule hit says when, about`, /ago/.test(hitText), hitText);
  check(`${fam}: last hit: a rule never hit says never since when`, /^never since /.test(neverText) && states.includes('before'), `${neverText} | ${states.join(',')}`);
  await rw.getByTestId('rules-hit-filter').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: 'Never hit' }).first().click();
  await page.waitForTimeout(800);
  const after = await rw.locator('tr[data-rule]').evaluateAll((els) => els.map((e) => e.querySelector('[data-testid="last-hit"]')?.getAttribute('data-state')).filter(Boolean));
  check(`${fam}: last hit: the Hit filter's Never hit keeps only rules never hit (control: some were hit before)`, after.length >= 1 && after.every((s) => s === 'never') && states.includes('hit'), after.join(','));
  // A list shows it too: the rules' table.
  await closeAll();
  const lid = await open({ kind: 'list', path: '/firewall/rule' });
  await page.waitForTimeout(2500);
  const lst = await win(lid).locator('[data-testid="last-hit"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-state')));
  check(`${fam}: last hit: the rules' list has the column, never and hit told apart`, lst.includes('hit') && lst.includes('never'), lst.join(','));
  await closeAll();
}

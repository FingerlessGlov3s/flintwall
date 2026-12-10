// T-UI-22, part of the browser tour (A-4850 to A-4856): an action runs inside its window,
// never in a dialog; a tool's window is its run, with its common arguments and the rest behind the one Show advanced
// switch, and its result typed below the form; a form opens with no more than its cap of fields before Show
// advanced; and the switch never moves. Each check reads the page, and each has a control.
import { pressAction } from './actions.mjs';
import { pickTheme } from './theme.mjs';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { layoutFaults, textFaults } from './tui.mjs';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');
const DIALOG = '[role="dialog"], .ant-modal';
// The caps the schema's test holds (common.go): 8 fields that are not required before Show advanced, 12 for the
// firewall's three rule lists.
const CAP = { '/firewall/rule': 17, '/firewall/nat': 12, '/firewall/mangle': 12 };
const capOf = (p) => CAP[p] ?? 8;

export async function uxf1Step(t) {
  const { fam, page, check, visible, shot } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const theme = (name) => pickTheme(page, name);
  const wait = (ms) => page.waitForTimeout(ms);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  await theme('Light');

  // ------------------------------------------------------------ the dialog watch: anything that opens as one is seen
  await page.evaluate((sel) => {
    if (window.__f1) return;
    window.__f1 = [];
    const is = (n) => n.nodeType === 1 && (n.matches(sel) || n.querySelector(sel));
    new MutationObserver((ms) => {
      for (const m of ms) for (const n of m.addedNodes) if (is(n)) window.__f1.push(String(n.className || n.getAttribute('role')).slice(0, 60));
    }).observe(document.body, { childList: true, subtree: true });
  }, DIALOG);
  const seen = () => page.evaluate(() => window.__f1.splice(0));
  await seen();
  // Control: a dialog planted in the page is seen.
  await page.evaluate(() => {
    const d = document.createElement('div');
    d.setAttribute('role', 'dialog');
    d.id = 'f1-planted';
    document.body.appendChild(d);
  });
  await wait(50);
  check(`${fam}: T-UI-22: control: a dialog planted in the page is seen`, (await seen()).length === 1);
  await page.evaluate(() => document.getElementById('f1-planted')?.remove());

  // ------------------------------------------------------------ the ping window is its run
  const pid = await open({ kind: 'object', path: '/tool/ping', row: '' });
  const pw = win(pid);
  await visible(page, `[data-winid="${pid}"] [data-testid="action-panel"][data-action="run"]`);
  const drawn = async (w) => (await w.locator('[data-testid="field"]').evaluateAll((es) => es.map((e) => e.getAttribute('data-field')))).sort();
  const common = ['address', 'count', 'do-not-fragment', 'interface', 'src-address', 'use-dns'];
  const d0 = await drawn(pw);
  check(`${fam}: T-UI-22: ping opens with address, count, src-address, interface, use-dns and do-not-fragment, and nothing else`, JSON.stringify(d0) === JSON.stringify(common), d0.join(','));
  check(`${fam}: T-UI-22: no save bar on a tool, which stores nothing`, (await pw.getByTestId('form-save').count()) === 0);
  const help = await pw.locator('[data-field="count"] [data-testid="field-help"]').innerText().catch(() => '');
  check(`${fam}: T-UI-22: one short line under an argument, the rest behind its help`, help === 'How many probes to send.' && (await pw.locator('[data-field="count"] [data-testid="field-help-more"]').count()) === 1, help);
  const sw = pw.getByTestId('show-advanced');
  check(`${fam}: T-UI-22: one Show advanced switch in the window`, (await sw.count()) === 1);
  const runBox0 = await pw.getByTestId('action-run').boundingBox();
  const winBox = await pw.boundingBox();
  check(`${fam}: T-UI-22: Run is in sight as the window opens, not a mile down`, !!runBox0 && !!winBox && runBox0.y + runBox0.height <= winBox.y + winBox.height, JSON.stringify([runBox0, winBox]));
  const b0 = await sw.boundingBox();
  const h0 = (await pw.getByTestId('action-panel').boundingBox()).height;
  await sw.click();
  await wait(200);
  const b1 = await sw.boundingBox();
  const d1 = await drawn(pw);
  check(`${fam}: T-UI-22: Show advanced reveals the rest (interval, size, ttl among them)`, ['interval', 'size', 'ttl', 'timeout'].every((f) => d1.includes(f)) && d1.length > d0.length, d1.join(','));
  check(`${fam}: T-UI-22: and the switch did not move`, Math.abs(b0.x - b1.x) < 1 && Math.abs(b0.y - b1.y) < 1, JSON.stringify([b0, b1]));
  check(`${fam}: T-UI-22: control: the panel grew with them`, (await pw.getByTestId('action-panel').boundingBox()).height > h0 + 40);
  await sw.click();
  await wait(150);
  // A run, to an address of this family, its result in the window under the form.
  const addr = fam === 'IPv6' ? '2001:db8::1' : '192.0.2.1';
  await pw.locator('[data-field="address"] input').fill(addr);
  await pw.locator('[data-field="count"] input').fill('3');
  await seen();
  await pw.getByTestId('action-run').click();
  const ran = await page
    .waitForFunction((id) => document.querySelector(`[data-winid="${id}"] [data-testid="ping-sent"]`)?.getAttribute('data-value') === '3' && document.querySelector(`[data-winid="${id}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no', pid, { timeout: 12000 })
    .then(() => true, () => false);
  check(`${fam}: T-UI-22: ping runs inline: its totals in cards under the form, in its own window`, ran, await pw.getByTestId('action-result').innerText().catch(() => ''));
  check(`${fam}: T-UI-22: the lines as they came are one click away`, /line 3/.test((await pw.getByTestId('tool-raw').textContent().catch(() => '')) ?? ''));
  check(`${fam}: T-UI-22: and no dialog opened while it ran`, (await seen()).length === 0);
  check(`${fam}: T-UI-22: Run says Run again after a run`, (await pw.getByTestId('action-run').innerText()).includes('again'));
  // Until stopped: Run turns into Stop while it runs, and Stop ends it (A-4910).
  await pw.locator('[data-field="count"] input').fill('0');
  await pw.getByTestId('action-run').click();
  const stoppable = await visible(page, `[data-winid="${pid}"] [data-testid="action-stop"]`, 5000);
  check(`${fam}: T-UI-22: a run until stopped has Stop in Run's place`, stoppable);
  await wait(1500);
  if (stoppable) await pw.getByTestId('action-stop').click();
  const ended = await page.waitForFunction((id) => document.querySelector(`[data-winid="${id}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no', pid, { timeout: 8000 }).then(() => true, () => false);
  // Stop interrupts the window's run by its name, as Ctrl-C; the window keeps what came (the stand-in's lines are not
  // ping's, so they are kept as lines).
  check(`${fam}: T-UI-22: Stop ends it, what came kept`, ended && /line 1/.test((await pw.getByTestId('tool-raw').textContent().catch(() => '')) ?? ''));
  // Its Status tab: the last run's values, none empty.
  await pw.locator('.ant-tabs-tab', { hasText: 'Status' }).click();
  await wait(1500);
  const empties = await pw.locator('[data-testid="status-tab"] [data-testid="status-value"]').evaluateAll((es) => es.filter((e) => /^\s*[–-]?\s*$/.test(e.textContent ?? '')).map((e) => e.getAttribute('data-name')));
  const shownRows = await pw.locator('[data-testid="status-tab"] [data-testid="status-value"]').count();
  // The tour's stand-in keeps no status: the tab then says so, with no row of dashes.
  const none = await pw.locator('[data-testid="status-tab"] [data-testid="status-none"]').count();
  check(`${fam}: T-UI-22: the Status tab leaves out what the last run did not give`, empties.length === 0 && (shownRows > 0 || none === 1), `${shownRows} rows, ${none} none, empty: ${empties.join(',')}`);
  check(`${fam}: T-UI-22: and no totals drawn as dashes where the run gave none`, shownRows > 0 || (await pw.locator('[data-testid="status-tab"] [data-testid="ping-summary"]').count()) === 0);
  await shot(page, `${fam}-uxf1-ping`);

  // From an address: Ping opens the tool's own window, filled in, a new window a run.
  const nPing = async () => page.evaluate(() => window.__fw.wm.get().filter((w) => w.path === '/tool/ping').length);
  const n0 = await nPing();
  const aid = await open({ kind: 'address', path: '/firewall/alias-list', row: addr });
  await visible(page, `[data-winid="${aid}"] [data-testid="addr-ping"]`);
  await win(aid).getByTestId('addr-ping').click();
  await wait(600);
  const filled = await page.evaluate((a) => [...document.querySelectorAll('[data-testid="object-window"][data-path="/tool/ping"] [data-field="address"] input')].some((i) => i.value === a), addr);
  check(`${fam}: T-UI-22: an address's Ping opens the ping window with the address in, a window a run, no dialog`, (await nPing()) === n0 + 1 && filled && (await seen()).length === 0, `${n0} to ${await nPing()}`);
  await closeAll();

  // ------------------------------------------------------------ every action with arguments opens in its window
  const schema = await page.evaluate(() => fetch('/rest/schema', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const objects = schema.objects ?? schema;
  const formArgs = (a) => (a.args ?? []).filter((f) => !f.paging && !(a.upload && ['offset', 'data', 'done', 'sha256'].includes(f.name)));
  let opened = 0;
  const missed = [];
  const noRow = [];
  for (const o of objects) {
    for (const a of o.actions ?? []) {
      if (!formArgs(a).length) continue;
      await closeAll();
      let id;
      if (o.kind === 'singleton') id = await open({ kind: 'object', path: o.path, row: '' });
      else if (a.scope === 'row') {
        const rows = await page.evaluate((p) => fetch(`/rest${p}`, { headers: { 'X-Flintwall-Background': '1' } }).then((r) => (r.ok ? r.json() : {})).then((j) => j.rows ?? []), o.path);
        const r = rows[0];
        if (!r) {
          noRow.push(`${o.path} ${a.name}`);
          continue;
        }
        id = await open({ kind: 'object', path: o.path, row: String(o.key && r[o.key] !== undefined ? r[o.key] : r.id) });
      } else id = await open({ kind: 'list', path: o.path });
      const w = win(id);
      await wait(500);
      await seen();
      const primary = (await w.locator(`[data-testid="action-panel"][data-action="${a.name}"]`).count()) > 0 && o.kind === 'singleton';
      if (!primary) {
        if ((await w.locator(`[data-testid="action"][data-action="${a.name}"]`).count()) || (await w.locator('[data-testid="action-more"], [data-testid="list-actions"]').count())) await pressAction(w, a.name);
        else {
          missed.push(`${o.path} ${a.name}: not offered`);
          continue;
        }
      }
      const inWin = await visible(page, `[data-winid="${id}"] [data-testid="action-panel"][data-action="${a.name}"]`, 4000);
      const dlg = await seen();
      if (inWin && dlg.length === 0) opened++;
      else missed.push(`${o.path} ${a.name}: ${inWin ? `a dialog: ${dlg.join(' ')}` : 'no panel in its window'}`);
    }
  }
  check(`${fam}: T-UI-22: every action with arguments opens in a panel inside its window, never a dialog (${opened} actions; with no row to open it on: ${noRow.join(', ') || 'none'})`, missed.length === 0 && opened >= 3, missed.join(' | '));
  await closeAll();

  // ------------------------------------------------------------ no form opens flooded (the busiest forms)
  const busiest = objects
    .filter((o) => !o.view && (o.fields ?? []).length > 0 && !['/system/user/ui-state'].includes(o.path))
    .sort((x, y) => (y.fields ?? []).length - (x.fields ?? []).length)
    .slice(0, 20);
  const flooded = [];
  let firstAdv = null;
  for (const o of busiest) {
    await closeAll();
    const id = await open(o.kind === 'singleton' ? { kind: 'object', path: o.path, row: '' } : { kind: 'object', path: o.path });
    const w = win(id);
    await visible(page, `[data-winid="${id}"] [data-testid="form"]`, 5000);
    await wait(300);
    // Fields that are not required, not disabled or comment, and not an advanced one drawn because it holds a value (a
    // singleton such as the preferences holds the tour's own choices).
    const n = await w.locator('[data-testid="field"]').evaluateAll((es) => es.filter((e) => !e.querySelector('.fw-req') && e.getAttribute('data-advanced') !== 'yes' && !['disabled', 'comment'].includes(e.getAttribute('data-field') ?? '')).length);
    const switches = await w.getByTestId('show-advanced').count();
    const leftover = await w.locator('[data-testid="section"][data-group="Advanced"]').count();
    const textBtn = await w.locator('[data-testid="section-toggle"]').evaluateAll((es) => es.filter((e) => /^(Show|Hide) /.test(e.textContent ?? '')).length);
    if (n > capOf(o.path) || switches > 1 || leftover || textBtn) flooded.push(`${o.path}: ${n} fields, ${switches} switches, ${leftover} Advanced sections, ${textBtn} text buttons`);
    if (!firstAdv && switches === 1) firstAdv = { id, n, path: o.path };
  }
  check(`${fam}: T-UI-22: the ${busiest.length} busiest forms open with at most their cap before Show advanced, one switch, no Advanced section`, flooded.length === 0 && busiest.length >= 5, flooded.join(' | '));
  if (firstAdv) {
    // Control: the same count with Show advanced on is over the form's common ones.
    await closeAll();
    const id = await open({ kind: 'object', path: firstAdv.path });
    await visible(page, `[data-winid="${id}"] [data-testid="form"]`, 5000);
    await win(id).getByTestId('show-advanced').click();
    await wait(300);
    const n2 = await win(id).locator('[data-testid="field"]').count();
    check(`${fam}: T-UI-22: control: with Show advanced on, ${firstAdv.path} shows more`, n2 > firstAdv.n, `${firstAdv.n} to ${n2}`);
  }
  await closeAll();

  // ------------------------------------------------------------ every section the same: a chevron, and folded alike
  const rid = await open({ kind: 'object', path: '/firewall/rule' });
  const rw = win(rid);
  await visible(page, `[data-winid="${rid}"] [data-testid="form"]`);
  const heads = await rw.locator('[data-testid="section"]').evaluateAll((ss) => ss.map((s) => ({ g: s.getAttribute('data-group'), chev: !!s.querySelector('.fw-section-head [data-testid="section-toggle"] .fw-chevron'), sw: s.querySelectorAll('[data-testid="show-advanced"]').length })));
  check(`${fam}: T-UI-22: every section of the rule form has the chevron in its head and no switch of its own`, heads.length >= 2 && heads.every((h) => h.chev && h.sw === 0), JSON.stringify(heads));
  const logging = rw.locator('[data-testid="section"][data-group="Logging"]');
  if (await logging.count()) {
    check(`${fam}: T-UI-22: a collapsed Logging is its chevron and one line`, (await logging.getAttribute('data-open')) === 'no' && (await logging.getByTestId('section-summary').count()) === 1);
    const swBox = await rw.getByTestId('show-advanced').boundingBox();
    // The press is made in the page, not by the driver: the driver scrolls the control into view first, and a scroll is
    // not what is measured here. A note sits above the form in the same scroll area, so a scroll moves the switch only
    // until the bar reaches the top of the area, where it is held (the next check).
    await logging.getByTestId('section-toggle').evaluate((e) => e.click());
    await wait(150);
    const swAfter = await rw.getByTestId('show-advanced').boundingBox();
    check(`${fam}: T-UI-22: opened by its chevron, and the form's switch stays where it was`, (await logging.getAttribute('data-open')) === 'yes' && JSON.stringify(swAfter) === JSON.stringify(swBox), JSON.stringify([swBox, swAfter]));
    // Scrolled the form's whole way, the switch is held at the top of the scroll area (control: the form did scroll).
    const held = await rw.getByTestId('show-advanced').evaluate(async (e) => {
      const h = e.closest('.ant-tabs-body-holder');
      h.scrollTop = h.scrollHeight;
      await new Promise((r) => setTimeout(r, 150));
      return { scrolled: h.scrollTop, gap: Math.round(e.getBoundingClientRect().y - h.getBoundingClientRect().y) };
    });
    check(`${fam}: T-UI-22: scrolled the whole way, the switch is held at the top of the form's scroll area`, held.scrolled > 0 && held.gap >= 0 && held.gap < 8, JSON.stringify(held));
  }
  await closeAll();

  // ------------------------------------------------------------ the windows at two sizes, light and dark
  await page.evaluate(AXE);
  const axe = () =>
    page.evaluate(async () => {
      const r = await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
      return r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => `${v.id} (${v.nodes.length}): ${v.nodes.slice(0, 2).map((n) => n.target.join(' ')).join(' ; ')}`);
    });
  for (const [vw, vh] of [
    [1366, 768],
    [1920, 1080],
  ]) {
    await page.setViewportSize({ width: vw, height: vh });
    for (const th of ['Light', 'Dark']) {
      await theme(th);
      for (const [name, spec, prep] of [
        [
          'ping',
          { kind: 'object', path: '/tool/ping', row: '' },
          async (w) => {
            await w.locator('[data-field="address"] input').fill(addr);
            await w.locator('[data-field="count"] input').fill('2');
            await w.getByTestId('action-run').click();
            await page.waitForFunction((id) => document.querySelector(`[data-winid="${id}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no' && document.querySelector(`[data-winid="${id}"] [data-testid="ping-sent"]`)?.getAttribute('data-value') === '2', await w.getAttribute('data-winid'), { timeout: 10000 }).catch(() => {});
          },
        ],
        [
          'ping-advanced',
          { kind: 'object', path: '/tool/ping', row: '' },
          async (w) => {
            await w.getByTestId('show-advanced').click();
          },
        ],
        ['rule-form', { kind: 'object', path: '/firewall/rule' }, async () => {}],
        [
          'alias-lookup',
          { kind: 'list', path: '/firewall/alias-list' },
          async (w) => {
            await pressAction(w, 'lookup');
            await w.locator('[data-testid="action-panel"] [data-field="address"] input').fill(addr);
            await w.getByTestId('action-run').click();
            await wait(1200);
          },
        ],
      ]) {
        await closeAll();
        const id = await open(spec);
        const w = win(id);
        await wait(500);
        await prep(w);
        // The pointer on Run, where it rests after Run is pressed: its hover colours are read by axe too (A-4857).
        if (await w.getByTestId('action-run').count()) await w.getByTestId('action-run').first().hover();
        await wait(500);
        const sel = `[data-testid="window"][data-winid="${id}"]`;
        await shot(page, `${fam}-uxf1-${name}-${th}-${vw}`);
        const lf = await layoutFaults(page, sel);
        const tf = await textFaults(page, sel);
        check(`${fam}: T-UI-22 ${name} ${th} ${vw}x${vh}: nothing clipped, no control over another, no label cut`, !lf.clipped.length && !lf.overlap.length && !lf.labels.length, JSON.stringify(lf));
        check(`${fam}: T-UI-22 ${name} ${th} ${vw}x${vh}: no text over text, no pane sideways`, !tf.over.length && !tf.wide.length, JSON.stringify(tf));
        const vs = await axe();
        check(`${fam}: T-UI-22 ${name} ${th} ${vw}x${vh}: axe, 24 px targets included: no serious or critical violations`, vs.length === 0, vs.join(' | '));
      }
    }
  }
  await theme('Light');
  await page.setViewportSize({ width: 1600, height: 900 });
  await closeAll();
}

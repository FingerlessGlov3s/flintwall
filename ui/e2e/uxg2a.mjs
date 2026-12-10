// T-UI-25, part of the browser tour (A-4910 to A-4919): a tool window's Run turns into
// Stop while its run goes, with no tool-wide stop and no confirmation; a ping left with no count runs until stopped,
// its totals and table live; Enter runs it and never a second one; closing the window ends the run on the core; the
// traceroute's probe columns, its lost probes and its names as they come; and the results fill the window with one
// scroll area. On the tour box's stand-in of ping and traceroute (internal/testbox/tool_g2a.go), which prints the
// programs' own lines. Each check reads the page or the core, and each deny has its control.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pickTheme } from './theme.mjs';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');

export async function uxg2aStep(t) {
  const { fam, page, check, visible, shot } = t;
  const v6 = fam === 'IPv6';
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const close = (id) => page.evaluate((x) => window.__fw.wm.close(x), id);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  const theme = (name) => pickTheme(page, name);
  const busy = (id) => page.evaluate((x) => document.querySelector(`[data-winid="${x}"] [data-testid="action-panel"]`)?.getAttribute('data-busy'), id);
  const until = (fn, arg, ms = 8000) => page.waitForFunction(fn, arg, { timeout: ms }).then(() => true, () => false);
  const running = (path) => page.evaluate((p) => fetch(`/rest${p}/status`, { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()).then((j) => Number(j.running ?? j.status?.running ?? -1)), path);
  const dialogs = () => page.evaluate(() => document.querySelectorAll('.ant-modal, [role="dialog"], [data-testid="action-confirm"]').length);
  const statOf = (id, name) => page.evaluate(([x, n]) => document.querySelector(`[data-winid="${x}"] [data-testid="ping-${n}"]`)?.getAttribute('data-value') ?? '', [id, name]);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  await theme('Light');

  // ------------------------------------------------------------ ping: one control, continuous by default
  const target = v6 ? '2001:db8:203::7' : '203.0.113.7';
  const pid = await open({ kind: 'object', path: '/tool/ping', row: '' });
  const pw = win(pid);
  await visible(page, `[data-winid="${pid}"] [data-testid="action-panel"][data-action="run"]`);
  const schema = await page.evaluate(() => fetch('/rest/schema/tool/ping', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const hasStop = (schema.object?.actions ?? []).some((a) => a.name === 'stop');
  check(`${fam}: T-UI-25: no tool-wide stop button in the ping window (control: the tool still has the stop action, for the API and the CLI)`, hasStop && (await pw.locator('[data-testid="action"][data-action="stop"]').count()) === 0);
  check(`${fam}: T-UI-25: and no stop control at all while nothing runs`, (await pw.getByTestId('action-stop').count()) === 0 && (await pw.getByTestId('action-run').count()) === 1);
  // Run and Copy as CLI side by side.
  const rb = await pw.getByTestId('action-run').boundingBox();
  const cb = await pw.getByTestId('copy-cli').first().boundingBox().catch(() => null);
  check(`${fam}: T-UI-25: Run and Copy as CLI beside each other`, !!rb && !!cb && Math.abs(rb.y - cb.y) < 6 && cb.x > rb.x, JSON.stringify([rb, cb]));

  // Enter in the address field runs it, with no count: continuous.
  await pw.locator('[data-field="address"] input').fill(target);
  await pw.locator('[data-field="address"] input').press('Enter');
  const started = await until((x) => document.querySelector(`[data-winid="${x}"] [data-testid="action-stop"]`) !== null, pid, 5000);
  check(`${fam}: T-UI-25: Enter in a field runs the tool, and Run turned into Stop in its place`, started && (await pw.getByTestId('action-run').count()) === 0);
  const sb = await pw.getByTestId('action-stop').boundingBox();
  check(`${fam}: T-UI-25: Stop is where Run was`, !!sb && !!rb && Math.abs(sb.x - rb.x) < 2 && Math.abs(sb.y - rb.y) < 2, JSON.stringify([rb, sb]));
  // Past four replies and still going: no count is until stopped (the control is count 4 below, which ends).
  const past = await until((x) => Number(document.querySelector(`[data-winid="${x}"] [data-testid="ping-sent"]`)?.getAttribute('data-value') || 0) >= 7, pid, 12000);
  check(`${fam}: T-UI-25: a ping with no count runs on past four, its totals counting live`, past && (await busy(pid)) === 'yes', await statOf(pid, 'sent'));
  const r1 = await pw.getByTestId('ping-row').count();
  await wait(1200);
  const r2 = await pw.getByTestId('ping-row').count();
  check(`${fam}: T-UI-25: and the table grows as replies come`, r2 > r1, `${r1} then ${r2}`);
  const loss = Number(await statOf(pid, 'loss'));
  check(`${fam}: T-UI-25: the live loss counts the unanswered (every fifth, near 20 %)`, loss > 5 && loss < 35, String(loss));
  // Enter while it runs starts nothing more: one run on the core.
  const n1 = await running('/tool/ping');
  await pw.locator('[data-field="address"] input').press('Enter');
  await wait(600);
  check(`${fam}: T-UI-25: Enter while a run goes starts no second run (control: one is going)`, n1 === 1 && (await running('/tool/ping')) === 1, `${n1}`);
  // The newest row in view: the table follows the bottom.
  const follow = await page.evaluate((x) => {
    const w = document.querySelector(`[data-winid="${x}"] [data-testid="tool-table-wrap"]`);
    return w ? w.scrollHeight - w.scrollTop - w.clientHeight : -1;
  }, pid);
  check(`${fam}: T-UI-25: the table keeps the newest rows in view`, follow >= 0 && follow < 30, String(follow));
  await shot(page, `${fam}-uxg2a-ping-running`);
  // Stop: at once, no question, and the run ends with ping's summary.
  const d0 = await dialogs();
  await pw.getByTestId('action-stop').click();
  await wait(150);
  check(`${fam}: T-UI-25: Stop asks nothing`, (await dialogs()) === d0 && d0 === 0);
  const ended = await until((x) => document.querySelector(`[data-winid="${x}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no', pid, 8000);
  const raw = (await pw.getByTestId('tool-raw').textContent().catch(() => '')) ?? '';
  check(`${fam}: T-UI-25: Stop ends the run with what it has: ping's own summary, as Ctrl-C`, ended && /packets transmitted/.test(raw) && /rtt min\/avg\/max/.test(raw), raw.slice(-200));
  const sent = Number(await statOf(pid, 'sent'));
  const m = raw.match(/(\d+) packets transmitted/);
  check(`${fam}: T-UI-25: the totals are ping's summary once it ends`, !!m && Number(m[1]) === sent, `${m?.[1]} vs ${sent}`);
  check(`${fam}: T-UI-25: and Run is back, as Run again`, (await pw.getByTestId('action-run').innerText()).includes('again') && (await pw.getByTestId('action-stop').count()) === 0);
  check(`${fam}: T-UI-25: the core has no run left`, (await running('/tool/ping')) === 0);
  // The control: a count of 4 ends by itself after four.
  await pw.locator('[data-field="count"] input').fill('4');
  await pw.getByTestId('action-run').click();
  const four = await until((x) => document.querySelector(`[data-winid="${x}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no' && document.querySelector(`[data-winid="${x}"] [data-testid="ping-sent"]`)?.getAttribute('data-value') === '4', pid, 10000);
  check(`${fam}: T-UI-25: control: a count of 4 sends four and ends by itself`, four, await statOf(pid, 'sent'));
  await pw.locator('[data-field="count"] input').fill('');

  // Enter in a field that uses Enter itself starts nothing: the interface picker (control: the address field above).
  const iface = pw.locator('[data-field="interface"] input').first();
  if (await iface.count()) {
    await iface.click();
    await iface.press('Enter');
    await wait(500);
    check(`${fam}: T-UI-25: Enter in a picker does not run the tool`, (await busy(pid)) === 'no' && (await pw.getByTestId('action-stop').count()) === 0);
    // Not Esc: it closes the window. Back to the address.
    await pw.locator('[data-field="address"] input').click();
  }

  // ------------------------------------------------------------ the results fill the window: one scroll area
  await pw.locator('[data-field="address"] input').press('Enter');
  await until((x) => Number(document.querySelector(`[data-winid="${x}"] [data-testid="ping-sent"]`)?.getAttribute('data-value') || 0) >= 30, pid, 20000);
  const lay = async () =>
    page.evaluate((x) => {
      const w = document.querySelector(`[data-winid="${x}"]`);
      const holder = w.querySelector('.fw-object-tabs > .ant-tabs-body-holder');
      const wrap = w.querySelector('[data-testid="tool-table-wrap"]');
      const res = w.querySelector('[data-testid="action-result"]');
      const body = w.querySelector('.fw-win-body').getBoundingClientRect();
      const scrollers = [...w.querySelectorAll('*')].filter((e) => e.clientHeight > 0 && !e.closest('details:not([open])') && e.scrollHeight > e.clientHeight + 2 && ['auto', 'scroll'].includes(getComputedStyle(e).overflowY)).map((e) => e.className || e.tagName);
      const td = w.querySelector('[data-testid="ping-row"] td.fw-num');
      const from = w.querySelector('[data-testid="ping-row"] td:nth-child(2)');
      const th = [...w.querySelectorAll('[data-testid="ping-table"] th')].map((e) => [e.textContent, getComputedStyle(e).textAlign]);
      return {
        holderScrolls: holder.scrollHeight > holder.clientHeight + 1,
        wrapScrolls: wrap ? wrap.scrollHeight > wrap.clientHeight : false,
        gap: body.bottom - res.getBoundingClientRect().bottom,
        scrollers,
        num: td ? getComputedStyle(td).textAlign : '',
        from: from ? getComputedStyle(from).textAlign : '',
        th,
      };
    }, pid);
  const L = await lay();
  check(`${fam}: T-UI-25: the window body does not scroll; the table is the one scroll area`, !L.holderScrolls && L.wrapScrolls && L.scrollers.length === 1, JSON.stringify(L.scrollers));
  check(`${fam}: T-UI-25: the results fill the window to its bottom`, L.gap >= 0 && L.gap < 40, String(L.gap));
  check(`${fam}: T-UI-25: numbers right-aligned, From left, units in the headers`, L.num === 'right' && ['left', 'start'].includes(L.from) && L.th.some(([x, a]) => x === 'Time (ms)' && a === 'right'), JSON.stringify(L.th));
  // The control: a window shorter than its form scrolls its body, and the check sees it.
  const geo = await page.evaluate((x) => window.__fw.wm.get().find((w) => w.id === x), pid);
  await page.evaluate(([x, g]) => window.__fw.wm.place(x, { x: g.x, y: g.y, w: g.w, h: 260 }), [pid, geo]);
  await wait(300);
  const small = await lay();
  check(`${fam}: T-UI-25: control: a window shorter than its form scrolls its body`, small.holderScrolls, JSON.stringify(small));
  await page.evaluate(([x, g]) => window.__fw.wm.place(x, { x: g.x, y: g.y, w: g.w, h: g.h }), [pid, geo]);
  await wait(300);
  for (const th of ['Light', 'Dark']) {
    await theme(th);
    await wait(250);
    await shot(page, `${fam}-uxg2a-ping-${th.toLowerCase()}`);
  }
  await theme('Light');
  // The theme's colours settle (they change with a transition) before axe reads them.
  await wait(1200);
  const axe = await page.evaluate(async ([src, x]) => {
    if (!window.axe) new Function(src)();
    const r = await window.axe.run(document.querySelector(`[data-winid="${x}"]`), { runOnly: ['wcag2a', 'wcag2aa'] });
    return r.violations.map((v) => `${v.id}: ${v.nodes.length} ${v.nodes.slice(0, 3).map((n) => n.target.join(' ') + ' ' + (n.any?.[0]?.message ?? '')).join(' | ')}`);
  }, [AXE, pid]);
  check(`${fam}: T-UI-25: axe finds nothing in the ping window`, axe.length === 0, axe.join('; '));

  // ------------------------------------------------------------ closing the window ends the run on the core
  check(`${fam}: T-UI-25: control: a run left alone keeps going on the core`, (await running('/tool/ping')) === 1 && (await wait(1500), (await running('/tool/ping')) === 1));
  await close(pid);
  const gone = await until(async () => true, null, 100).then(async () => {
    for (let i = 0; i < 40; i++) {
      if ((await running('/tool/ping')) === 0) return true;
      await wait(150);
    }
    return false;
  });
  check(`${fam}: T-UI-25: closing the window ends its run on the core`, gone);

  // ------------------------------------------------------------ traceroute: probe columns, lost probes, names as they come
  const slow = v6 ? '2001:db8:203::250' : '203.0.113.250';
  const tid = await open({ kind: 'object', path: '/tool/traceroute', row: '' });
  const tw = win(tid);
  await visible(page, `[data-winid="${tid}"] [data-testid="action-panel"][data-action="run"]`);
  check(`${fam}: T-UI-25: no tool-wide stop in the traceroute window either`, (await tw.locator('[data-testid="action"][data-action="stop"]').count()) === 0);
  await tw.locator('[data-field="address"] input').fill(slow);
  const dns = tw.locator('[data-field="use-dns"] button[role="switch"], [data-field="use-dns"] input[type="checkbox"]').first();
  await dns.click();
  await tw.locator('[data-field="address"] input').press('Enter');
  // Hop 2 shown with its name not yet come; then the name fills in while the trace still goes.
  const hop2 = await until((x) => !!document.querySelector(`[data-winid="${x}"] [data-testid="trace-hop"][data-hop="2"]`), tid, 8000);
  const nameAt = await page.evaluate((x) => document.querySelector(`[data-winid="${x}"] [data-testid="trace-hop"][data-hop="2"] [data-testid="hop-name"]`)?.textContent ?? null, tid);
  const filled = await until((x) => /core2\.example\.net/.test(document.querySelector(`[data-winid="${x}"] [data-testid="trace-hop"][data-hop="2"] [data-testid="hop-name"]`)?.textContent ?? ''), tid, 3000);
  const stillGoing = (await busy(tid)) === 'yes';
  check(`${fam}: T-UI-25: a hop's name fills in as it comes, while the trace goes (control: empty when the hop first showed)`, hop2 && nameAt === '' && filled && stillGoing, `${nameAt} ${filled} ${stillGoing}`);
  const order = await page.evaluate((x) => [...document.querySelectorAll(`[data-winid="${x}"] [data-testid="trace-hop"]`)].map((e) => e.getAttribute('data-hop')).join(','), tid);
  check(`${fam}: T-UI-25: and the rows keep their places`, /^1,2(,3)?(,4)?$/.test(order), order);
  const heads = await tw.locator('[data-testid="trace-table"] th').allInnerTexts();
  check(`${fam}: T-UI-25: traceroute's columns: Hop, Address, Name, Probe 1 to 3 (ms), Avg (ms), Loss (%), Status`, heads.join('|') === 'Hop|Address|Name|Probe 1 (ms)|Probe 2 (ms)|Probe 3 (ms)|Avg (ms)|Loss (%)|Status', heads.join('|'));
  const lost = await page.evaluate((x) => [...document.querySelectorAll(`[data-winid="${x}"] [data-testid="trace-hop"][data-hop="2"] [data-testid="probe"]`)].map((e) => e.textContent?.trim()), tid);
  check(`${fam}: T-UI-25: a lost probe is a dash with the word lost, the others their times (control)`, lost.length === 3 && /^–\s*lost$/.test(lost[1]) && /^\d+\.\d{3}$/.test(lost[0]), JSON.stringify(lost));
  await tw.getByTestId('action-stop').click();
  await until((x) => document.querySelector(`[data-winid="${x}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no', tid, 8000);
  const kept = await page.evaluate((x) => document.querySelector(`[data-winid="${x}"] [data-testid="trace-hop"][data-hop="2"] [data-testid="hop-name"]`)?.textContent ?? '', tid);
  check(`${fam}: T-UI-25: stopped, the trace keeps the names it had`, /core2\.example\.net/.test(kept), kept);
  // Two queries: two probe columns.
  await tw.locator('[data-field="address"] input').fill(v6 ? '2001:db8:9::9' : '198.51.100.9');
  await tw.getByTestId('show-advanced').click();
  await tw.locator('[data-field="queries"] input').fill('2');
  await tw.getByTestId('action-run').click();
  await until((x) => document.querySelector(`[data-winid="${x}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no' && !!document.querySelector(`[data-winid="${x}"] [data-testid="trace-reached"]`), tid, 10000);
  const cols = await tw.getByTestId('probe-col').count();
  const name4 = await page.evaluate((x) => document.querySelector(`[data-winid="${x}"] [data-testid="trace-hop"][data-hop="4"] [data-testid="hop-name"]`)?.textContent ?? '', tid);
  check(`${fam}: T-UI-25: as many probe columns as queries (2), and a finished trace has every name`, cols === 2 && /target\.example\.net/.test(name4), `${cols} ${name4}`);
  // Show advanced makes the form taller than half the window: the body scrolls, and the results are then the window's
  // height, so scrolled to they fill it (the control: the ping window above, whose results took the rest of it).
  const tall = await page.evaluate((x) => {
    const w = document.querySelector(`[data-winid="${x}"]`);
    const holder = w.querySelector('.fw-object-tabs > .ant-tabs-body-holder');
    holder.scrollTop = holder.scrollHeight;
    const res = w.querySelector('[data-testid="action-result"]').getBoundingClientRect();
    const hb = holder.getBoundingClientRect();
    return { scrolls: holder.scrollHeight > holder.clientHeight + 1, tall: !!w.querySelector('.fw-actpanel-tall'), res: Math.round(res.height), view: holder.clientHeight, top: Math.round(res.top - hb.top) };
  }, tid);
  check(`${fam}: T-UI-25: a form taller than the window scrolls the body, and the results then fill the view`, tall.scrolls && tall.tall && Math.abs(tall.view - tall.res) < 40 && tall.top >= -2 && tall.top < 40, JSON.stringify(tall));
  for (const th of ['Light', 'Dark']) {
    await theme(th);
    await wait(250);
    await shot(page, `${fam}-uxg2a-trace-${th.toLowerCase()}`);
  }
  await theme('Light');
  // Repeat with no count goes on until stopped, its table each round.
  await tw.locator('[data-field="queries"] input').fill('');
  const rep = tw.locator('[data-field="repeat"] button[role="switch"], [data-field="repeat"] input[type="checkbox"]').first();
  await rep.click();
  await tw.getByTestId('action-run').click();
  const rounds = await until((x) => /round 6/.test(document.querySelector(`[data-winid="${x}"] [data-testid="tool-raw"]`)?.textContent ?? ''), tid, 12000);
  const repHeads = await tw.locator('[data-testid="trace-table"] th').allInnerTexts();
  check(`${fam}: T-UI-25: repeat with no count goes on, its columns with units`, rounds && (await busy(tid)) === 'yes' && repHeads.join('|') === 'Hop|Address|Name|Loss (%)|Sent|Last (ms)|Avg (ms)|Best (ms)|Worst (ms)|Status', repHeads.join('|'));
  await tw.getByTestId('action-stop').click();
  const repEnd = await until((x) => document.querySelector(`[data-winid="${x}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no', tid, 8000);
  check(`${fam}: T-UI-25: and Stop ends it`, repEnd && (await running('/tool/traceroute')) === 0);
  await closeAll();

  // ------------------------------------------------------------ a phone's width: one column, Stop still in Run's place
  // The theme buttons are in the wide top bar: each theme is set there, and the run made at the phone's width (a
  // change between the two layouts draws the window again, which ends its run, as closing it does).
  for (const th of ['Light', 'Dark']) {
    await page.setViewportSize({ width: 1600, height: 900 });
    await theme(th);
    await page.setViewportSize({ width: 420, height: 900 });
    const nid = await open({ kind: 'object', path: '/tool/ping', row: '' });
    const nw = win(nid);
    await visible(page, `[data-winid="${nid}"] [data-testid="action-panel"][data-action="run"]`);
    await nw.locator('[data-field="address"] input').fill(target);
    await nw.locator('[data-field="address"] input').press('Enter');
    await until((x) => Number(document.querySelector(`[data-winid="${x}"] [data-testid="ping-sent"]`)?.getAttribute('data-value') || 0) >= 6, nid, 12000);
    const narrow = await page.evaluate((x) => {
      const w = document.querySelector(`[data-winid="${x}"]`);
      const xs = new Set([...w.querySelectorAll('.fw-action-form [data-field]')].map((e) => Math.round(e.getBoundingClientRect().left)));
      return { cols: xs.size, sideways: document.documentElement.scrollWidth > innerWidth, stop: !!w.querySelector('[data-testid="action-stop"]') };
    }, nid);
    check(`${fam}: T-UI-25: at a phone's width (${th}) the form is one column, the page does not scroll sideways, and Stop is there`, narrow.cols === 1 && !narrow.sideways && narrow.stop, JSON.stringify(narrow));
    await wait(300);
    await shot(page, `${fam}-uxg2a-ping-narrow-${th.toLowerCase()}`);
    await nw.getByTestId('action-stop').click();
    await until((x) => document.querySelector(`[data-winid="${x}"] [data-testid="action-panel"]`)?.getAttribute('data-busy') === 'no', nid, 8000);
    await closeAll();
  }
  await page.setViewportSize({ width: 1600, height: 900 });
  await theme('Light');
}

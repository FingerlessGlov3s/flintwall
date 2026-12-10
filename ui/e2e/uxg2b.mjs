// T-UI-26, part of the browser tour: /tool/traffic's live view is a table (rows that keep
// their place, numbers on the right with their unit in the header, a sort on request, a running or paused state), its
// results and the tcpdump window's output sit in one scroll area each, and the packet capture is in the Tools menu
// with the other /tool windows. The tour's stand-in streams seven flows of both families, in an order that changes
// every table (internal/web/specialtour_b_test.go). Each check reads the page and has a control.
//
//   FLINTWALL_UI_TOUR_ONLY=uxg2b runs only this part, for working on it; it never prints TOUR PASSED.

export async function uxg2bStep(t) {
  const { fam, page, check, visible, shot } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });

  // ------------------------------------------------------------------ the Tools menu: the capture with its family
  const group = async (label) => page.locator(`[data-testid="menu-group-tools"] [role="group"][aria-label="${label}"] [data-testid^="menu-"]`).evaluateAll((es) => es.map((e) => e.getAttribute('data-testid')));
  if (!(await page.locator('[data-testid="menu-group-tools"] [role="group"]').count())) await page.getByTestId('menu-group-tools-head').click();
  const net = await group('Network tools');
  const diag = await group('Diagnose and history');
  check(`${fam}: T-UI-26: the Tools menu lists the capture with the other /tool windows (${net.join(',')})`, ['menu-capture', 'menu-tool-ping', 'menu-tool-traffic'].every((x) => net.includes(x)), net.join(','));
  check(`${fam}: T-UI-26: and it is not in the group of the terminal and the history any more`, !diag.includes('menu-capture') && diag.includes('menu-terminal'), diag.join(','));
  check(`${fam}: T-UI-26: control: the check sees a menu entry that is not there`, !net.includes('menu-no-such-tool'));
  await page.getByTestId('menu-capture').click();
  check(`${fam}: T-UI-26: its entry opens the tcpdump window`, await visible(page, '[data-testid="capture-window"]', 5000));
  await closeAll();
  await page.getByTestId('menu-tool-traffic').click();
  check(`${fam}: T-UI-26: and the traffic entry opens its window`, await visible(page, '[data-testid="action-panel"][data-action="run"]', 5000));
  await closeAll();

  // The scroll areas inside a window: elements that scroll now, and boxes that are set to scroll inside a result.
  const scrollers = (w) =>
    w.evaluate((root) =>
      [...root.querySelectorAll('*')]
        .filter((e) => /auto|scroll/.test(getComputedStyle(e).overflowY) && e.scrollHeight > e.clientHeight + 1)
        .map((e) => e.getAttribute('data-testid') || e.className.toString().split(' ')[0]),
    );
  const boxesIn = (sel) => page.evaluate((s) => [...document.querySelectorAll(`${s} *`)].filter((e) => /auto|scroll/.test(getComputedStyle(e).overflowY)).length, sel);
  /** A table as a person means one: a table element with a header row, rows, and cells in every row. */
  const isTable = (sel) =>
    page.evaluate((s) => {
      const tb = document.querySelector(s);
      return !!tb && tb.tagName === 'TABLE' && tb.querySelectorAll('thead th').length >= 6 && tb.querySelectorAll('tbody tr').length >= 3 && [...tb.querySelectorAll('tbody tr')].every((r) => r.cells.length >= 6);
    }, sel);

  // ------------------------------------------------------------------ the live traffic table
  const id = await open({ kind: 'object', path: '/tool/traffic', row: '' });
  const w = win(id);
  await visible(page, `[data-winid="${id}"] [data-testid="action-run"]`);
  await w.locator('[data-field="interface"] input').fill('eth1');
  await w.locator('[data-field="interface"] input').press('Enter').catch(() => {});
  await w.getByTestId('action-run').click();
  const up = await page.waitForFunction((i) => document.querySelectorAll(`[data-winid="${i}"] [data-testid="traffic-row"]`).length === 7, id, { timeout: 15000 }).then(() => true, () => false);
  check(`${fam}: T-UI-26: a traffic run draws a row a flow`, up, up ? '' : (await w.innerText()).slice(0, 600));
  const sel = `[data-winid="${id}"] [data-testid="traffic-table"]`;
  check(`${fam}: T-UI-26: and it is a table with a header and cells in every row`, await isTable(sel));
  // Control: the old view, the core's text lines in a pre, is not one.
  await page.evaluate((s) => {
    const el = document.querySelector(s);
    const pre = document.createElement('pre');
    pre.id = 'g2b-old';
    pre.setAttribute('data-testid', 'g2b-old');
    pre.textContent = [...el.querySelectorAll('tr')].map((r) => [...r.cells].map((c) => c.textContent).join('  ')).join('\n');
    el.parentElement.appendChild(pre);
  }, sel);
  check(`${fam}: T-UI-26: control: the old text view fails the check for a table`, !(await isTable('#g2b-old')));
  await page.evaluate(() => document.getElementById('g2b-old')?.remove());
  const rowsText = () => w.locator('[data-testid="traffic-row"]').evaluateAll((rs) => rs.map((r) => r.cells[0].textContent + '>' + r.cells[1].textContent + ':' + r.cells[4].textContent));
  const families = await w.locator('[data-testid="traffic-row"]').evaluateAll((rs) => [...new Set(rs.map((r) => r.getAttribute('data-family')))].sort());
  const rows0 = await rowsText();
  check(`${fam}: T-UI-26: both families are in the table, the addresses as the stand-in sent them`, families.join() === 'ipv4,ipv6' && rows0.some((r) => r.includes('2001:db8::10>2001:db8:1234:5678:9abc:def0:1234:5678')) && rows0.some((r) => r.startsWith('192.0.2.10>198.51.100.7')), rows0.join(' | '));
  const heads = await w.locator('[data-testid="traffic-table"] thead th').evaluateAll((hs) => hs.map((h) => h.textContent));
  check(`${fam}: T-UI-26: units are in the headers`, heads.includes('TX (kbit/s)') && heads.includes('RX (packet/s)'), heads.join(','));
  const aligns = await w.locator('[data-testid="traffic-row"]').first().evaluate((r) => [...r.cells].map((c) => getComputedStyle(c).textAlign));
  check(`${fam}: T-UI-26: numbers are right-aligned, names left`, aligns.slice(-4).every((a) => a === 'right' || a === 'end') && aligns[0] !== 'right', aligns.join(','));
  const tx = async () => (await w.locator('[data-testid="tr-tx"]').first().innerText()).replace(/,/g, '');
  const state = () => w.getByTestId('tr-state').getAttribute('data-state');
  check(`${fam}: T-UI-26: the state reads running`, (await state()) === 'running');
  // The order keeps while the values change: over four tables the first column never reorders.
  const orders = [];
  const vals = new Set();
  for (let i = 0; i < 4; i++) {
    orders.push((await rowsText()).map((r) => r.split(':')[0]).join('|'));
    vals.add(await w.locator('[data-testid="tr-total-tx"]').getAttribute('data-value'));
    await wait(800);
  }
  check(`${fam}: T-UI-26: the rows keep their order while the numbers change`, new Set(orders).size === 1 && vals.size > 1, `${new Set(orders).size} orders, ${vals.size} totals`);
  // One scroll area, and none inside the result.
  check(`${fam}: T-UI-26: no scroll box inside the results`, (await boxesIn(`[data-winid="${id}"] [data-testid="tool-result"]`)) === 0);
  await page.evaluate((i) => {
    const r = document.querySelector(`[data-winid="${i}"] [data-testid="tool-result"]`);
    const d = document.createElement('div');
    d.id = 'g2b-box';
    d.style.maxHeight = '20px';
    d.style.overflow = 'auto';
    const inner = document.createElement('div');
    inner.style.height = '200px';
    inner.textContent = 'x';
    d.appendChild(inner);
    r.appendChild(d);
  }, id);
  check(`${fam}: T-UI-26: control: a scroll box planted in the results is seen`, (await boxesIn(`[data-winid="${id}"] [data-testid="tool-result"]`)) === 1);
  await page.evaluate(() => document.getElementById('g2b-box')?.remove());
  const sc = await scrollers(w);
  check(`${fam}: T-UI-26: at most one thing in the window scrolls (${sc.join(',') || 'none'})`, sc.length <= 1, sc.join(','));
  const sideways = await w.evaluate((root) => [...root.querySelectorAll('*')].some((e) => /auto|scroll/.test(getComputedStyle(e).overflowX) && e.scrollWidth > e.clientWidth + 1));
  check(`${fam}: T-UI-26: nothing scrolls sideways`, !sideways);
  await shot(page, `${fam}-uxg2b-traffic`);
  // Pause holds the table; the run goes on; Resume shows the newest.
  await w.getByTestId('tr-pause').click();
  const held = await tx();
  const heldTotal = await w.getByTestId('tr-total-tx').getAttribute('data-value');
  await wait(2200);
  check(`${fam}: T-UI-26: paused reads paused and holds the numbers`, (await state()) === 'paused' && (await tx()) === held && (await w.getByTestId('tr-total-tx').getAttribute('data-value')) === heldTotal);
  await w.getByTestId('tr-pause').click();
  await wait(1500);
  check(`${fam}: T-UI-26: control: resumed, the numbers move again`, (await state()) === 'running' && (await w.getByTestId('tr-total-tx').getAttribute('data-value')) !== heldTotal);
  // Sort on request: by TX, descending, then ascending, then back to the steady order.
  const column = async () => (await w.locator('[data-testid="tr-tx"]').allInnerTexts()).map((x) => Number(x.replace(/,/g, '')));
  const desc = (a) => a.every((x, i) => i === 0 || a[i - 1] >= x);
  await w.getByTestId('tr-sort-tx').click();
  const d = await column();
  check(`${fam}: T-UI-26: a press on TX sorts by it, largest first (${d.join(',')})`, desc(d) && new Set(d).size > 3 && (await w.locator('th[aria-sort="descending"]').count()) === 1);
  await w.getByTestId('tr-sort-tx').click();
  const a = await column();
  check(`${fam}: T-UI-26: and again smallest first`, a.every((x, i) => i === 0 || a[i - 1] <= x) && (await w.locator('th[aria-sort="ascending"]').count()) === 1);
  await w.getByTestId('tr-sort-tx').click();
  check(`${fam}: T-UI-26: and a third press goes back to the steady order`, (await w.locator('th[aria-sort="ascending"], th[aria-sort="descending"]').count()) === 0 && (await rowsText()).map((r) => r.split(':')[0]).join('|') === orders[0]);
  // Stop ends the run; the table stays, reading stopped.
  await w.getByTestId('action-stop').click();
  const ended = await page.waitForFunction((i) => document.querySelector(`[data-winid="${i}"] [data-testid="tr-state"]`)?.getAttribute('data-state') === 'stopped', id, { timeout: 8000 }).then(() => true, () => false);
  check(`${fam}: T-UI-26: Stop ends it, the table kept and the state reads stopped`, ended && (await w.locator('[data-testid="traffic-row"]').count()) === 7 && (await w.getByTestId('tr-pause').count()) === 0);
  await closeAll();

  // ------------------------------------------------------------------ the tcpdump window: one scroll area, its toolbar
  const cid = await open({ kind: 'capture', path: '/tool/capture', arg: JSON.stringify({ interface: 'any', filter: '' }) });
  const cw = win(cid);
  await visible(page, `[data-winid="${cid}"] [data-testid="capture-window"]`);
  await cw.getByTestId('cap-start').click();
  const got = await page.waitForFunction((i) => Number(document.querySelector(`[data-winid="${i}"] [data-testid="cap-linecount"]`)?.getAttribute('data-n')) > 40, cid, { timeout: 15000 }).then(() => true, () => false);
  const lines = Number(await cw.getByTestId('cap-linecount').getAttribute('data-n'));
  check(`${fam}: T-UI-26: the capture window counts its lines (${lines})`, got && (await cw.getByTestId('cap-linecount').innerText()).replace(/,/g, '').includes(String(lines)));
  const csc = await scrollers(cw);
  check(`${fam}: T-UI-26: the capture's output is the only thing that scrolls (${csc.join(',') || 'none'})`, csc.length === 1 && csc[0] === 'cap-out', csc.join(','));
  await page.evaluate((i) => {
    const r = document.querySelector(`[data-winid="${i}"] [data-testid="capture-window"]`);
    const d = document.createElement('div');
    d.id = 'g2b-box2';
    d.style.maxHeight = '20px';
    d.style.overflow = 'auto';
    const inner = document.createElement('div');
    inner.style.height = '200px';
    inner.textContent = 'x';
    d.appendChild(inner);
    r.appendChild(d);
  }, cid);
  check(`${fam}: T-UI-26: control: a second scroll area planted in the window is counted`, (await scrollers(cw)).length === 2);
  await page.evaluate(() => document.getElementById('g2b-box2')?.remove());
  const sw = await cw.evaluate((root) => [...root.querySelectorAll('*')].some((e) => /auto|scroll/.test(getComputedStyle(e).overflowX) && e.scrollWidth > e.clientWidth + 1 && !e.matches('[data-testid="cap-out"]')));
  check(`${fam}: T-UI-26: no other box in the window scrolls sideways`, !sw);
  await shot(page, `${fam}-uxg2b-capture`);
  await cw.getByTestId('cap-stop').click();
  await wait(500);
  await cw.getByTestId('cap-clear').click();
  await wait(300);
  check(`${fam}: T-UI-26: Clear empties the window (0 lines)`, (await cw.getByTestId('cap-linecount').getAttribute('data-n')) === '0' && (await cw.getByTestId('cap-line').count()) === 0);
  check(`${fam}: T-UI-26: control: before Clear there were lines`, lines > 40);
  await closeAll();
}

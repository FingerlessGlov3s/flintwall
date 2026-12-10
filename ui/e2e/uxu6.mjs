// T-UI-37, part of the browser tour (A-5200 to A-5206): an Ethernet port's Status tab is cards in
// plain words under the graph and rates, not one flat list of the kernel's field names:
//   - Link in one line with its state, the times as "ago" with the exact time on hover, the count of times it went down;
//   - Speeds and negotiation as chips, the one in use marked, the link partner said in words when it said nothing;
//   - Flow control without the raw badge, Driver with its firmware cleaned, Offloads collapsed with a count and a
//     search, the queues one row each with a total, the ring and channel sizes, the counters in units with a problem
//     shown only when it is not zero;
//   - the fields a tunnel or a VLAN has that match are drawn the same way, and the ones that do not stay in the list;
//   - every field the box reports stays one click away; the text fits at 420 and at 1300 wide, in both densities and
//     both themes, and the cards flow into two columns when wide and one when narrow.
// The tour's port (specialtour_b_test.go, ethernetFacts) carries four queues each way, 24 offloads, an empty link
// partner and a drop; the expected numbers below are worked out here from the same recipe, not read from the page.
// Each check reads the page and has a control that fails when what it looks for is not there.
//
//   FLINTWALL_UI_TOUR_ONLY=uxu6 runs only this part, for working on it; it never prints TOUR PASSED.
import { join } from 'node:path';
import { pickTheme } from './theme.mjs';
import { layoutFaults, textFaults } from './tui.mjs';

const OFFLOADS = 24;
const VLAN_OFFLOADS = ['rx-vlan-offload', 'tx-vlan-offload', 'rx-vlan-filter', 'tx-vlan-stag-hw-insert'];
// The four queues' packets, worked out from the recipe: queue q receives 815865 - 190000q and sends 400000 - 60000q.
const RX_PACKETS = [0, 1, 2, 3].map((q) => 815865 - q * 190000);
const TX_PACKETS = [0, 1, 2, 3].map((q) => 400000 - q * 60000);
const sum = (a) => a.reduce((x, y) => x + y, 0);
const group = (n) => n.toLocaleString('en-US');

export async function uxu6Step(t) {
  const { fam, page, check, visible, cfg, shot } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const wait = (ms) => page.waitForTimeout(ms);
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await pickTheme(page, 'Light');
  await page.getByTestId('density').getByText('Compact').click();
  await page.setViewportSize({ width: 1700, height: 1000 });
  await wait(300);

  const statusOf = async (path, row, w) => {
    const id = await open({ kind: 'object', path, row });
    await visible(page, `[data-winid="${id}"] .ant-tabs-tab`, 10000);
    await page.evaluate(([i, ww]) => window.__fw.wm.place(i, { x: 20, y: 20, w: ww, h: 940 }), [id, w]);
    const wnd = win(id);
    await wnd.locator('.ant-tabs-tab', { hasText: 'Status' }).click();
    await visible(page, `[data-winid="${id}"] [data-testid="live-rates"]`, 10000);
    await visible(page, `[data-winid="${id}"] [data-testid="if-link"]`, 10000);
    await wait(500);
    return { id, w: wnd };
  };
  const text = async (w, tid) => ((await w.getByTestId(tid).innerText()) ?? '').replace(/\s+/g, ' ').trim();

  // ------------------------------------------------------------------ the port, wide
  const { id: pid, w: eth } = await statusOf('/interface/ethernet', 'ether3', 1300);
  for (const c of ['if-link', 'if-speeds', 'if-flow', 'if-counters', 'if-driver', 'if-ring', 'if-offloads', 'if-queues'])
    check(`${fam}: T-UI-37: the port's Status tab has the ${c} card`, (await eth.getByTestId(c).count()) === 1);
  check(`${fam}: T-UI-37: control: a card the port does not have is not there`, (await eth.getByTestId('if-nonesuch').count()) === 0);
  check(`${fam}: T-UI-37: the rates and the graph are still on top of the cards`, await eth.evaluate((w) => {
    const g = w.querySelector('[data-testid="live-rates"]');
    const c = w.querySelector('[data-testid="if-status"]');
    return !!g && !!c && !!(g.compareDocumentPosition(c) & Node.DOCUMENT_POSITION_FOLLOWING) && !!g.querySelector('[data-testid="live-graph"]');
  }));

  // The old flat list of kernel names is what these checks look for. Planted, they find it; in the real window they do not.
  const RAW = /^(orig-mac-address|rx-queue-stats|tx-queue-stats|active-offloads|link-partner-advertising|driver-unreported|rx-flow-control|ring-current|last-link-up-time)$/;
  const rawNames = () => eth.locator('[data-testid="status-tab"] dt:visible').evaluateAll((es, re) => es.map((e) => e.textContent.trim()).filter((x) => new RegExp(re).test(x)), RAW.source);
  check(`${fam}: T-UI-37: no raw kernel field name is listed in view (${(await rawNames()).join(',')})`, (await rawNames()).length === 0);
  await eth.locator('[data-testid="status-tab"]').evaluate((e) => {
    const d = document.createElement('dl');
    d.className = 'fw-dl';
    d.id = 'planted-flat';
    d.innerHTML = ['orig-mac-address', 'rx-queue-stats', 'active-offloads', 'ring-current'].map((n) => `<div class="fw-dl-row"><dt>${n}</dt><dd>x</dd></div>`).join('');
    e.appendChild(d);
  });
  check(`${fam}: T-UI-37: control: the old flat list, planted, is found by the same measure (${(await rawNames()).length} names)`, (await rawNames()).length === 4);
  await eth.locator('#planted-flat').evaluate((e) => e.remove());

  // Link.
  const sum1 = await text(eth, 'if-link-summary');
  check(`${fam}: T-UI-37: the link is one line in words (${sum1})`, sum1 === 'Up, 1 Gb/s, full duplex, auto-negotiated', sum1);
  check(`${fam}: T-UI-37: its state chip carries the ok tone and the word Up`, (await eth.getByTestId('if-link-summary').getAttribute('data-tone')) === 'ok');
  const link = await text(eth, 'if-link');
  check(`${fam}: T-UI-37: the link card says the MAC address and 3 link-downs (${link.slice(0, 160)})`, /02:00:5e:00:53:03/.test(link) && /Times the link went down 3\b/.test(link), link);
  const whens = await eth.getByTestId('if-link').getByTestId('when').evaluateAll((es) => es.map((e) => ({ t: e.textContent.trim(), title: e.getAttribute('title') ?? '', dt: e.getAttribute('datetime') })));
  check(`${fam}: T-UI-37: the last up and down are "ago" with the exact time on hover (${JSON.stringify(whens.map((x) => x.t))})`, whens.length === 2 && whens.every((x) => /^1d2h ago$/.test(x.t) && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(x.title)), JSON.stringify(whens));
  check(`${fam}: T-UI-37: control: the times are not the raw stamps`, whens.every((x) => x.t !== x.dt && !/T\d\d:/.test(x.t)));

  // Speeds.
  const mode = (id, m) => eth.getByTestId(id).locator(`[data-mode="${m}"]`);
  const supp = await eth.getByTestId('if-supported').getByTestId('if-mode').allTextContents();
  check(`${fam}: T-UI-37: the supported speeds are chips in words, not one comma string (${supp.length})`, supp.length === 6 && /^10 Mb\/s half$/.test(supp[0].trim()), JSON.stringify(supp));
  const useS = await eth.getByTestId('if-supported').locator('[data-use="1"]').evaluateAll((es) => es.map((e) => e.getAttribute('data-mode')));
  const useA = await eth.getByTestId('if-advertised').locator('[data-use="1"]').evaluateAll((es) => es.map((e) => e.getAttribute('data-mode')));
  check(`${fam}: T-UI-37: the one in use (1 Gb/s, full) is marked in the supported and the offered, and only it`, JSON.stringify(useS) === '["1G-baseT-full"]' && JSON.stringify(useA) === '["1G-baseT-full"]', JSON.stringify([useS, useA]));
  check(`${fam}: T-UI-37: control: 1 Gb/s half, which the port supports and is not in use, is not marked`, (await mode('if-supported', '1G-baseT-half').getAttribute('data-use')) === null);
  check(`${fam}: T-UI-37: the mark is words as well as a colour (${(await mode('if-supported', '1G-baseT-full').innerText()).replace(/\s+/g, ' ')})`, /in use/.test(await mode('if-supported', '1G-baseT-full').innerText()));
  check(`${fam}: T-UI-37: a link partner that said nothing is said in words, and has no chips`, (await text(eth, 'if-partner-none')) === 'Link partner: not reported' && (await eth.getByTestId('if-partner').count()) === 0);
  const speeds = await text(eth, 'if-speeds');
  check(`${fam}: T-UI-37: FEC and MDI-X with nothing to say are left out, not shown as Not set`, !/Not set|Error correction|Crossover/.test(speeds), speeds);
  check(`${fam}: T-UI-37: auto-negotiation and EEE are small labelled values`, /Auto-negotiation On/.test(speeds) && /Energy-efficient Ethernet Not in use/.test(speeds), speeds);

  // Flow control.
  const flow = await text(eth, 'if-flow');
  check(`${fam}: T-UI-37: flow control reads On and Off in words, with no raw "configured driver" (${flow})`, /Pause frames received On/.test(flow) && /Pause frames sent Off/.test(flow) && !/configured driver/.test(flow), flow);
  const drv = eth.getByTestId('if-flow').getByTestId('if-flow-driver').first();
  check(`${fam}: T-UI-37: the driver's choice is a plain note whose hover says it is not configured here`, (await drv.innerText()).trim() === 'set by the driver' && (await drv.getAttribute('title')) === 'Set by the driver; not configured here.');

  // Driver.
  const driver = await text(eth, 'if-driver');
  check(`${fam}: T-UI-37: the driver card names the driver, version and bus, and the firmware without the stray space (${driver.slice(0, 120)})`, /Driver igb/.test(driver) && /6\.18\.66-0-lts/.test(driver) && /Firmware version 0\.6-1/.test(driver) && /0000:03:00\.0/.test(driver) && !/0\. 6-1/.test(driver), driver);
  check(`${fam}: T-UI-37: the driver's own switches are chips (2)`, (await eth.getByTestId('if-flags').locator('li').count()) === 2 && /disable-fw-lldp on/.test(await text(eth, 'if-flags')));
  check(`${fam}: T-UI-37: nothing the driver cannot report or refused, so neither list is there`, (await eth.getByTestId('if-unreported').count()) === 0 && (await eth.getByTestId('if-refuses').count()) === 0);

  // Ring and channels.
  const ring = await text(eth, 'if-ring');
  check(`${fam}: T-UI-37: the ring and channel sizes read against their most (${ring})`, /Receive ring 256 of 4,096 at most/.test(ring) && /Send ring 256 of 4,096 at most/.test(ring) && /Channels 2 of 2 at most/.test(ring), ring);

  // Offloads: a count, closed, searchable.
  check(`${fam}: T-UI-37: the offloads card says "${OFFLOADS} active" and starts collapsed`, (await text(eth, 'if-offloads-count')) === `${OFFLOADS} active` && (await eth.getByTestId('if-offloads-details').getAttribute('open')) === null && !(await eth.getByTestId('if-offload').first().isVisible()));
  await eth.getByTestId('if-offloads-details').locator('summary').click();
  check(`${fam}: T-UI-37: opened, every one of the ${OFFLOADS} is a chip`, (await eth.getByTestId('if-offload').count()) === OFFLOADS);
  await eth.getByTestId('if-offload-search').fill('VLAN');
  const found = await eth.getByTestId('if-offload').allTextContents();
  check(`${fam}: T-UI-37: searching "VLAN" leaves the ${VLAN_OFFLOADS.length} that have it (${found.join(',')})`, JSON.stringify(found.map((x) => x.trim()).sort()) === JSON.stringify([...VLAN_OFFLOADS].sort()), found.join(','));
  await eth.getByTestId('if-offload-search').fill('nonesuch');
  check(`${fam}: T-UI-37: control: a search nothing matches says so and lists none`, (await eth.getByTestId('if-offload').count()) === 0 && (await eth.getByTestId('if-offload-none').count()) === 1);
  await eth.getByTestId('if-offload-search').fill('');
  await shot(page, `${fam}-uxu6-offloads-open`);
  await eth.getByTestId('if-offloads-details').locator('summary').click();

  // Queues.
  const rxRows = await eth.getByTestId('if-queues-rx').getByTestId('if-queue').evaluateAll((es) => es.map((e) => [...e.children].map((c) => c.textContent.trim())));
  check(`${fam}: T-UI-37: a row for each of the 4 receive queues, with its packets in groups (${JSON.stringify(rxRows[0])})`, rxRows.length === 4 && rxRows.every((r, q) => r[0] === String(q) && r[1] === group(RX_PACKETS[q])), JSON.stringify(rxRows));
  check(`${fam}: T-UI-37: the bytes are in units, not a raw number (${rxRows[0]?.[2]})`, /^1\.08 GiB$/.test(rxRows[0]?.[2] ?? ''), JSON.stringify(rxRows[0]));
  check(`${fam}: T-UI-37: queue 2's 3 drops are a warning, the others a plain 0`, rxRows[2][3] === '3' && rxRows[0][3] === '0' && (await eth.getByTestId('if-queues-rx').locator('[data-testid="if-queue"][data-queue="2"] [data-tone="warning"]').count()) === 1 && (await eth.getByTestId('if-queues-rx').locator('[data-testid="if-queue"][data-queue="0"] [data-tone="warning"]').count()) === 0);
  const rxTotal = await eth.getByTestId('if-queues-rx').getByTestId('if-queue-total').evaluate((e) => [...e.children].map((c) => c.textContent.trim()));
  check(`${fam}: T-UI-37: the receive total is the sum of the rows (${rxTotal[1]})`, rxTotal[1] === group(sum(RX_PACKETS)), JSON.stringify(rxTotal));
  const txRows = await eth.getByTestId('if-queues-tx').getByTestId('if-queue').evaluateAll((es) => es.map((e) => [...e.children].map((c) => c.textContent.trim())));
  check(`${fam}: T-UI-37: the 4 send queues likewise, with queue 1's restart in the errors column`, txRows.length === 4 && txRows.every((r, q) => r[1] === group(TX_PACKETS[q])) && txRows[1].at(-1) === '1', JSON.stringify(txRows));
  const wholeText = await text(eth, 'if-queues');
  check(`${fam}: T-UI-37: no queue counter is left as the driver's raw one-line string`, !/rx_queue_0_packets=|tx_queue_0_bytes=/.test(wholeText) && !/, rx_queue_/.test(wholeText));

  // Counters.
  const cnt = await text(eth, 'if-counters');
  check(`${fam}: T-UI-37: the counters are in units and groups (${cnt})`, /Bytes 2\.24 GiB 488 MiB/.test(cnt) && /Packets 1,760,626 902,114/.test(cnt), cnt);
  const probs = await eth.getByTestId('if-problem').evaluateAll((es) => es.map((e) => `${e.getAttribute('data-name')}:${e.querySelector('[data-tone]')?.getAttribute('data-tone')}`));
  check(`${fam}: T-UI-37: only the one non-zero problem is listed, in a warning (${probs.join(',')})`, JSON.stringify(probs) === '["tx-drop:warning"]' && /Packets to send dropped 4/.test(cnt), JSON.stringify(probs));
  check(`${fam}: T-UI-37: control: the folded "No errors or drops" line of the counters is not shown while one is not zero`, (await eth.getByTestId('if-no-problems').count()) === 0);

  // Every field stays one click away.
  await eth.getByTestId('status-all').locator('summary').click();
  const flat = await eth.getByTestId('status-all').locator('dt').allTextContents();
  check(`${fam}: T-UI-37: every field the box reports is still listed under the cards (${flat.length} names, with rx-queue-stats and driver-unreported)`, flat.length >= 30 && flat.includes('rx-queue-stats') && flat.includes('driver-unreported') && flat.includes('orig-mac-address'), flat.join(','));
  await eth.getByTestId('status-all').locator('summary').click();

  // ------------------------------------------------------------------ the cards flow: two columns wide, one narrow
  const cols = () => eth.getByTestId('if-status').evaluate((e) => new Set([...e.children].filter((c) => c.checkVisibility()).map((c) => Math.round(c.getBoundingClientRect().left))).size);
  check(`${fam}: T-UI-37: at 1300 wide the cards are in more than one column (${await cols()})`, (await cols()) >= 2);
  await shot(page, `${fam}-uxu6-wide-light`);
  await eth.getByTestId('if-queues').scrollIntoViewIfNeeded();
  await shot(page, `${fam}-uxu6-wide-queues`);
  await eth.getByTestId('if-status').evaluate((e) => e.closest('.fw-win-body, .ant-tabs-content-holder')?.scrollTo(0, 0));
  await page.evaluate(([i]) => window.__fw.wm.place(i, { x: 20, y: 20, w: 420, h: 940 }), [pid]);
  await wait(500);
  check(`${fam}: T-UI-37: control: at 420 wide the cards are one column (${await cols()})`, (await cols()) === 1);
  await shot(page, `${fam}-uxu6-narrow-light`);
  await eth.getByTestId('if-queues').scrollIntoViewIfNeeded();
  await shot(page, `${fam}-uxu6-narrow-queues`);

  // ------------------------------------------------------------------ what a tunnel and a VLAN get
  await closeAll();
  const { w: wg } = await statusOf('/interface/wireguard', 'wg0', 900);
  check(`${fam}: T-UI-37: a tunnel has the link and counters cards and none of the port's`, (await wg.getByTestId('if-link').count()) === 1 && (await wg.getByTestId('if-counters').count()) === 1 && (await wg.getByTestId('if-speeds').count()) + (await wg.getByTestId('if-driver').count()) + (await wg.getByTestId('if-queues').count()) === 0);
  const wdt = await wg.locator('[data-testid="status-tab"] dt').allTextContents();
  check(`${fam}: T-UI-37: its own fields stay in the list under their names (the peer count is the Peers tab's, A-5233), and the ones the cards show are not repeated (${wdt.join(',')})`, ['public-key', 'listen-port', 'fwmark'].every((n) => wdt.includes(n)) && !wdt.includes('peer-count') && !wdt.includes('rx-byte') && !wdt.includes('link-downs'), wdt.join(','));
  check(`${fam}: T-UI-37: its zero errors and drops read "No errors or drops" in the counters`, (await wg.getByTestId('if-no-problems').count()) === 1);
  await closeAll();
  const { w: vl } = await statusOf('/interface/vlan', 'vlan60', 900);
  check(`${fam}: T-UI-37: a VLAN's window has the same link and counters cards`, (await vl.getByTestId('if-link').count()) === 1 && (await vl.getByTestId('if-counters').count()) === 1);
  await closeAll();

  // ------------------------------------------------------------------ text fits, both widths, densities, themes
  for (const theme of ['Light', 'Dark'])
    for (const density of ['Compact', 'Comfortable'])
      for (const width of [420, 1300]) {
        await pickTheme(page, theme);
        await page.getByTestId('density').getByText(density).click();
        await wait(250);
        await closeAll();
        const { id, w } = await statusOf('/interface/ethernet', 'ether3', width);
        await w.getByTestId('if-offloads-details').locator('summary').click();
        await wait(300);
        const sel = `[data-testid="window"][data-winid="${id}"]`;
        const f = await layoutFaults(page, sel);
        const tf = await textFaults(page, sel);
        const side = await w.evaluate((root) => {
          const r = root.getBoundingClientRect();
          const out = [];
          for (const e of root.querySelectorAll('.fw-win-body, .ant-tabs-body-holder, .ant-tabs-content-holder, .fw-data-table, .fw-card-body, .fw-ifs-chips')) {
            if (!e.checkVisibility()) continue;
            if (e.scrollWidth > e.clientWidth + 1) out.push(`${String(e.className).split(' ')[0]} ${e.scrollWidth}/${e.clientWidth}`);
          }
          for (const e of root.querySelectorAll('[data-testid^="if-"]')) {
            if (!e.checkVisibility()) continue;
            const b = e.getBoundingClientRect();
            if (b.right > r.right + 1) out.push(`${e.getAttribute('data-testid')} right ${Math.round(b.right)} > ${Math.round(r.right)}`);
          }
          return out;
        });
        const tag = `T-UI-37 ${theme.toLowerCase()} ${density.toLowerCase()} ${width}`;
        check(`${fam}: ${tag}: no clipped text and no control over another`, f.clipped.length === 0 && f.overlap.length === 0 && f.labels.length === 0, [...f.clipped, ...f.overlap, ...f.labels].slice(0, 4).join(' | '));
        check(`${fam}: ${tag}: no text over other text and no pane scrolling sideways`, tf.over.length === 0 && tf.wide.length === 0, [...tf.over, ...tf.wide].slice(0, 4).join(' | '));
        check(`${fam}: ${tag}: no card, table or chip list wider than its window (${side.slice(0, 3).join(' | ')})`, side.length === 0, side.slice(0, 5).join(' | '));
        if (fam === 'IPv4') await page.screenshot({ path: join(cfg.out, `uxu6-${theme.toLowerCase()}-${density.toLowerCase()}-${width}.png`) });
      }
  // Planted: a chip row too wide for the window is found by the same measure (the control that the measure can fail).
  await closeAll();
  const { w: pw } = await statusOf('/interface/ethernet', 'ether3', 420);
  await pw.getByTestId('if-link').evaluate((e) => {
    const d = document.createElement('div');
    d.className = 'fw-card-body';
    d.id = 'planted-wide';
    d.innerHTML = '<div class="fw-data-table"><table><tr><td>' + 'x'.repeat(200) + '</td></tr></table></div>';
    d.querySelector('td').style.whiteSpace = 'nowrap';
    e.appendChild(d);
  });
  const planted = await pw.evaluate((root) => [...root.querySelectorAll('.fw-data-table')].filter((e) => e.checkVisibility() && e.scrollWidth > e.clientWidth + 1).length);
  check(`${fam}: T-UI-37: control: a table wider than the window, planted, is found by the sideways measure (${planted})`, planted >= 1);
  await closeAll();

  await pickTheme(page, 'Light');
  await page.getByTestId('density').getByText('Compact').click();
  await page.evaluate(() => window.__fw.push.off(false));
  await wait(2500);
}

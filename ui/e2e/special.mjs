// Holds T-UI-13 against a stand-in of /tool/capture (12-testing.md, Web UI).
// M8 step 4b's part of the browser tour (T-UI-TOUR): the terminal, tcpdump, the traffic graphs, the dashboard and
// the network map, on each family, against the tour box's stand-in (internal/web/specialtour_test.go). Expected
// values come from the stand-in's fixed lines and rows and from the spec, not from the interface's code.

const LINES = [
  '12:01:03.114201 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [S], seq 1000, win 64240, options [mss 1460,sackOK,TS val 1 ecr 0,nop,wscale 7], length 0',
  '12:01:03.126009 IP 198.51.100.20.443 > 192.0.2.10.51515: Flags [S.], seq 9000, ack 1001, win 65160, length 0',
  '12:01:03.126100 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [.], ack 1, win 502, length 0',
  '12:01:03.130000 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [P.], seq 1:518, ack 1, win 502, length 517',
  '12:01:03.540000 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [P.], seq 1:518, ack 1, win 502, length 517',
  '12:01:04.402000 IP 198.51.100.20.443 > 192.0.2.10.51515: Flags [R.], seq 1, ack 518, win 0, length 0',
  '12:01:05.000000 IP 192.0.2.1 > 192.0.2.10: ICMP 198.51.100.20 udp port 33434 unreachable, length 36',
  '12:01:05.100000 IP6 2001:db8::1 > 2001:db8::10: ICMP6, packet too big, mtu 1280, length 1240',
  '12:01:06.000000 IP6 2001:db8::10.40001 > 2001:db8:1234:5678:9abc:def0:1234:5678.443: Flags [S], seq 77, win 64800, length 0',
  '12:01:07.000000 IP6 2001:db8::10.40001 > 2001:db8:1234:5678:9abc:def0:1234:5678.443: Flags [S], seq 77, win 64800, length 0',
  '12:01:07.500000 IP6 2001:db8:1234:5678:9abc:def0:1234:5678.443 > 2001:db8::10.40001: Flags [F.], seq 1, ack 1, win 509, length 0',
  'skipped 5 lines',
];
// What each of those lines is marked, by the spec's rules: line 4 repeats line 3's segment and line 9 line 8's SYN.
const MARKS = ['syn', 'synack', '', '', 'retrans', 'rst', 'icmperr', 'icmperr', 'syn', 'retrans', 'fin', 'skipped'];

export async function specialStep(t) {
  const { fam, page, check, used, visible, winOf, shot } = t;
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  // The windows the tour had open come back at the end, as the steps after this one use them.
  const before = await page.evaluate(() => window.__fw.wm.saved());
  await closeAll();

  // --- Terminal ---
  await page.getByTestId('menu-terminal').click();
  const term = page.locator('[data-testid="terminal-window"]').last();
  check(`${fam}: the Terminal opens from the menu and connects`, await visible(page, '[data-testid="terminal-window"][data-state="open"]'));
  const screen = () => term.locator('.xterm-rows').innerText().catch(() => '');
  const waitScreen = (s, timeout = 8000) => page.waitForFunction((x) => [...document.querySelectorAll('[data-testid="terminal-window"] .xterm-rows')].some((e) => e.textContent.includes(x)), s, { timeout }).then(() => true, () => false);
  check(`${fam}: the CLI's output is drawn by xterm.js`, await waitScreen('[tour] >'), (await screen()).slice(0, 200));
  check(`${fam}: it was asked for as xterm-256color`, (await screen()).includes('term=xterm-256color'));
  // Colour under the policy: a 24-bit colour is set through the shim's CSSOM, a 256-colour through the theme's rules.
  const colours = await term.evaluate((el) => {
    const spans = [...el.querySelectorAll('.xterm-rows span')];
    const of = (txt) => spans.find((s) => s.textContent === txt);
    return { tc: of('truecolour') ? getComputedStyle(of('truecolour')).color : '', green: of('green') ? getComputedStyle(of('green')).color : '', plain: getComputedStyle(el.querySelector('.xterm-rows')).color };
  });
  check(`${fam}: a 24-bit colour from the CLI is drawn (its style set as CSSOM)`, colours.tc === 'rgb(255, 0, 0)', JSON.stringify(colours));
  check(`${fam}: a 256-colour is drawn by the terminal's own rules (its style element taken in as a stylesheet)`, colours.green === 'rgb(0, 175, 0)' && colours.green !== colours.plain, JSON.stringify(colours));
  let popups = 0;
  page.on('popup', () => popups++);
  await term.locator('.xterm-rows span', { hasText: 'a link' }).first().click({ modifiers: ['Control'] }).catch(() => {});
  await term.locator('.xterm-rows span', { hasText: 'a link' }).first().click().catch(() => {});
  await page.waitForTimeout(300);
  check(`${fam}: a link the CLI printed is not followed`, popups === 0);
  check(`${fam}: and the window's title is not the CLI's`, (await winOf(term).getByTestId('win-title').innerText()).trim() === 'Terminal');
  await term.getByTestId('term-box').click();
  await page.keyboard.type(fam === 'IPv6' ? 'show 2001:db8::1' : 'show 192.0.2.1');
  await page.keyboard.press('Enter');
  check(`${fam}: what is typed reaches the CLI and its answer comes back`, await waitScreen(`you typed: show ${fam === 'IPv6' ? '2001:db8::1' : '192.0.2.1'}`));
  // Ctrl-K is the CLI's, not the webtop's, while the terminal has focus.
  await page.keyboard.press('Control+K');
  check(`${fam}: Ctrl-K stays in the terminal`, await page.evaluate(() => !!document.activeElement?.closest('.xterm')));
  await page.keyboard.press('Control+U');
  // Resize: a maximised window is a wider terminal, which the CLI is told.
  await winOf(term).getByTestId('win-max').click();
  await page.waitForTimeout(600);
  await term.getByTestId('term-box').click();
  // The resize reaches the CLI as a message after the window is drawn: asked again until the answer is the new size
  // or four times, each answer read as an answer and not the typed command (M8-5-TERMRESIZE).
  let size = null;
  for (let i = 0; i < 4; i++) {
    const before = ((await screen()).match(/size \d+x\d+/g) ?? []).length;
    await page.keyboard.type('size');
    await page.keyboard.press('Enter');
    await page.waitForFunction((n) => ([...document.querySelectorAll('[data-testid="terminal-window"] .xterm-rows')].map((e) => e.textContent).join(' ').match(/size \d+x\d+/g) ?? []).length > n, before, { timeout: 8000 }).catch(() => {});
    const all = [...(await screen()).matchAll(/size (\d+)x(\d+)/g)];
    size = all.length ? all[all.length - 1] : null;
    if (size && Number(size[2]) > 150) break;
    await page.waitForTimeout(500);
  }
  check(`${fam}: a resize reaches the CLI`, !!size && Number(size[2]) > 150 && Number(size[1]) > 30, size?.[0] ?? (await screen()).slice(-200));
  await page.waitForTimeout(2200);
  await page.keyboard.type('pongs');
  await page.keyboard.press('Enter');
  // Waits for the answer's digits: the typed command's own row also reads "pongs " once the empty cells after it count
  // (Firefox draws it first).
  await page.waitForFunction(() => [...document.querySelectorAll('[data-testid="terminal-window"] .xterm-rows')].some((e) => /pongs \d+/.test(e.textContent)), null, { timeout: 8000 }).catch(() => {});
  const pongs = /pongs (\d+)/.exec(await screen());
  check(`${fam}: the page answers the core's pings`, !!pongs && Number(pongs[1]) >= 2, pongs?.[0] ?? '');
  // Paste: two lines are asked about, and not sent unless agreed; one line goes straight in (the control).
  const paste = (text) =>
    page.evaluate((x) => {
      const ta = document.querySelector('[data-testid="terminal-window"] .xterm-helper-textarea');
      const dt = new DataTransfer();
      dt.setData('text/plain', x);
      ta.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
    }, text);
  // A paste is a synthetic clipboard event, which only Chromium hands to xterm.js's paste handler with its data;
  // in Playwright's Firefox and WebKit the paste part is said as not run (the browser matrix records it).
  if (process.env.FLINTWALL_UI_BROWSER && process.env.FLINTWALL_UI_BROWSER !== 'chromium') {
    console.log(`SKIP ${fam}: the terminal's paste checks need a synthetic paste this engine does not deliver`);
  } else {
  // The program asked for bracketed paste (the stand-in does, as the CLI does) and holds a pasted block until Enter,
  // so the window does not ask (A-4429); Enter then runs both lines in order.
  await paste('held-one\nheld-two\n');
  check(`${fam}: bracketed paste on: a paste of two lines is not asked about`, !(await visible(page, '[data-testid="term-paste-ask"]', 1200)));
  check(`${fam}: the program holds it, shown and not run`, (await waitScreen('held: held-two')) && !(await screen()).includes('you typed: held-one'));
  await page.keyboard.press('Enter');
  check(`${fam}: Enter runs the held lines in order`, await waitScreen('you typed: held-two') && (await screen()).indexOf('you typed: held-one') < (await screen()).indexOf('you typed: held-two'));
  // The program turns bracketed paste off (a root shell without it): the window asks, as each line would run.
  await page.keyboard.type('nobp');
  await page.keyboard.press('Enter');
  await waitScreen('bracketed paste off');
  await paste('first-of-two\nsecond-of-two\n');
  check(`${fam}: bracketed paste off: a paste of two lines is asked about first`, await visible(page, '[data-testid="term-paste-ask"]', 3000));
  used('Modal');
  await page.locator('.ant-modal:visible .ant-modal-close').first().click();
  await page.waitForTimeout(400);
  check(`${fam}: and nothing of it reaches the CLI when not agreed`, !(await screen()).includes('first-of-two'));
  await paste('solo-line\n');
  check(`${fam}: one line is pasted straight in (the control)`, await waitScreen('you typed: solo-line'));
  }
  // Minimised, the CLI goes on: restored, it answers.
  const termId = await winOf(term).getAttribute('data-winid');
  await winOf(term).getByTestId('win-min').click();
  await page.waitForTimeout(400);
  await page.locator(`[data-testid="task"][data-winid="${termId}"]`).click();
  await page.locator('[data-testid="terminal-window"]').last().getByTestId('term-box').click();
  await page.keyboard.type('after-minimise');
  await page.keyboard.press('Enter');
  check(`${fam}: a minimised terminal keeps its CLI`, await waitScreen('you typed: after-minimise'));
  await shot(page, `${fam}-terminal`);
  await page.keyboard.type('exit');
  await page.keyboard.press('Enter');
  check(`${fam}: exit ends the CLI, and the window says how`, await visible(page, '[data-testid="terminal-window"][data-state="exited"]', 5000) && (await page.getByTestId('term-state').last().innerText()).includes('exit code 0'));
  await closeAll();

  // --- tcpdump ---
  await page.getByTestId('menu-capture').click();
  const cap = page.locator('[data-testid="capture-window"]').last();
  check(`${fam}: the tcpdump window opens from the menu`, await visible(page, '[data-testid="capture-window"]'));
  const filter = cap.getByTestId('cap-filter');
  await filter.fill('bogus and');
  await cap.getByTestId('cap-start').click();
  check(`${fam}: a filter tcpdump refuses is said at the filter, its code once, before anything runs`, await visible(page, '[data-testid="cap-filter-error"]', 5000) && (await cap.getByTestId('cap-filter-error').innerText()).split('E-CAPTURE-1').length === 2, await cap.getByTestId('cap-filter-error').innerText());
  used('Alert');
  await filter.fill(fam === 'IPv6' ? 'host 2001:db8::10' : 'host 192.0.2.10');
  await cap.getByTestId('cap-e').click();
  await cap.getByTestId('cap-nn').click();
  await cap.getByTestId('cap-nn').click();
  used('Checkbox');
  await cap.getByTestId('cap-v').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: /^-vv$/ }).click();
  used('InputNumber', 'Select');
  check(`${fam}: the line of what runs shows tcpdump's own flags`, (await cap.getByTestId('cap-command').innerText()).startsWith('tcpdump -nn -e -vv -i any'), await cap.getByTestId('cap-command').innerText());
  await cap.getByTestId('cap-start').click();
  const nLines = () => cap.getByTestId('cap-out').getAttribute('data-lines').then(Number);
  await page.waitForFunction(() => Number(document.querySelector('[data-testid="cap-out"]')?.getAttribute('data-lines') ?? 0) >= 40, null, { timeout: 10000 }).catch(() => {});
  check(`${fam}: tcpdump's lines stream into the window`, (await nLines()) >= 40, String(await nLines()));
  check(`${fam}: the box's skipped lines are said`, (await cap.getByTestId('cap-skipped').innerText().catch(() => '')).includes('skipped 5 lines'));
  // Scrolling back pauses the view, with a count, and not the capture.
  await cap.getByTestId('cap-out').evaluate((e) => (e.scrollTop = 0));
  await page.waitForTimeout(1200);
  const paused = await cap.getByTestId('cap-paused').innerText().catch(() => '');
  const pn = Number(/(\d+) new/.exec(paused)?.[1] ?? 0);
  check(`${fam}: scrolling back pauses the view and counts what came since`, pn > 5, paused);
  const topText = await cap.locator('[data-testid="cap-line"]').first().innerText();
  check(`${fam}: and the view holds still while paused`, topText === LINES[0], topText);
  // The text is exact, and the marks are the spec's.
  const shown = await cap.locator('[data-testid="cap-line"]').evaluateAll((els) => els.slice(0, 12).map((e) => ({ text: e.textContent, marks: [...new Set([...e.querySelectorAll('[data-mark]')].map((m) => m.getAttribute('data-mark')))] })));
  check(`${fam}: each line is tcpdump's own text, unchanged`, shown.every((s, i) => s.text === LINES[i]), shown.map((s, i) => (s.text === LINES[i] ? '' : `#${i}: ${s.text}`)).join(' '));
  const marks = shown.map((s) => (s.marks.includes('retrans') ? 'retrans' : s.marks[0] ?? ''));
  check(`${fam}: SYN, SYN-ACK, reset, FIN, ICMP errors of both families and retransmits are picked out, and nothing else`, JSON.stringify(marks) === JSON.stringify(MARKS), JSON.stringify(marks));
  const synMark = await cap.locator('[data-testid="cap-line"]').first().locator('[data-mark="syn"]').evaluate((e) => ({ text: e.textContent, colour: getComputedStyle(e).color, base: getComputedStyle(e.parentElement).color }));
  check(`${fam}: a mark is colour on the same text`, synMark.text === 'Flags [S]' && synMark.colour !== synMark.base, JSON.stringify(synMark));
  await cap.getByTestId('cap-colour').click();
  used('Switch');
  await page.waitForTimeout(200);
  const plain = await cap.locator('[data-testid="cap-line"]').evaluateAll((els) => ({ marks: els.reduce((n, e) => n + e.querySelectorAll('[data-mark]').length, 0), first: els[0]?.textContent }));
  check(`${fam}: colour off leaves no mark and the same text (the control)`, plain.marks === 0 && plain.first === LINES[0], JSON.stringify(plain));
  await cap.getByTestId('cap-colour').click();
  await cap.getByTestId('cap-paused').click();
  await page.waitForTimeout(600);
  check(`${fam}: following again goes back to the end`, (await cap.getByTestId('cap-paused').count()) === 0);
  await cap.getByTestId('cap-stop').click();
  check(`${fam}: Stop ends this window's run, and the pcap is kept`, await visible(page, '[data-testid="capture-window"][data-state="ended"]', 5000) && (await cap.getByTestId('cap-summary').innerText()).includes('-web'));
  await cap.getByTestId('cap-pcap').click();
  check(`${fam}: the pcap is offered for download`, await visible(page, '[data-testid="cap-pcap-link"]', 5000));
  const pcap = await cap.getByTestId('cap-pcap-link').evaluate(async (a) => {
    const r = await fetch(a.getAttribute('href'));
    const b = new Uint8Array(await r.arrayBuffer());
    return { status: r.status, len: b.length, magic: [...b.slice(0, 4)].map((x) => x.toString(16).padStart(2, '0')).join(''), href: a.getAttribute('href') };
  });
  check(`${fam}: and it is the pcap, through the download route`, pcap.status === 200 && pcap.len === 44 && pcap.magic === 'd4c3b2a1' && pcap.href.startsWith('/rest/download/'), JSON.stringify(pcap));
  await shot(page, `${fam}-tcpdump`);
  await closeAll();

  // Capture from anywhere: a connection's right-click menu fills the window in, both hosts and ports.
  await page.getByTestId('menu-firewall').click();
  const fw = page.locator('[data-testid="firewall-window"]').last();
  await fw.getByTestId('fw-tab-conn').click();
  const key = fam === 'IPv6' ? 'conn:7002' : 'conn:7001';
  await page.waitForFunction((k) => document.querySelector(`[data-testid="ev-row"][data-key="${k}"]`), key, { timeout: 8000 }).catch(() => {});
  await fw.locator(`[data-testid="ev-row"][data-key="${key}"] [data-column="src"]`).first().click({ button: 'right' });
  await page.locator('[data-testid="context-menu"] [data-key="capture"]').click();
  const cap2 = page.locator('[data-testid="capture-window"]').last();
  const want = fam === 'IPv6' ? 'tcp and host 2001:db8:5::7 and host 2001:db8:ffff::1 and port 50000 and port 443' : 'tcp and host 192.0.2.10 and host 198.51.100.20 and port 51600 and port 443';
  check(`${fam}: Capture on a connection fills in its filter and interface, not run`, await visible(page, '[data-testid="capture-window"]', 5000) && (await cap2.getByTestId('cap-filter').inputValue()) === want && (await cap2.getAttribute('data-state')) === 'idle', await cap2.getByTestId('cap-filter').inputValue().catch(() => ''));
  check(`${fam}: on the interface it came in by`, (await winOf(cap2).getByTestId('win-title').innerText()).trim() === `tcpdump: ${fam === 'IPv6' ? 'ether2' : 'ether1'}`, await winOf(cap2).getByTestId('win-title').innerText());
  await closeAll();

  // --- Interfaces: rates and the small graph per row, the live view, the Traffic tab and the history ---
  await page.evaluate(() => window.__fw.wm.open({ kind: 'list', path: '/interface/ethernet' }));
  const eth = page.locator('[data-testid="list-window"][data-path="/interface/ethernet"]');
  await page.waitForFunction(() => Number(document.querySelector('[data-path="/interface/ethernet"] [data-row="ether3"] [data-testid="row-graph"]')?.getAttribute('data-points') ?? 0) >= 100, null, { timeout: 10000 }).catch(() => {});
  const rowG = await eth.locator('[data-row="ether3"] [data-testid="row-graph"]').getAttribute('data-points').catch(() => '0');
  check(`${fam}: a list of interfaces shows the rates and a small graph per row, drawn to a canvas`, Number(rowG) === 300 && (await eth.locator('.fw-grid-head [data-column="status:rx-rate"]').count()) === 1, rowG ?? '');
  await eth.locator('[data-row="ether3"]').dblclick();
  const obj = page.locator('[data-testid="object-window"][data-path="/interface/ethernet"]').last();
  await obj.locator('.ant-tabs-tab', { hasText: 'Status' }).click();
  check(`${fam}: the Status tab opens with the live view`, await visible(page, '[data-testid="live-rates"]', 8000) && /bit\/s/.test(await obj.getByTestId('live-rx-rate').innerText()));
  check(`${fam}: its graph already holds 5 minutes`, (await obj.getByTestId('live-graph').getAttribute('data-points')) === '300');
  check(`${fam}: drops now are a warning`, (await obj.getByTestId('live-errors').count()) === 1);
  // The ranged graph is the Traffic graph window's now (T-UI-31): the Traffic tab is gone, and Status holds the 5 minutes.
  check(`${fam}: the interface window has no Traffic tab, its graph is in Status`, (await obj.locator('.ant-tabs-tab', { hasText: 'Traffic' }).count()) === 0);
  await obj.getByTestId('object-traffic').click();
  const tw = page.locator('[data-testid="traffic-window"][data-name="ether3"]').last();
  await tw.getByTestId('traffic-graph').waitFor({ timeout: 8000 });
  // A Traffic graph window opens at the range its user last chose in one (1 hour at first, then what the IPv4 pass left: 30 days),
  // never the interface window's 5 minutes: so the 5 minutes are one click on the range, then waited for by their own
  // data-range and point count (300), and the drawn canvas.
  await tw.getByTestId('traffic-range').getByText('5 min', { exact: true }).click();
  await tw.locator('[data-testid="traffic-panel"][data-range="5m"]').waitFor({ timeout: 8000 });
  await page.waitForFunction(() => document.querySelector('[data-testid="traffic-window"][data-name="ether3"] [data-testid="traffic-graph"]')?.getAttribute('data-points') === '300', null, { timeout: 8000 }).catch(() => {});
  const g5 = await tw.getByTestId('traffic-graph').getAttribute('data-points');
  check(`${fam}: the Traffic graph's 5 minutes, drawn by uPlot`, g5 === '300' && (await tw.locator('.uplot canvas').count()) >= 1, `${g5} points, ${await tw.locator('.uplot canvas').count()} canvas`);
  await tw.getByTestId('traffic-range').getByText('24 hours').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="traffic-window"] [data-testid="traffic-graph"]')?.getAttribute('data-points') === '1440', null, { timeout: 8000 }).catch(() => {});
  const g24 = await tw.getByTestId('traffic-graph').evaluate((e) => ({ points: Number(e.getAttribute('data-points')), known: Number(e.getAttribute('data-known')) }));
  check(`${fam}: 24 hours from the box's history, one point a minute, its hour of nothing a gap`, g24.points === 1440 && g24.known >= 1300 && g24.known <= 1440 - 59, JSON.stringify(g24));
  check(`${fam}: and where it is kept is said`, (await tw.getByTestId('traffic-note').innerText().catch(() => '')).includes('memory only'));
  await tw.getByTestId('traffic-range').getByText('30 days').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="traffic-window"] [data-testid="traffic-graph"]')?.getAttribute('data-points') === '8640', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: 30 days at 5 minutes`, (await tw.getByTestId('traffic-graph').getAttribute('data-points')) === '8640');
  used('Segmented');
  await shot(page, `${fam}-traffic`);
  await obj.getByTestId('object-traffic').click();
  check(`${fam}: Traffic graph opens the interface's own window`, await visible(page, '[data-testid="traffic-window"][data-name="ether3"]', 5000) && (await winOf(page.locator('[data-testid="traffic-window"]').last()).getByTestId('win-title').innerText()).trim() === 'Traffic: ether3');
  await obj.getByTestId('object-capture').click();
  check(`${fam}: Capture on an interface opens tcpdump on it`, (await winOf(page.locator('[data-testid="capture-window"]').last()).getByTestId('win-title').innerText()).trim() === 'tcpdump: ether3');
  await closeAll();

  // --- Dashboard ---
  await page.getByTestId('menu-dashboard').click();
  const dash = page.locator('[data-testid="dashboard"]');
  check(`${fam}: the dashboard opens with its default widgets`, await visible(page, '[data-testid="dashboard"]') && (await dash.getAttribute('data-widgets')) === '5');
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="dash-wan"] tbody tr').length >= 2, null, { timeout: 8000 }).catch(() => {});
  const wanRows = await dash.locator('[data-testid="dash-wan"] tbody tr').evaluateAll((rs) => rs.map((r) => r.getAttribute('data-name')));
  check(`${fam}: WAN is the WAN zone's interfaces, each kind`, JSON.stringify(wanRows) === '["ether3","ppp0"]', JSON.stringify(wanRows));
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="dash-talkers"] tbody tr').length >= 2, null, { timeout: 8000 }).catch(() => {});
  const talkers = await dash.locator('[data-testid="dash-talkers"] tbody tr').evaluateAll((rs) => rs.map((r) => r.getAttribute('data-src')));
  check(`${fam}: top talkers by source, both families, one row a source`, talkers.includes('192.0.2.10') && talkers.includes('2001:db8:5::7') && new Set(talkers).size === talkers.length, JSON.stringify(talkers));
  await dash.getByTestId('dash-edit').click();
  await dash.getByTestId('dash-add').click();
  await page.locator('.ant-dropdown:visible .ant-dropdown-menu-item', { hasText: 'Busiest interfaces' }).click();
  await page.waitForTimeout(900);
  const st1 = await page.evaluate(() => fetch('/rest/system/user/ui-state', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const kept = (() => {
    try {
      return JSON.parse(st1.dashboard).widgets.map((w) => w.type);
    } catch {
      return [];
    }
  })();
  check(`${fam}: an added widget is kept for the user in ui-state`, (await dash.getAttribute('data-widgets')) === '6' && kept.length === 6 && kept[5] === 'interfaces', JSON.stringify(kept));
  await dash.locator('[data-testid="dash-widget"][data-type="interfaces"] [data-testid="dash-remove"]').click();
  await page.waitForTimeout(600);
  // A stored layout that is not one is not read: the default, said (the control of the layout's reading).
  await page.evaluate(async () => {
    const { csrf } = await fetch('/rest/session').then((r) => r.json());
    await fetch('/rest/system/user/ui-state', { method: 'PATCH', headers: { 'Content-Type': 'application/json', 'X-Flintwall-CSRF': csrf }, body: JSON.stringify({ dashboard: '{not a layout' }) });
  });
  await closeAll();
  await page.getByTestId('menu-dashboard').click();
  check(`${fam}: a stored layout that can't be read shows the default and says so`, await visible(page, '[data-testid="dash-note"]', 5000) && (await page.locator('[data-testid="dashboard"]').getAttribute('data-widgets')) === '5');
  await page.locator('[data-testid="dashboard"]').getByTestId('dash-edit').click();
  await page.locator('[data-testid="dashboard"]').getByTestId('dash-reset').click();
  await shot(page, `${fam}-dashboard`);
  await closeAll();

  // --- Network map ---
  await page.getByTestId('menu-netmap').click();
  const map = page.locator('[data-testid="netmap"]');
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="netmap-node"]').length >= 6, null, { timeout: 8000 }).catch(() => {});
  const zones = await map.locator('[data-testid="netmap-zone"]').evaluateAll((gs) => gs.map((g) => `${g.getAttribute('data-zone')}:${g.getAttribute('data-wan')}`));
  check(`${fam}: the map has a column a zone, the WAN one first, and one for the rest`, zones[0] === 'UPLINK:1' && zones.includes('TRUST:0') && zones[zones.length - 1] === ':0', JSON.stringify(zones));
  const state = (n) => map.locator(`[data-testid="netmap-node"][data-name="${n}"]`).first().getAttribute('data-state');
  check(`${fam}: each interface's state: up, down, and one a zone names that the kernel lacks as down`, (await state('ether3')) === 'up' && (await state('wg0')) === 'down' && (await state('vlan30')) === 'down', `${await state('ether3')} ${await state('wg0')} ${await state('vlan30')}`);
  const zoneFill = await map.locator('[data-zone="UPLINK"] rect').first().evaluate((e) => getComputedStyle(e).fill);
  const trustFill = await map.locator('[data-zone="TRUST"] rect').first().evaluate((e) => getComputedStyle(e).fill);
  check(`${fam}: zones in their own colours`, zoneFill !== trustFill && zoneFill !== 'none', `${zoneFill} ${trustFill}`);
  await shot(page, `${fam}-netmap`);
  await map.locator('[data-testid="netmap-node"][data-name="ether3"]').first().click();
  check(`${fam}: a click on an interface opens its window`, await visible(page, '[data-testid="object-window"][data-path="/interface/ethernet"][data-row="ether3"]', 5000));
  // An interface no config row names (a PPP session's link here; the management port of a first config on a box)
  // opens the view's row, with its traffic graph, which reads the history by /interface.
  await page.evaluate(() => document.querySelector('[data-testid="netmap-node"][data-name="ppp0"]').dispatchEvent(new MouseEvent('click', { bubbles: true })));
  const kv = page.locator('[data-testid="object-window"][data-path="/interface"][data-row="ppp0"]');
  check(`${fam}: an interface no config row names opens the view's row`, await visible(page, '[data-testid="object-window"][data-path="/interface"][data-row="ppp0"]', 5000));
  await kv.getByTestId('object-traffic').click();
  check(`${fam}: and its traffic graph opens`, await visible(page, '[data-testid="traffic-window"][data-name="ppp0"]', 5000));
  await closeAll();
  // load() puts a layout back without saving it, as at login; it is saved here, as a change by hand would be.
  await page.evaluate((l) => (window.__fw.wm.load(l), window.__fw.wm.onSave?.(window.__fw.wm.saved())), before);
  await page.waitForTimeout(1200);
  await page.waitForTimeout(500);
}

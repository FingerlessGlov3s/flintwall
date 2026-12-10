// T-UI-30, part of the browser tour: lists open on the columns a person looks for, with
// headers that are not cut, an empty state that offers Add and a "Read only" word on the lists that cannot change;
// windows open as big as their content asks (a list as wide as its default columns, the zone matrix and the network
// map whole) and never past the screen; the simulator pairs source with destination; the dashboard says its alarms in
// words and its temperatures in a table; the Firewall and System log bars wrap instead of cutting; the left menu goes
// behind its button under 900 px. Each check reads the page's own geometry or DOM and has a control that fails when
// what it looks for is not there.
//
//   FLINTWALL_UI_TOUR_ONLY=uxh3 runs only this part, for working on it; it never prints TOUR PASSED.

export async function uxh3Step(t) {
  const { fam, page, check, visible, shot } = t;
  const open = (spec, at) => page.evaluate(([s, a]) => window.__fw.wm.open(s, a), [spec, at ?? {}]);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  const box = async (id) => (await win(id).boundingBox()) ?? { x: 0, y: 0, width: 0, height: 0 };
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  await wait(300);

  // ------------------------------------------------------------------ list columns: what a person looks for
  const headersOf = (id) => win(id).locator('[role="columnheader"]').evaluateAll((hs) => hs.map((h) => ({ text: h.textContent.trim(), cut: h.scrollWidth > h.clientWidth + 1, id: h.getAttribute('data-column') })));
  let id = await open({ kind: 'list', path: '/system/user' });
  await visible(page, `[data-winid="${id}"] [data-testid="list-row"]`);
  await wait(600);
  let heads = await headersOf(id);
  const names = heads.map((h) => h.text.replace(/[\u25b4\u25be]/g, '').trim());
  check(`${fam}: T-UI-30: the users list opens on the last login, the TOTP state and the failed logins (${names.join(',')})`, ['last-logged-in', 'totp', 'failed-logins'].every((n) => names.some((x) => x.startsWith(n))), names.join(','));
  check(`${fam}: T-UI-30: and not on the timeouts every row shares (control: they are fields of the object, in the column chooser)`, !names.some((x) => x.startsWith('inactivity-')), names.join(','));
  check(`${fam}: T-UI-30: no header is cut at the default widths`, heads.every((h) => !h.cut), heads.filter((h) => h.cut).map((h) => h.text).join(','));
  // Control: the same measure does fail on a header made too narrow.
  const cutProbe = await win(id).locator('[role="columnheader"]').first().evaluate((h) => {
    const w = h.style.width;
    h.style.width = '12px';
    const cut = h.scrollWidth > h.clientWidth + 1;
    h.style.width = w;
    return cut;
  });
  check(`${fam}: T-UI-30: control: a header squeezed to 12 px is read as cut`, cutProbe === true);
  // The default columns fit the window: nothing scrolls sideways at this size.
  const fits = (wid) => win(wid).locator('.fw-grid-body').evaluate((b) => ({ sw: b.scrollWidth, cw: b.clientWidth }));
  let f = await fits(id);
  check(`${fam}: T-UI-30: the list opens wide enough for its default columns (no sideways scroll: ${f.sw} in ${f.cw})`, f.sw <= f.cw + 1);
  await shot(page, `${fam}-uxh3-users`);
  const b0 = await box(id);
  await win(id).getByTestId('win-max').click().catch(() => {});
  await wait(100);
  await win(id).getByTestId('win-max').click().catch(() => {});
  await wait(100);
  // Control: a window made narrow does scroll sideways, so the measure can fail.
  await page.evaluate(([w]) => window.__fw.wm.place(w, { x: 20, y: 20, w: 420, h: 400 }), [id]);
  await wait(400);
  f = await fits(id);
  check(`${fam}: T-UI-30: control: the same list in a 420 px window scrolls sideways (${f.sw} in ${f.cw})`, f.sw > f.cw + 20);
  check(`${fam}: T-UI-30: the window was no wider than the screen's share (${Math.round(b0.width)} of 1600)`, b0.width <= 1600 * 0.92 + 2);
  await closeAll();

  // The size the user dragged still wins: a list resized to 640 wide opens at 640 the next time.
  id = await open({ kind: 'list', path: '/system/user' });
  await page.evaluate(([w]) => window.__fw.wm.resized(w, { x: 20, y: 20, w: 640, h: 420 }), [id]);
  await closeAll();
  id = await open({ kind: 'list', path: '/system/user' });
  await wait(300);
  check(`${fam}: T-UI-30: a size the user gave the kind is kept whatever the columns ask (${Math.round((await box(id)).width)})`, Math.abs((await box(id)).width - 640) <= 2);
  await page.evaluate(() => window.__fw.wm.forgetSize());
  await closeAll();

  // The same list at three screens: the width follows the screen, and stays inside it.
  const widths = {};
  for (const [w, h] of [[1280, 720], [1600, 900], [1920, 1080]]) {
    await page.setViewportSize({ width: w, height: h });
    await wait(500);
    id = await open({ kind: 'list', path: '/system/user' });
    await wait(400);
    const b = await box(id);
    f = await fits(id);
    widths[w] = Math.round(b.width);
    const menuW = await page.getByTestId('left-menu').evaluate((e) => e.getBoundingClientRect().width);
    const atCap = b.width >= (w - menuW) * 0.88;
    check(`${fam}: T-UI-30: /system/user at ${w}x${h} opens inside the screen (${Math.round(b.x + b.width)} <= ${w}) and without a sideways scroll (${f.sw} in ${f.cw}) unless it is at the screen's share`, b.x + b.width <= w + 1 && (f.sw <= f.cw + 1 || atCap));
    await closeAll();
  }
  check(`${fam}: T-UI-30: and a bigger screen gives a bigger window (${JSON.stringify(widths)})`, widths[1920] > widths[1280]);
  await page.setViewportSize({ width: 1600, height: 900 });
  await wait(300);

  // ------------------------------------------------------------------ the empty state, and Read only
  await page.route(/\/rest\/system\/user(\?.*)?$/, (route) => (route.request().method() === 'GET' ? route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ rows: [] }) }) : route.continue()));
  id = await open({ kind: 'list', path: '/system/user' });
  await visible(page, `[data-winid="${id}"] [data-testid="list-empty"]`);
  const emptyText = await win(id).getByTestId('list-empty').innerText();
  check(`${fam}: T-UI-30: an empty list names itself and offers Add ("${emptyText.replace(/\s+/g, ' ')}")`, /Nothing in Users yet/.test(emptyText) && (await win(id).getByTestId('list-empty-add').getByRole('button').count()) === 1);
  check(`${fam}: T-UI-30: and the bare words "No rows" are gone`, !/No rows/.test(emptyText));
  await win(id).getByTestId('list-empty-add').getByRole('button').click();
  check(`${fam}: T-UI-30: its Add opens the form`, await visible(page, '[data-testid="object-window"][data-path="/system/user"]', 6000));
  await page.unroute(/\/rest\/system\/user(\?.*)?$/);
  await closeAll();
  // The sensors list is a view of what the box reports. (/interface is no example now: its one window hides the note on purpose, A-5260.)
  id = await open({ kind: 'list', path: '/system/health/sensor-reading' });
  await visible(page, `[data-winid="${id}"] [data-testid="list-row"]`);
  check(`${fam}: T-UI-30: a list of what the box reports says Read only`, (await win(id).getByTestId('list-readonly').innerText()) === 'Read only');
  check(`${fam}: T-UI-30: and has no Add (control)`, (await win(id).getByTestId('list-add').count()) === 0);
  await closeAll();
  id = await open({ kind: 'list', path: '/system/user' });
  await visible(page, `[data-winid="${id}"] [data-testid="list-row"]`);
  check(`${fam}: T-UI-30: control: a list you can change does not say Read only`, (await win(id).getByTestId('list-readonly').count()) === 0);
  await closeAll();

  // ------------------------------------------------------------------ a form is tall enough for its common fields
  await page.setViewportSize({ width: 1600, height: 900 });
  const visibleFields = (wid) =>
    win(wid).locator('[data-testid="field"]').evaluateAll((fs) => {
      let el = fs[0]?.parentElement;
      while (el && !/auto|scroll/.test(getComputedStyle(el).overflowY)) el = el.parentElement;
      const pane = el?.getBoundingClientRect();
      if (!pane) return 0;
      return fs.filter((x) => { const r = x.getBoundingClientRect(); return r.top >= pane.top - 1 && r.bottom <= pane.bottom + 1; }).length;
    });
  id = await open({ kind: 'object', path: '/system/user' });
  await visible(page, `[data-winid="${id}"] [data-testid="form"]`);
  await wait(500);
  const nf = await visibleFields(id);
  check(`${fam}: T-UI-30: a new user's form shows its common fields without scrolling (${nf})`, nf >= 6, String(nf));
  await page.evaluate(([w]) => window.__fw.wm.place(w, { x: 20, y: 20, w: 560, h: 300 }), [id]);
  await wait(400);
  const nf2 = await visibleFields(id);
  check(`${fam}: T-UI-30: control: the same form in a 300 px tall window shows fewer (${nf2})`, nf2 < nf);
  await closeAll();

  // ------------------------------------------------------------------ the zone matrix and the network map, whole
  await page.getByTestId('menu-matrix').click();
  await visible(page, '[data-testid="matrix-cell"]');
  await wait(900);
  const mw = page.locator('[data-testid="window"]').filter({ has: page.getByTestId('matrix-window') }).first();
  const sc = await mw.locator('.fw-matrix-scroll').evaluate((e) => ({ sw: e.scrollWidth, cw: e.clientWidth, sh: e.scrollHeight, ch: e.clientHeight }));
  check(`${fam}: T-UI-30: the zone matrix opens whole, no column or row cut (${sc.sw}x${sc.sh} in ${sc.cw}x${sc.ch})`, sc.sw <= sc.cw + 1 && sc.sh <= sc.ch + 1);
  const cellText = await mw.locator('[data-testid="matrix-cell"]').evaluateAll((cs) => cs.map((c) => ({ text: c.innerText.replace(/\s+/g, ' ').trim(), rules: Number(c.getAttribute('data-rules')), drops: c.getAttribute('data-drops') })));
  check(`${fam}: T-UI-30: a cell no longer repeats "stateful" or "0 dropped" (${cellText.length} cells)`, cellText.length > 0 && cellText.every((c) => !/stateful|\b0 dropped/.test(c.text)));
  check(`${fam}: T-UI-30: a cell says "N rules" only when it has rules, and never "1 rules"`, cellText.every((c) => (c.rules > 0) === /\brules?\b/.test(c.text)) && cellText.every((c) => !/\b1 rules\b/.test(c.text)));
  check(`${fam}: T-UI-30: control: a cell with rules says how many (${cellText.filter((c) => c.rules > 0).map((c) => c.text).slice(0, 1).join('|')})`, cellText.some((c) => c.rules > 1 && new RegExp(`\\b${c.rules} rules\\b`).test(c.text)));
  check(`${fam}: T-UI-30: control: the plural check does see the old wording`, /\b1 rules\b/.test('accept stateful 1 rules 0 dropped'));
  await shot(page, `${fam}-uxh3-matrix`);
  await closeAll();

  await page.getByTestId('menu-netmap').click();
  await visible(page, '[data-testid="netmap-zone"]');
  await wait(900);
  const nw = page.locator('[data-testid="window"]').filter({ has: page.getByTestId('netmap') }).first();
  const inside = () => nw.evaluate((w) => {
    const sc = w.querySelector('.fw-netmap-scroll');
    const s = sc.getBoundingClientRect();
    return { sw: sc.scrollWidth, cw: sc.clientWidth, cards: [...w.querySelectorAll('[data-testid="netmap-zone"] rect.fw-map-zone')].map((r) => { const b = r.getBoundingClientRect(); return b.right <= s.right + 1 && b.left >= s.left - 1; }) };
  });
  let m = await inside();
  check(`${fam}: T-UI-30: the network map shows every zone card whole (${m.cards.length} cards)`, m.cards.length >= 2 && m.cards.every(Boolean) && m.sw <= m.cw + 1);
  const helpPad = await nw.locator('.fw-map-help').evaluate((e) => parseFloat(getComputedStyle(e).paddingLeft));
  check(`${fam}: T-UI-30: its hint line does not touch the window's edge (padding ${helpPad})`, helpPad >= 8);
  // A narrow window wraps the cards onto rows; none is cut. The control: one row of them would not have fitted.
  const wid = await nw.getAttribute('data-winid');
  const n = m.cards.length;
  await page.evaluate(([w]) => window.__fw.wm.place(w, { x: 20, y: 20, w: 520, h: 640 }), [Number(wid)]);
  await wait(500);
  m = await inside();
  const rowWidth = n * (270 + 24) + 24;
  check(`${fam}: T-UI-30: in a 520 px window the cards wrap and none is cut (a single row needs ${rowWidth})`, rowWidth > m.cw && m.cards.every(Boolean));
  await shot(page, `${fam}-uxh3-netmap-narrow`);
  await closeAll();

  // ------------------------------------------------------------------ the simulator: source beside destination
  await page.getByTestId('menu-simulator').click();
  const sw = page.getByTestId('simulator-window');
  await visible(page, '[data-testid="simulator-window"]');
  await wait(400);
  const geo = () => sw.evaluate((root) => {
    const r = (sel) => { const e = root.querySelector(sel); if (!e) return null; const b = e.getBoundingClientRect(); return { top: Math.round(b.top), left: Math.round(b.left), right: Math.round(b.right) }; };
    const inSide = (side, tid) => !!root.querySelector(`[data-side="${side}"] [data-testid="${tid}"]`);
    return {
      src: r('[data-side="src"]'), dst: r('[data-side="dst"]'),
      sportInSrc: inSide('src', 'sim-sport'), dportInDst: inSide('dst', 'sim-dport'), inIfInSrc: inSide('src', 'sim-in-interface'), outIfInDst: inSide('dst', 'sim-out-interface'),
      sportInDst: inSide('dst', 'sim-sport'), outIfInSrc: inSide('src', 'sim-out-interface'),
      placeholders: [...root.querySelectorAll('input[placeholder]')].map((i) => i.getAttribute('placeholder')).filter(Boolean),
    };
  });
  let g = await geo();
  check(`${fam}: T-UI-30: the simulator draws Source beside Destination in a wide window`, !!g.src && !!g.dst && Math.abs(g.src.top - g.dst.top) <= 2 && g.dst.left > g.src.right - 2, JSON.stringify(g));
  check(`${fam}: T-UI-30: the source port is under Source with the in interface, and the destination port under Destination with the out interface`, g.sportInSrc && g.dportInDst && g.inIfInSrc && g.outIfInDst);
  check(`${fam}: T-UI-30: control: the source port is not under Destination, nor the out interface under Source`, !g.sportInDst && !g.outIfInSrc);
  check(`${fam}: T-UI-30: its fields have no placeholder that looks like a value (${g.placeholders.join(',') || 'none'})`, g.placeholders.length === 0);
  check(`${fam}: T-UI-30: control: the old placeholders are the kind the check refuses`, ['192.0.2.10', '443', 'https', 'ether1', 'echo-request'].every((p) => /^[a-z0-9.:-]+$/.test(p)));
  await shot(page, `${fam}-uxh3-simulator`);
  const swid = Number(await page.locator('[data-testid="window"]').filter({ has: sw }).first().getAttribute('data-winid'));
  await page.evaluate(([w]) => window.__fw.wm.place(w, { x: 20, y: 20, w: 520, h: 760 }), [swid]);
  await wait(500);
  g = await geo();
  check(`${fam}: T-UI-30: in a narrow window they stack (Destination under Source)`, g.dst.top > g.src.top + 40, JSON.stringify([g.src, g.dst]));
  await closeAll();

  // ------------------------------------------------------------------ the dashboard: alarms in words, temperatures as rows
  const json = (route, b) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(b) });
  await page.route(/\/rest\/alarm(\?.*)?$/, (route) => json(route, { alarms: [
    { kind: 'sensor-alarm:it8786/it87.2624/fan1', severity: 'warning', detail: 'it8786/it87.2624/fan1 reports its own alarm at 0 RPM' },
    { kind: 'disk-low:tank', severity: 'error', detail: 'Pool tank is 91 percent full.' },
    { kind: 'clock-unsynced', detail: '' },
  ] }));
  await page.route(/\/rest\/system\/resource\/status(\?.*)?$/, (route) => json(route, { version: '0.9.1-test', uptime: 93784, 'cpu-load': '2.00 1.00 0.50', 'memory-total': 8 * 1024 ** 3, 'memory-free': 2 * 1024 ** 3, temperatures: ['coretemp Core 0: 32.0 C', 'coretemp Core 1: 33.0 C', 'acpitz temp1: 37.0 C'] }));
  await page.getByTestId('menu-dashboard').click();
  await visible(page, '[data-testid="dash-alarms"] li');
  await wait(600);
  const lines = await page.locator('[data-testid="dash-alarms"] li').evaluateAll((ls) => ls.map((l) => ({ text: l.innerText.replace(/\s+/g, ' ').trim(), sev: l.querySelector('.fw-sev')?.textContent ?? '', kind: l.getAttribute('data-kind') })));
  check(`${fam}: T-UI-30: every alarm line has a severity chip (${lines.map((l) => l.sev).join(',')})`, lines.length === 3 && lines.every((l) => /^(Info|Warning|Error|Critical)$/.test(l.sev)));
  check(`${fam}: T-UI-30: and no raw alarm code (${lines.map((l) => l.text).join(' | ')})`, lines.every((l) => !l.text.includes('sensor-alarm') && !l.text.includes('disk-low:') && !/clock-unsynced/.test(l.text)));
  check(`${fam}: T-UI-30: control: the lines do carry those codes in their data, so the check looks at something`, lines[0].kind.startsWith('sensor-alarm:') && lines.every((l) => l.kind !== ''));
  check(`${fam}: T-UI-30: an alarm with no sentence is put in words, at warning as an alarm with no declared severity reads (A-5240) ("${lines[2].text}")`, /Clock unsynced/.test(lines[2].text) && lines[2].sev === 'Warning');
  const temps = await page.locator('[data-testid="dash-temps"] tbody tr').evaluateAll((rs) => rs.map((r) => r.innerText.replace(/\s+/g, ' ').trim()));
  check(`${fam}: T-UI-30: temperatures are a table, a sensor a row, in degrees (${temps.join(' | ')})`, temps.length === 3 && temps.every((x) => /\u00b0C$/.test(x)));
  check(`${fam}: T-UI-30: control: the run-on text is gone from the system card`, !(await page.getByTestId('dashboard').innerText().catch(() => '')).includes('32.0 C, '));
  await shot(page, `${fam}-uxh3-dashboard`);
  await page.unroute(/\/rest\/alarm(\?.*)?$/);
  await page.unroute(/\/rest\/system\/resource\/status(\?.*)?$/);
  await closeAll();

  // ------------------------------------------------------------------ the Firewall window and the System log at 800 px
  await page.setViewportSize({ width: 800, height: 700 });
  await wait(500);
  const menuShown = await page.getByTestId('left-menu').evaluate((e) => getComputedStyle(e).display !== 'none');
  const btn = await page.getByTestId('menu-button').evaluate((e) => getComputedStyle(e).display !== 'none');
  check(`${fam}: T-UI-30: at 800 px the left menu is behind the top bar's button (menu shown ${menuShown}, button ${btn})`, !menuShown && btn);
  await page.getByTestId('menu-button').click();
  await wait(300);
  check(`${fam}: T-UI-30: the button brings it over the windows`, await page.getByTestId('left-menu').evaluate((e) => getComputedStyle(e).display !== 'none' && getComputedStyle(e).position === 'absolute'));
  await page.getByTestId('menu-firewall').click();
  await visible(page, '[data-testid="firewall-window"]');
  await wait(900);
  const cutIn = (sel) => page.evaluate((s) => {
    const w = document.querySelector(s);
    const wr = w.getBoundingClientRect();
    return [...w.querySelectorAll('.fw-toolbar button, .fw-toolbar .ant-select, .fw-toolbar input, .fw-toolbar label')].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && (r.right > wr.right + 1 || r.left < wr.left - 1); }).map((e) => e.getAttribute('data-testid') || e.className.toString().split(' ')[0]);
  }, sel);
  let cut = await cutIn('[data-testid="firewall-window"]');
  check(`${fam}: T-UI-30: at 800 px no control of the Firewall window is cut by its edge (${cut.join(',') || 'none'})`, cut.length === 0);
  const rows = await page.getByTestId('firewall-window').locator('.fw-toolbar').evaluateAll((bs) => bs.map((b) => Math.round(b.getBoundingClientRect().height)));
  check(`${fam}: T-UI-30: the search and the view options are bars of their own (${rows.length} bars)`, rows.length >= 3 && (await page.getByTestId('firewall-window').locator('.fw-fw-search [data-testid="fw-search"]').count()) === 1 && (await page.getByTestId('firewall-window').locator('.fw-fw-options [data-testid="fw-group"]').count()) === 1);
  check(`${fam}: T-UI-30: the search box's placeholder is words, with the syntax in its tooltip`, (await page.getByTestId('fw-search').getAttribute('placeholder')) === 'Search by words or terms' && /src:ADDRESS/.test((await page.getByTestId('fw-search').getAttribute('title')) ?? ''));
  await shot(page, `${fam}-uxh3-firewall-800`);
  // Control: a control forced past the edge is reported by the same measure.
  await page.getByTestId('firewall-window').locator('.fw-fw-options').evaluate((bar) => {
    const x = document.createElement('button');
    x.textContent = 'probe';
    x.setAttribute('data-testid', 'probe');
    x.style.position = 'absolute';
    x.style.left = '5000px';
    bar.appendChild(x);
  });
  cut = await cutIn('[data-testid="firewall-window"]');
  await page.getByTestId('probe').evaluate((e) => e.remove());
  check(`${fam}: T-UI-30: control: a control pushed past the edge is read as cut (${cut.join(',')})`, cut.includes('probe'));
  await closeAll();

  await page.getByTestId('menu-button').click();
  await page.getByTestId('menu-log').click();
  await visible(page, '[data-testid="log-window"]');
  await wait(900);
  cut = await cutIn('[data-testid="log-window"]');
  check(`${fam}: T-UI-30: at 800 px no control of the System log is cut by its edge (${cut.join(',') || 'none'})`, cut.length === 0);
  const bars = await page.getByTestId('log-window').evaluate((w) => {
    const top = (sel) => w.querySelector(sel)?.closest('.fw-toolbar');
    const filters = top('[data-testid="log-topic"]');
    return { same: ['[data-testid="log-severity"]', '[data-testid="log-object"]', '[data-testid="log-event"]', '[data-testid="log-text"]', '[data-testid="log-connection-events"]'].every((s) => top(s) === filters), time: top('[data-testid="log-range"]') === top('[data-testid="log-save"]') && top('[data-testid="log-range"]') !== filters };
  });
  check(`${fam}: T-UI-30: the log's filters are in one bar, and the time range with Live, Pause and Save view in another`, bars.same && bars.time, JSON.stringify(bars));
  const progs = await page.getByTestId('log-window').evaluate((w) => {
    const head = [...w.querySelectorAll('[role="columnheader"]')].some((h) => h.textContent.trim() === 'Program');
    return { head, rows: w.querySelectorAll('[data-testid="event-row"], [role="row"]').length };
  });
  const distinct = await page.evaluate(async () => {
    const r = await fetch('/rest/log?limit=200', { credentials: 'same-origin' }).then((x) => x.json()).catch(() => ({ rows: [] }));
    return new Set((r.rows ?? []).map((x) => x.program ?? (x.status && x.status.program))).size;
  });
  check(`${fam}: T-UI-30: the Program column is shown only when the lines differ in it (${distinct} programs read, header ${progs.head})`, progs.head === (distinct > 1));
  await shot(page, `${fam}-uxh3-log-800`);
  await closeAll();
  await page.setViewportSize({ width: 1000, height: 700 });
  await wait(500);
  check(`${fam}: T-UI-30: control: at 1000 px the left menu is in its place and the button is not drawn`, (await page.getByTestId('left-menu').evaluate((e) => getComputedStyle(e).display !== 'none')) && !(await page.getByTestId('menu-button').evaluate((e) => getComputedStyle(e).display !== 'none')));

  // ------------------------------------------------------------------ the commit history's columns
  await page.setViewportSize({ width: 1600, height: 900 });
  await wait(300);
  await page.getByTestId('menu-history').click();
  await visible(page, '[data-testid="hist-table"]');
  const hh = await page.getByTestId('hist-table').locator('thead th').evaluateAll((hs) => hs.map((h) => h.textContent.trim()));
  check(`${fam}: T-UI-30: the commit history names its pick column (${hh.join(',')})`, hh[0] === 'Compare');
  const timeCell = page.getByTestId('hist-table').locator('tbody tr[data-testid="hist-row"] td').nth(2);
  if (await timeCell.count()) {
    const wsp = await timeCell.evaluate((e) => getComputedStyle(e).whiteSpace);
    check(`${fam}: T-UI-30: a commit's time stays on one line (${wsp})`, wsp === 'nowrap');
  }
  // A narrow history window with a long author and source in a row wraps them instead of scrolling sideways; the control puts
  // a table forced wider than the pane does scroll.
  const hid = Number(await page.locator('[data-testid="window"]:has([data-testid="hist-table"])').first().getAttribute('data-winid'));
  await page.evaluate((i) => window.__fw.wm.place(i, { x: 10, y: 10, w: 520, h: 460 }), hid);
  await wait(500);
  const sideways = (nowrap) =>
    page.evaluate((n) => {
      const body = document.querySelector('.fw-hist-body');
      const tbody = document.querySelector('[data-testid="hist-table"] tbody');
      const row = tbody.querySelector('tr[data-testid="hist-row"]');
      if (!body || !row) return null;
      const clone = row.cloneNode(true);
      const td = clone.querySelectorAll('td');
      td[3].textContent = 'a-long-account-name-for-a-person-with-a-long-login';
      td[4].textContent = 'rest api via a very long connection description here';
      // The control: the table forced wider than the pane (the author and source cells are cut with an ellipsis now, so a
      // one-line rule on them no longer shows the probe a sideways scroll).
      const table = tbody.closest('table');
      const keep = table.getAttribute('style');
      if (n) table.style.setProperty('width', '1200px', 'important');
      tbody.append(clone);
      const r = body.scrollWidth - body.clientWidth;
      clone.remove();
      if (n) keep === null ? table.removeAttribute('style') : table.setAttribute('style', keep);
      return r;
    }, nowrap);
  const wrapped = await sideways(false);
  const forced = await sideways(true);
  if (wrapped !== null) {
    check(`${fam}: T-UI-30: a narrow history window with a long author and source does not scroll sideways (${wrapped})`, wrapped <= 1);
    check(`${fam}: T-UI-30: control: with the table forced wider than the pane the same window scrolls sideways (${forced})`, forced > 1);
  }
  await closeAll();
  await page.evaluate(() => window.__fw.push.off(false));
}

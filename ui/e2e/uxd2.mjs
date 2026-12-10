// Part of the browser tour (T-UI-18; A-4680 to A-4682): focus follows the window in
// front (Esc closes the window just opened, and then the one that opened it), the time zone field is a search by
// city, country and abbreviation that stores the zone's name, and a sensor can be set to be ignored from its row or
// an alarm about it, which clears the alarm in the top bar after a real commit. Each check reads what it claims (the
// element with focus, the window manager, the field's stored value through the core's REST, the alarm count) and has
// a control.
//
//   FLINTWALL_UI_TOUR_ONLY=uxd2 runs only this part, for working on it; it never prints TOUR PASSED.

/** The page's own REST, as the session, a write with its CSRF token. */
async function rest(page, method, path, body) {
  return page.evaluate(
    async ({ method, path, body }) => {
      const s = await fetch('/rest/session', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json());
      const headers = { Accept: 'application/json', 'X-Flintwall-Background': '1' };
      if (method !== 'GET') Object.assign(headers, { 'Content-Type': 'application/json', 'X-Flintwall-CSRF': s.csrf ?? '' });
      const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
      let j = null;
      try {
        j = await r.json();
      } catch {
        /* no body */
      }
      return { status: r.status, body: j };
    },
    { method, path, body },
  );
}

export async function uxd2Step(t) {
  const { fam, page, check, visible } = t;
  const wmOpen = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const wins = () => page.evaluate(() => window.__fw.wm.get().map((w) => ({ id: w.id, kind: w.kind, path: w.path, row: w.row })));
  const focusWin = () => page.evaluate(() => Number(document.activeElement?.closest('[data-testid="window"]')?.getAttribute('data-winid') ?? 0));
  const activeId = () => page.evaluate(() => window.__fw.wm.active());
  const settle = () => page.waitForTimeout(500);
  await page.setViewportSize({ width: 1600, height: 900 });
  await closeAll();

  // ------------------------------------------------------------------ focus follows the front window (A-4681)
  // Opened from a row's double-click: Esc closes the new window, and then the one that opened it.
  const list = await wmOpen({ kind: 'list', path: '/test/link' });
  await visible(page, `[data-winid="${list}"] [data-testid="list-row"]`);
  await page.locator(`[data-winid="${list}"] [data-testid="list-row"]`).first().click();
  check(`${fam}: focus: a click in a list leaves focus in that list (the control)`, (await focusWin()) === list, String(await focusWin()));
  await page.locator(`[data-winid="${list}"] [data-testid="list-row"]`).first().dblclick();
  await settle();
  const w1 = await wins();
  const obj = w1.find((w) => w.kind === 'object' && w.path === '/test/link')?.id ?? 0;
  check(`${fam}: focus: a row's double-click opens its window`, obj > 0 && w1.length === 2, JSON.stringify(w1));
  check(`${fam}: focus: and focus is in the new window, not the list it was opened from`, (await focusWin()) === obj && (await activeId()) === obj, `focus in ${await focusWin()}, active ${await activeId()}`);
  await page.keyboard.press('Escape');
  await settle();
  let w2 = (await wins()).map((w) => w.id);
  check(`${fam}: focus: Esc closes the new window and not the list`, w2.length === 1 && w2[0] === list, JSON.stringify(w2));
  check(`${fam}: focus: and the list it was opened from has focus`, (await focusWin()) === list && (await activeId()) === list, `focus in ${await focusWin()}`);
  await page.keyboard.press('Escape');
  await settle();
  check(`${fam}: focus: Esc again closes the list`, (await wins()).length === 0);

  // From a context menu.
  const list2 = await wmOpen({ kind: 'list', path: '/test/link' });
  await visible(page, `[data-winid="${list2}"] [data-testid="list-row"]`);
  await page.locator(`[data-winid="${list2}"] [data-testid="list-row"]`).first().click({ button: 'right' });
  await visible(page, '[data-testid="context-menu"]');
  await page.locator('[data-testid="context-menu"] [data-key="open-row"]').click();
  await settle();
  const objC = (await wins()).find((w) => w.kind === 'object')?.id ?? 0;
  check(`${fam}: focus: a context menu's Open opens the window with focus in it`, objC > 0 && (await focusWin()) === objC, `focus in ${await focusWin()}`);
  await page.keyboard.press('Escape');
  await settle();
  check(`${fam}: focus: Esc closes that window and the list stays`, (await wins()).map((w) => w.id).join() === String(list2));
  await closeAll();

  // From Ctrl+K, with another window open behind.
  const base = await wmOpen({ kind: 'list', path: '/firewall/alias-list' });
  await visible(page, `[data-winid="${base}"]`);
  await page.locator(`[data-winid="${base}"] .fw-win-title`).focus();
  await page.keyboard.press('Control+K');
  check(`${fam}: focus: Ctrl+K opens the search`, await visible(page, '[data-testid="palette-input"]', 3000));
  await page.keyboard.type('tunnel');
  await page.waitForTimeout(400);
  await page.locator('[data-testid="palette-list"] [data-key="obj:/test/tunnel"]').click();
  await settle();
  const tun = (await wins()).find((w) => w.path === '/test/tunnel')?.id ?? 0;
  check(`${fam}: focus: a window opened from the search has focus, and the search is closed`, tun > 0 && (await focusWin()) === tun && !(await page.locator('[data-testid="palette-input"]').count()), `focus in ${await focusWin()}`);
  await page.keyboard.press('Escape');
  await settle();
  check(`${fam}: focus: Esc closes it, and focus returns to the window behind`, (await wins()).map((w) => w.id).join() === String(base) && (await focusWin()) === base, `focus in ${await focusWin()}`);
  await closeAll();

  // The terminal keeps Esc: the shell needs it.
  await page.getByTestId('menu-terminal').click();
  await visible(page, '[data-testid="terminal-window"][data-state="open"]');
  const term = (await wins()).find((w) => w.kind === 'terminal')?.id ?? 0;
  await page.locator('[data-testid="terminal-window"] .xterm-helper-textarea').first().focus();
  await page.keyboard.press('Escape');
  await settle();
  check(`${fam}: focus: Esc in the terminal does not close it (the exemption)`, (await wins()).some((w) => w.id === term) && (await focusWin()) === term);
  await closeAll();

  // ------------------------------------------------------------------ the time zone picker (A-4680)
  await page.evaluate(() => window.__fw.wm.closeAll());
  const clock = await wmOpen({ kind: 'object', path: '/system/clock', row: '' });
  const win = page.locator(`[data-winid="${clock}"]`);
  await visible(page, `[data-winid="${clock}"] [data-field="time-zone-name"] [data-testid="tz-picker"]`);
  const field = win.locator('[data-field="time-zone-name"]');
  check(`${fam}: timezone: the field is a picker, not a plain text box`, (await field.locator('[data-control="timezone"]').count()) === 1 && (await field.locator('[data-testid="tz-picker"]').count()) === 1, `${await field.locator('[data-control]').evaluateAll((e) => e.map((x) => x.getAttribute('data-control')).join())} / ${await field.locator('[data-testid="tz-picker"]').count()}`);
  const input = field.locator('input').first();
  const optionsOf = () => page.locator('[data-testid="tz-option"]').evaluateAll((els) => els.map((e) => ({ id: e.getAttribute('data-value'), text: e.textContent })));
  await input.click();
  await input.fill('');
  await page.keyboard.type('london');
  await page.waitForTimeout(500);
  let opts = await optionsOf();
  check(`${fam}: timezone: "london" finds Europe/London first, written as people say it`, opts[0]?.id === 'Europe/London' && /London, United Kingdom \(GMT\+\d/.test(opts[0].text) && opts[0].text.includes('Europe/London'), JSON.stringify(opts.slice(0, 2)));
  check(`${fam}: timezone: with the clock in it now`, /\d\d:\d\d/.test(opts[0]?.text ?? ''), opts[0]?.text ?? '');
  // Debounce: a key pressed does not change the list at once.
  const before = (await optionsOf()).map((o) => o.id).join();
  await page.keyboard.type('q');
  const at0 = (await optionsOf()).map((o) => o.id).join();
  await page.waitForTimeout(500);
  const after = await optionsOf();
  check(`${fam}: timezone: the search waits for a pause in typing (the list is the same just after a key)`, at0 === before, `${at0.slice(0, 40)} / ${before.slice(0, 40)}`);
  check(`${fam}: timezone: and has changed after it (the control: nothing is called londonq)`, after.length === 0, JSON.stringify(after.slice(0, 2)));
  await page.keyboard.press('Backspace');
  await page.waitForTimeout(400);
  for (const [q, want] of [['bst', 'Europe/London'], ['united kingdom', 'Europe/London'], ['new york', 'America/New_York'], ['cet', 'Europe/Paris'], ['europe/ber', 'Europe/Berlin']]) {
    await input.fill('');
    await page.keyboard.type(q);
    await page.waitForTimeout(500);
    const o = await optionsOf();
    check(`${fam}: timezone: "${q}" finds ${want}`, o.some((x) => x.id === want), o.slice(0, 3).map((x) => x.id).join(','));
  }
  // Pick London: the field holds the name, and says what it means.
  await input.fill('');
  await page.keyboard.type('london');
  await page.waitForTimeout(500);
  await page.locator('[data-testid="tz-option"][data-value="Europe/London"]').click();
  check(`${fam}: timezone: choosing it puts the zone's name in the field`, (await input.inputValue()) === 'Europe/London', await input.inputValue());
  const now = await field.locator('[data-testid="tz-now"]').innerText();
  check(`${fam}: timezone: and the field says what it is and the time there`, now.includes('London, United Kingdom') && /\d\d:\d\d/.test(now), now);
  await win.getByTestId('form-save').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') !== '0', null, { timeout: 8000 }).catch(() => {});
  await page.getByTestId('commit').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '0', null, { timeout: 15000 }).catch(() => {});
  const stored = await rest(page, 'GET', '/rest/system/clock');
  check(`${fam}: timezone: what the core stores is the zone's name`, stored.body?.['time-zone-name'] === 'Europe/London', JSON.stringify(stored.body)?.slice(0, 120));
  // A name typed in full is kept, as the box accepts every zone in its database.
  await input.fill('');
  await page.keyboard.type('Etc/GMT+5');
  await page.waitForTimeout(400);
  check(`${fam}: timezone: a name typed in full is kept as it is`, (await input.inputValue()) === 'Etc/GMT+5');
  // Put it back.
  await input.fill('');
  await page.keyboard.type('UTC');
  await page.waitForTimeout(300);
  await win.getByTestId('form-save').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') !== '0', null, { timeout: 8000 }).catch(() => {});
  await page.getByTestId('commit').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '0', null, { timeout: 15000 }).catch(() => {});
  await closeAll();

  // ------------------------------------------------------------------ ignoring a sensor (A-4682)
  const fan = 'it8786/it8786.2608/fan1';
  const intr = 'it8786/it8786.2608/intrusion0';
  const count = () => page.getByTestId('alarm-count').getAttribute('data-count').then(Number);
  const alarmRows = async () => ((await rest(page, 'GET', '/rest/system/health')).body?.rows ?? []).filter((r) => !r.acknowledged);
  // Waits until the core's list has (want true) or lacks the alarm and the top bar shows the core's own count, and returns it.
  const settled = async (id, want, ms = 25000) => {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      const rows = await alarmRows();
      if (rows.some((r) => r.id === id) === want && (await count()) === rows.length) return { ok: true, n: rows.length, ids: rows.map((r) => r.id).join(',') };
      await page.waitForTimeout(300);
    }
    const rows = await alarmRows();
    return { ok: false, n: rows.length, ids: `${rows.map((r) => r.id).join(',')} / bar ${await count()}` };
  };
  // Start from a healthy board with no sensor rows.
  await rest(page, 'POST', '/rest/test/tour-sensor/action/set', { fan: 900, intrusion: false });
  const rows0 = (await rest(page, 'GET', '/rest/system/health/sensor')).body?.rows ?? [];
  check(`${fam}: sensors: the board starts with no sensor rows`, rows0.length === 0, JSON.stringify(rows0));
  await settled(`fan-stopped:${fan}`, false);
  const sl = await wmOpen({ kind: 'list', path: '/system/health/sensor-reading' });
  await visible(page, `[data-winid="${sl}"] [data-testid="list-row"]`);
  const probeRow = page.locator(`[data-winid="${sl}"] [data-row="it8786/it8786.2608/temp3"]`);
  check(`${fam}: sensors: the input with nothing on it shows no -70 C`, (await probeRow.count()) === 1 && !(await probeRow.innerText()).includes('-70'), (await probeRow.innerText().catch(() => '')).replace(/\s+/g, ' '));
  const realRow = page.locator(`[data-winid="${sl}"] [data-row="it8786/it8786.2608/temp1"]`);
  check(`${fam}: sensors: a real temperature beside it keeps its value (the control)`, (await realRow.innerText()).includes('36'));
  // The fan stops and the switch is set: two alarms.
  await rest(page, 'POST', '/rest/test/tour-sensor/action/set', { fan: 0, intrusion: true });
  const ids = async () => ((await rest(page, 'GET', '/rest/system/health')).body?.rows ?? []).map((r) => r.id).join(',');
  const f1 = await settled(`fan-stopped:${fan}`, true);
  const i1 = await settled(`sensor-alarm:${intr}`, true);
  check(`${fam}: sensors: a fan at 0 RPM and a set switch raise their alarms, and the top bar counts the core's`, f1.ok && i1.ok, i1.ids);
  const c2 = i1.n;
  // Ignore the fan from its row.
  const fanRow = page.locator(`[data-winid="${sl}"] [data-row="${fan}"]`);
  await fanRow.click({ button: 'right' });
  await visible(page, '[data-testid="context-menu"]');
  const keys = await page.locator('[data-testid="context-menu"] [data-key]').evaluateAll((els) => els.map((e) => e.getAttribute('data-key')));
  check(`${fam}: sensors: the row's menu offers Ignore this sensor`, keys.includes(`ignore-sensor:${fan}`), keys.join(','));
  await page.locator(`[data-testid="context-menu"] [data-key="ignore-sensor:${fan}"]`).click();
  check(`${fam}: sensors: it asks first, naming the sensor, in a window of its own`, (await visible(page, '[data-testid="sensor-ignore"] [data-testid="sensor-ignore-reason"]', 3000)) && (await page.getByTestId('sensor-ignore').innerText()).includes(fan) && (await page.locator('.ant-modal:visible').count()) === 0);
  await page.getByTestId('sensor-ignore-reason').fill('fanless unit');
  check(`${fam}: sensors: and nothing has changed yet`, (await count()) === c2);
  await page.getByTestId('sensor-ignore-ok').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '1', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: sensors: staging it changes nothing until it is committed`, (await page.getByTestId('pending').getAttribute('data-count')) === '1' && (await count()) === c2);
  await page.getByTestId('commit').click();
  const f2 = await settled(`fan-stopped:${fan}`, false);
  check(`${fam}: sensors: after the commit the fan's alarm is gone and the top bar is one lower, the switch's alarm stays`, f2.ok && f2.n === c2 - 1 && f2.ids.includes(`sensor-alarm:${intr}`), `${c2} to ${f2.n}: ${f2.ids}`);
  const reading = (await rest(page, 'GET', '/rest/system/health/sensor-reading')).body?.rows ?? [];
  const fr = reading.find((r) => r.sensor === fan);
  check(`${fam}: sensors: the list says it is ignored, why, and still its reading`, fr?.ignored === true && fr?.['ignore-comment'] === 'fanless unit' && fr?.value === '0', JSON.stringify(fr));
  const nrows = (await rest(page, 'GET', '/rest/system/health/sensor')).body?.rows ?? [];
  check(`${fam}: sensors: one row holds it`, nrows.length === 1 && nrows[0].ignore === true && nrows[0].comment === 'fanless unit', JSON.stringify(nrows));
  // Ignore the switch from the alarm about it.
  const al = await wmOpen({ kind: 'list', path: '/system/health' });
  await visible(page, `[data-winid="${al}"] [data-row="sensor-alarm:${intr}"]`);
  await page.locator(`[data-winid="${al}"] [data-row="sensor-alarm:${intr}"]`).click({ button: 'right' });
  await visible(page, '[data-testid="context-menu"]');
  await page.locator(`[data-testid="context-menu"] [data-key="ignore-sensor:${intr}"]`).click();
  await visible(page, '[data-testid="sensor-ignore"] [data-testid="sensor-ignore-reason"]');
  await page.getByTestId('sensor-ignore-reason').fill('no chassis switch');
  await page.getByTestId('sensor-ignore-ok').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '1', null, { timeout: 8000 }).catch(() => {});
  await page.getByTestId('commit').click();
  const i3 = await settled(`sensor-alarm:${intr}`, false);
  check(`${fam}: sensors: ignored from its alarm, the switch's alarm is gone and the top bar is one lower again`, i3.ok && i3.n === c2 - 2, `${c2} to ${i3.n}: ${i3.ids}`);
  // Un-ignore the fan from its row's window: its alarm returns.
  const fo = await wmOpen({ kind: 'object', path: '/system/health/sensor', row: fan });
  await visible(page, `[data-winid="${fo}"] [data-field="ignore"]`);
  await page.locator(`[data-winid="${fo}"] [data-field="ignore"] button[role="switch"]`).click();
  await page.locator(`[data-winid="${fo}"]`).getByTestId('form-save').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '1', null, { timeout: 8000 }).catch(() => {});
  await page.getByTestId('commit').click();
  const f4 = await settled(`fan-stopped:${fan}`, true);
  check(`${fam}: sensors: no longer ignored, the fan's alarm is back and the top bar is one higher`, f4.ok && f4.n === c2 - 1, `${c2 - 2} to ${f4.n}: ${f4.ids}`);
  // Put the board and the rows back for the next family.
  const rowsNow = (await rest(page, 'GET', '/rest/system/health/sensor')).body?.rows ?? [];
  for (const r of rowsNow) {
    await page.evaluate(async (sel) => {
      const s = await fetch('/rest/session', { headers: { 'X-Flintwall-Background': '1' } }).then((x) => x.json());
      const h = { 'X-Flintwall-CSRF': s.csrf, 'Content-Type': 'application/json' };
      const c = await fetch('/rest/candidate', { method: 'POST', headers: h, body: '{}' }).then((x) => x.json());
      await fetch(`/rest/system/health/sensor/${encodeURIComponent(sel)}`, { method: 'DELETE', headers: { ...h, 'X-Flintwall-Candidate': c.id } });
      await fetch('/rest/commit', { method: 'POST', headers: { ...h, 'X-Flintwall-Candidate': c.id }, body: '{}' });
    }, r.id);
  }
  await rest(page, 'POST', '/rest/test/tour-sensor/action/set', { fan: 900, intrusion: false });
  await settled(`fan-stopped:${fan}`, false);
  await closeAll();
  // The layout is saved after a pause: let the empty one reach ui-state, or a later login restores a window of a row that is gone.
  await page.waitForTimeout(1800);
}

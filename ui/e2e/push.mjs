// The status push in the browser (06-webui.md, Live data; A-4720, A-4737): live values come over the event socket
// with no REST reads while it is open; with the socket down the page polls, and the values keep moving; when it
// is back every read is subscribed again, once; a covered window, a paused page and a closed window end their
// subscriptions, and the log's tail is followed, not read. Every check that a thing does not happen has its control.

const rest = (page, method, path, body, candidate) =>
  page.evaluate(
    async ({ method, path, body, candidate }) => {
      const s = await fetch('/rest/session', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json());
      const headers = { Accept: 'application/json', 'X-Flintwall-Background': '1' };
      if (method !== 'GET') Object.assign(headers, { 'Content-Type': 'application/json', 'X-Flintwall-CSRF': s.csrf ?? '' });
      if (candidate) headers['X-Flintwall-Candidate'] = candidate;
      const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
      let j = null;
      try {
        j = await r.json();
      } catch {
        /* no body */
      }
      return { status: r.status, body: j };
    },
    { method, path, body, candidate },
  );

export async function pushStep(t) {
  const { fam, page, check, waitLive } = t;
  // The socket goes through the test's hands from here: passed on to the box, or refused while `blocked`.
  let blocked = false;
  const sentFrames = [];
  const gotFrames = [];
  await page.routeWebSocket(/\/rest\/events$/, (ws) => {
    if (blocked) return ws.close({ code: 1011, reason: 'blocked by the tour' });
    const server = ws.connectToServer();
    ws.onMessage((m) => {
      sentFrames.push({ at: Date.now(), m: String(m) });
      server.send(m);
    });
    server.onMessage((m) => {
      gotFrames.push({ at: Date.now(), m: String(m) });
      ws.send(m);
    });
  });
  const statusReads = [];
  const onReq = (r) => {
    const u = decodeURIComponent(r.url());
    if (r.method() === 'GET' && /\/rest\/test\/link(\/[^/?]+\/status|\?.*view=status)/.test(u)) statusReads.push({ at: Date.now(), u });
    if (r.method() === 'GET' && /\/rest\/(interface\?|system\/resource\/status|system\/health\/sensor-reading)/.test(u)) barReads.push(Date.now());
  };
  const barReads = [];
  page.on('request', onReq);
  const sent = (type, since = 0) => sentFrames.filter((f) => f.at >= since && f.m.includes(`"type":"${type}"`)).map((f) => JSON.parse(f.m));
  const got = (type, since = 0) => gotFrames.filter((f) => f.at >= since && f.m.includes(`"type":"${type}"`)).map((f) => JSON.parse(f.m)).filter((m) => m.type === type);
  const flapsShown = (win) => win.locator('[data-name="flaps"]').first().innerText().then((s) => Number((s.match(/\d+/) ?? ['-1'])[0]), () => -1);
  const flap = async () => {
    // A change of speed flaps the link in the fake kernel, which counts it in the link's status.
    const now = (await rest(page, 'GET', '/rest/test/link/ether2')).body?.speed ?? 'auto';
    const c = await rest(page, 'POST', '/rest/candidate', {});
    await rest(page, 'PATCH', '/rest/test/link/ether2', { speed: now === '1g' ? '100m' : '1g' }, c.body?.id);
    const r = await rest(page, 'POST', '/rest/commit', { message: 'tour: the push' }, c.body?.id);
    return r.status;
  };
  const waitFor = async (fn, ms) => {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      if (await fn()) return true;
      await page.waitForTimeout(200);
    }
    return false;
  };

  try {
    await page.evaluate(() => {
      window.__fw.push.off(false);
      window.__fw.wm.closeAll();
    });
    // The socket again, through the route.
    await page.evaluate(() => window.__fw.events.drop());
    check(`${fam}: push: the socket is live again through the test's route`, await waitLive(page));
    const hello = got('hello').at(-1);
    check(`${fam}: push: the hello offers status and the log's tail`, Array.isArray(hello?.push) && hello.push.includes('status') && hello.push.includes('log'), JSON.stringify(hello?.push));

    // A row's Status tab, pushed: no REST read of it for 30 s while a change still reaches it.
    await page.evaluate(() => window.__fw.wm.open({ kind: 'object', path: '/test/link', row: 'ether2' }));
    const win = page.locator('[data-testid="object-window"][data-path="/test/link"]').last();
    await win.locator('.ant-tabs-tab', { hasText: 'Status' }).click();
    const shown = await waitFor(async () => (await flapsShown(win)) >= 0, 8000);
    check(`${fam}: push: the Status tab shows the row's status`, shown);
    const t0 = Date.now();
    const f0 = await flapsShown(win);
    await page.waitForTimeout(10_000);
    const fs = await flap();
    const tc = Date.now();
    const moved = await waitFor(async () => (await flapsShown(win)) === f0 + 1, 5000);
    const after = Date.now() - tc;
    await page.waitForTimeout(Math.max(0, 30_000 - (Date.now() - t0)));
    const reads30 = statusReads.filter((r) => r.at >= t0).length;
    const subs = sent('subscribe', t0 - 15_000).flatMap((m) => m.subs).filter((s) => s.path === '/test/link/ether2/status');
    check(`${fam}: push: the Status tab subscribed to its row's status on the socket`, subs.length >= 1, JSON.stringify(subs));
    check(`${fam}: push: a change the kernel made (a flap) reaches the window`, fs === 200 && moved, `commit ${fs}, flaps ${f0} then ${await flapsShown(win)}, in ${after} ms`);
    check(`${fam}: push: and within 3 s`, moved && after <= 3000, `${after} ms`);
    const barSubs = sent('subscribe').flatMap((m) => m.subs).filter((x) => /^\/(interface|system\/resource\/status|system\/health\/sensor-reading)$/.test(x.path));
    check(`${fam}: push: the top bar's readings are subscriptions, and it reads none of them in 30 s`, barSubs.length >= 1 && barReads.filter((x) => x >= t0).length === 0, `${barSubs.map((x) => x.path).join(' ')}; ${barReads.filter((x) => x >= t0).length} reads`);
    check(`${fam}: push: with no REST read of the status in 30 s (control: the pushed frames)`, reads30 === 0 && got('status', t0).length >= 1, `${reads30} reads, ${got('status', t0).length} frames`);

    // The socket down: the window polls, and the value keeps moving.
    blocked = true;
    await page.evaluate(() => window.__fw.events.drop());
    await waitFor(async () => (await page.getByTestId('socket-state').getAttribute('data-state')) !== 'open', 5000);
    const d0 = Date.now();
    await page.waitForTimeout(4000);
    const downReads = statusReads.filter((r) => r.at >= d0).length;
    check(`${fam}: push: with the socket down the window polls its status`, downReads >= 2, `${downReads} reads in 4 s`);
    const f1 = await flapsShown(win);
    const fs2 = await flap();
    const moved2 = await waitFor(async () => (await flapsShown(win)) === f1 + 1, 6000);
    check(`${fam}: push: and a change still reaches it while the socket is down`, fs2 === 200 && moved2, `flaps ${f1} then ${await flapsShown(win)}`);

    // Back: every read subscribed again, once, and the polling stops.
    blocked = false;
    const b0 = Date.now();
    check(`${fam}: push: the socket comes back`, await waitLive(page, 20000));
    await page.waitForTimeout(2500);
    const again = sent('subscribe', b0).flatMap((m) => m.subs);
    const keys = again.map((s) => `${s.kind} ${s.path}?${s.query}`);
    const dup = keys.filter((k, i) => keys.indexOf(k) !== i);
    check(`${fam}: push: on reconnecting each read is subscribed once (no duplicate updates)`, again.some((s) => s.path === '/test/link/ether2/status') && dup.length === 0, JSON.stringify(keys));
    const pageSubs = await page.evaluate(() => window.__fw.push.subs());
    check(`${fam}: push: the page holds one subscription a read`, new Set(pageSubs.map((s) => s.key)).size === pageSubs.length && pageSubs.every((s) => s.live), JSON.stringify(pageSubs));
    const r0 = Date.now();
    await page.waitForTimeout(4000);
    check(`${fam}: push: and polls no more (control: ${downReads} reads in 4 s while down)`, statusReads.filter((r) => r.at >= r0).length === 0, String(statusReads.filter((r) => r.at >= r0).length));
    const f2 = await flapsShown(win);
    const before = got('status', Date.now()).length;
    await flap();
    const moved3 = await waitFor(async () => (await flapsShown(win)) === f2 + 1, 5000);
    await page.waitForTimeout(1500);
    const forRow = got('status', Date.now() - 8000).filter((m) => sent('subscribe', b0).flatMap((x) => x.subs).some((s) => s.id === m.id && s.path === '/test/link/ether2/status'));
    check(`${fam}: push: after it, a change arrives once`, moved3 && forRow.length >= 1 && forRow.filter((m) => m.patch).length <= 1, `${forRow.length} frames (${before} before)`);

    // A window covered by another maximised one ends its subscription; seen again, it subscribes again.
    const links = await page.evaluate(() => window.__fw.wm.open({ kind: 'list', path: '/test/link' }));
    await page.waitForTimeout(1500);
    const linkSub = () => sent('subscribe').flatMap((m) => m.subs).filter((s) => s.path === '/test/link' && /view=status/.test(s.query)).at(-1);
    const ls = linkSub();
    check(`${fam}: push: the list's live columns are a subscription by path and fields`, !!ls && /fields=/.test(ls.query), JSON.stringify(ls));
    const objId = await page.evaluate(() => {
      const w = window.__fw.wm.layout().find((x) => x.kind === 'object');
      window.__fw.wm.focus(w.id);
      window.__fw.wm.setMax(w.id, true);
      return w.id;
    });
    const c0 = Date.now();
    await page.waitForTimeout(1200);
    const unsub = sent('unsubscribe', c0 - 500).flatMap((m) => m.ids);
    check(`${fam}: push: a list wholly covered ends its subscription`, !!ls && unsub.includes(ls.id), JSON.stringify(unsub));
    await page.evaluate(({ o, l }) => {
      window.__fw.wm.setMax(o, false);
      window.__fw.wm.focus(l);
    }, { o: objId, l: links });
    await page.waitForTimeout(1200);
    const back = linkSub();
    check(`${fam}: push: and subscribes again once it is seen (the control)`, !!back && back.id !== ls?.id, JSON.stringify(back));

    // Pause: every subscription ends, and nothing is pushed; resumed, they come back.
    const p0 = Date.now();
    await page.getByTestId('live-pause').click();
    await page.waitForTimeout(1500);
    const ended = sent('unsubscribe', p0).flatMap((m) => m.ids);
    const held = await page.evaluate(() => window.__fw.push.subs());
    const g0 = Date.now();
    await flap();
    await page.waitForTimeout(2500);
    const whilePaused = got('status', g0).length;
    const q0 = Date.now();
    await page.getByTestId('live-pause').click();
    await page.waitForTimeout(2000);
    const resumed = sent('subscribe', q0).flatMap((m) => m.subs);
    check(`${fam}: push: paused, the page holds no subscription and is sent nothing`, ended.length >= 1 && held.length === 0 && whilePaused === 0, `${ended.length} ended, ${held.length} held, ${whilePaused} frames`);
    check(`${fam}: push: resumed, the windows subscribe again (the control)`, resumed.length >= 1, JSON.stringify(resumed.map((s) => s.path)));

    // The History's tail (A-4805): followed on the socket, not read once a second.
    await page.evaluate(() => {
      window.__fw.wm.closeAll();
      window.__fw.wm.open({ kind: 'firewall', path: '/firewall', arg: '{}' });
    });
    const l0 = Date.now();
    const logReads = [];
    const onLog = (r) => r.method() === 'GET' && (r.url().includes('/rest/log?') || r.url().includes('/rest/firewall/history?')) && logReads.push(Date.now());
    page.on('request', onLog);
    await page.waitForTimeout(3000);
    const logSub = sent('subscribe', l0).flatMap((m) => m.subs).find((s) => s.kind === 'history');
    check(`${fam}: push: the Firewall window follows its History on the socket`, !!logSub && logSub.path === '/firewall/history', JSON.stringify(logSub));
    const lr0 = Date.now();
    const lines0 = got('history', lr0).reduce((n, m) => n + (m.rows?.length ?? 0), 0);
    await page.waitForTimeout(8000);
    const lines = got('history', lr0).reduce((n, m) => n + (m.rows?.length ?? 0), 0) - lines0;
    const readsAfter = logReads.filter((x) => x >= lr0).length;
    const shownIds = await page.locator('[data-testid="window"][data-kind="firewall"] [data-testid="ev-row"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-key')).filter(Boolean)).catch(() => []);
    page.off('request', onLog);
    check(`${fam}: push: new rows come pushed, with no read of the history or the log for 8 s`, lines >= 3 && readsAfter === 0, `${lines} rows pushed, ${readsAfter} reads`);
    check(`${fam}: push: each line is shown once`, new Set(shownIds).size === shownIds.length, `${shownIds.length} rows`);
  } finally {
    page.off('request', onReq);
    blocked = false;
    await page.unrouteAll({ behavior: 'ignoreErrors' }).catch(() => {});
    await page.evaluate(() => window.__fw.wm.closeAll()).catch(() => {});
  }
}

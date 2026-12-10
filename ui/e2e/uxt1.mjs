// T-UI-41, part of the browser tour (A-5300 to A-5303): a display time zone for the user.
// Preferences offers the box's zone (the default), this browser's zone and any zone by search; the choice is kept for
// the user, shown at once in every window (the commit history, an alarm's status, a log line, a status "last came
// up" value), marked by a chip in the top bar where it is not the box's zone, and another user is not affected.
// The expected texts are worked out here, not read from the page: from the raw stamps the box gave, with Node's own
// formatter in another locale, and, for the instants the box cannot give (the minute a clock goes forward), from the
// zone rules written out by hand.
//
//   FLINTWALL_UI_TOUR_ONLY=uxt1 runs only this part, for working on it; it never prints TOUR PASSED.
import { pickTheme } from './theme.mjs';
import { totp } from './totp.mjs';

/** An instant (ms) as YYYY-MM-DD HH:MM:SS in a zone, by Node's formatter in the Swedish locale (a form of its own). */
const expect = (ms, zone, frac = false) => {
  const s = new Intl.DateTimeFormat('sv-SE', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).format(new Date(ms));
  return frac ? `${s}.${String(((ms % 1000) + 1000) % 1000).padStart(3, '0')}` : s;
};

// The minute the United Kingdom's clocks went forward in 2027 (01:00 UTC on 28 March), written out by hand.
const DST = '2027-03-28T01:00:00.250Z';
const DST_BEFORE = '2027-03-28T00:59:59.000Z';
const BY_HAND = { 'Europe/London': ['2027-03-28 02:00:00.250', '2027-03-28 00:59:59.000'], 'America/New_York': ['2027-03-27 21:00:00.250', '2027-03-27 20:59:59.000'], 'Asia/Tokyo': ['2027-03-28 10:00:00.250', '2027-03-28 09:59:59.000'] };

let lastCode = '';

export async function uxt1Step(t) {
  const { fam, page, check, visible, shot, cfg, open: openSession, login, done } = t;
  const wait = (ms) => page.waitForTimeout(ms);
  const ev = (f, a) => page.evaluate(f, a);
  const closeAll = () => ev(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const bg = { headers: { 'X-Flintwall-Background': '1' } };
  const api = (p) => ev(([u, h]) => fetch(u, h).then((r) => r.json()), [p, bg]);
  const csrfPost = (path, body) =>
    ev(async ([p, b]) => {
      const s = await fetch('/rest/session').then((r) => r.json());
      return (await fetch(p, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Flintwall-CSRF': s.csrf }, body: JSON.stringify(b) })).status;
    }, [path, body]);
  await ev(() => window.__fw.push.off(true));
  await closeAll();
  await pickTheme(page, 'Light');
  await page.setViewportSize({ width: 1600, height: 1000 });
  await wait(300);

  // The box's own zone, as the clock says (or the browser's where the stand-in has no clock).
  const clock = await api('/rest/system/clock').catch(() => ({}));
  const browserZone = await ev(() => Intl.DateTimeFormat().resolvedOptions().timeZone);
  const boxZone = typeof clock['time-zone-name'] === 'string' && clock['time-zone-name'] ? clock['time-zone-name'] : browserZone;

  // ------------------------------------------------------------------ what there is to read
  // 1. the commit history: the box's own newest commit (raw time from the API), and two commits with fixed instants.
  const hist = (await api('/rest/history?limit=50')).commits ?? [];
  const rawCommit = hist[0]?.time ?? '';
  const alarmName = `tz${fam.slice(2)}`;
  check(`${fam}: T-UI-41: the box has a commit with a time, and an alarm can be raised`, rawCommit !== '' && (await csrfPost('/rest/test/tour-alarm/action/raise', { name: alarmName })) === 200, rawCommit);
  const alarmId = `all-checks-down:${alarmName}`;
  const alarmRaw = await (async () => {
    const rows = (await api('/rest/system/health')).rows ?? [];
    const find = (o) => (o && typeof o === 'object' ? (typeof o.since === 'string' ? o.since : Object.values(o).map(find).find(Boolean)) : undefined);
    return find(rows.find((r) => JSON.stringify(r).includes(alarmId)));
  })();
  check(`${fam}: T-UI-41: the alarm's raw time is read from the box (${alarmRaw})`, typeof alarmRaw === 'string');
  const ethRaw = await (async () => {
    const r = await api('/rest/interface/ethernet/ether3/status');
    const find = (o) => (o && typeof o === 'object' ? (typeof o['last-link-up-time'] === 'string' ? o['last-link-up-time'] : Object.values(o).map(find).find(Boolean)) : undefined);
    return find(r);
  })();
  check(`${fam}: T-UI-41: the port's raw last-came-up time is read from the box (${ethRaw})`, typeof ethRaw === 'string');

  // The windows are opened and their times read; each read returns the page's text and what it should be.
  const reads = async (zone, label) => {
    await closeAll();
    const out = {};
    // history: a real commit, then the two fixed ones (the page is given these two by route).
    await page.route(/\/rest\/history\?limit=50(&.*)?$/, (route) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ commits: [{ rev: 902, time: DST, author: 'tour', source: 'cli', via: 'cli', message: 'after the jump', status: 'committed' }, { rev: 901, time: DST_BEFORE, author: 'tour', source: 'cli', via: 'cli', message: 'before the jump', status: 'committed' }], more: false }) }));
    let hw = await ev(() => window.__fw.wm.open({ kind: 'history', path: '/history', arg: '{}' }));
    await visible(page, '[data-testid="hist-row"]', 10000);
    await wait(300);
    out.histDst = await page.locator('[data-testid="hist-row"][data-rev="902"] td.fw-mono, [data-testid="hist-row"]:has-text("after the jump") td.fw-mono').first().innerText();
    out.histBefore = await page.locator('[data-testid="hist-row"]:has-text("before the jump") td.fw-mono').first().innerText();
    await page.unroute(/\/rest\/history\?limit=50(&.*)?$/);
    await closeAll();
    hw = await ev(() => window.__fw.wm.open({ kind: 'history', path: '/history', arg: '{}' }));
    await visible(page, '[data-testid="hist-row"]', 10000);
    await wait(500);
    const rows = await page.locator('[data-testid="hist-row"]').evaluateAll((rs) => rs.map((r) => ({ rev: r.getAttribute('data-rev'), t: r.querySelector('td.fw-mono')?.textContent ?? '' })));
    out.histReal = rows[0]?.t ?? '';
    await closeAll();
    // an alarm's detail: its since
    const aid = await ev((p) => window.__fw.wm.open(p), { kind: 'object', path: '/system/health', row: alarmId });
    await visible(page, `[data-winid="${aid}"] [data-testid="status-value"][data-name="since"]`, 10000);
    await page.waitForFunction(([i]) => /\d{4}-\d\d-\d\d/.test(document.querySelector(`[data-winid="${i}"] [data-testid="status-value"][data-name="since"]`)?.textContent ?? ''), [aid], { timeout: 10000 }).catch(() => {});
    out.alarm = (await win(aid).locator('[data-testid="status-value"][data-name="since"]').innerText()).trim();
    await closeAll();
    // a log line with the fixed instant
    const lid = await ev((a) => window.__fw.wm.open({ kind: 'logline', path: '/log', arg: a }), JSON.stringify({ raw: { id: 'tz-1', time: DST, severity: 'info', topic: 'test', event: 'tz', message: 'a line at the jump', program: 'tour', object: '' } }));
    await visible(page, `[data-winid="${lid}"] [data-testid="log-line-window"]`, 10000);
    out.log = (await win(lid).locator('.fw-ev-head .fw-note').first().innerText()).split(',')[0].trim();
    await closeAll();
    // the port's last came up
    const eid = await ev((p) => window.__fw.wm.open(p), { kind: 'object', path: '/interface/ethernet', row: 'ether3' });
    await visible(page, `[data-winid="${eid}"] .ant-tabs-tab`, 10000);
    await win(eid).locator('.ant-tabs-tab', { hasText: 'Status' }).click();
    await visible(page, `[data-winid="${eid}"] [data-testid="if-link"] [data-testid="when"]`, 10000);
    out.up = await win(eid).getByTestId('if-link').getByTestId('when').first().getAttribute('title');
    out.upRaw = await win(eid).getByTestId('if-link').getByTestId('when').first().getAttribute('datetime');
    await closeAll();
    return out;
  };

  const verify = async (zone, label) => {
    const r = await reads(zone, label);
    const hand = BY_HAND[zone];
    if (hand) {
      check(`${fam}: T-UI-41: ${label}: the commit history shows the minute the clocks went forward as ${hand[0]} (read "${r.histDst}")`, r.histDst === hand[0].slice(0, 19), r.histDst);
      check(`${fam}: T-UI-41: ${label}: and the second before as ${hand[1]} (read "${r.histBefore}")`, r.histBefore === hand[1].slice(0, 19), r.histBefore);
      check(`${fam}: T-UI-41: ${label}: a log line shows the same instant to the millisecond as ${hand[0]} (read "${r.log}")`, r.log === hand[0], r.log);
    }
    check(`${fam}: T-UI-41: ${label}: the box's own newest commit reads ${expect(Date.parse(rawCommit), zone)}`, r.histReal === expect(Date.parse(rawCommit), zone), r.histReal);
    check(`${fam}: T-UI-41: ${label}: the alarm's since reads ${expect(Date.parse(alarmRaw), zone)}`, r.alarm === expect(Date.parse(alarmRaw), zone), r.alarm);
    // The tour's port reports "26 hours ago" afresh on each read, so its stamp is the one the page carries (a few seconds after
    // the one read above, which is checked to be near it); the expectation is worked out from that stamp.
    const near = Math.abs(Date.parse(r.upRaw) - Date.parse(ethRaw)) < 120_000;
    check(`${fam}: T-UI-41: ${label}: the port's "last came up" hover reads ${expect(Date.parse(r.upRaw), zone)} (its stamp ${r.upRaw})`, near && r.up === expect(Date.parse(r.upRaw), zone), `${r.up} / ${r.upRaw}`);
    return r;
  };

  // ------------------------------------------------------------------ the default: the box's zone, no chip
  check(`${fam}: T-UI-41: by default there is no zone chip (the control: the chip is a real element that can appear)`, (await page.getByTestId('zone-chip').count()) === 0);
  const base = await verify(boxZone, `box zone (${boxZone})`);
  // The expectation is not the zone's own: a zone nine hours away reads a different clock, so a pass is not a coincidence.
  check(`${fam}: T-UI-41: control: the same instant in Asia/Tokyo is a different text`, expect(Date.parse(ethRaw), 'Asia/Tokyo') !== base.up || boxZone === 'Asia/Tokyo');

  // ------------------------------------------------------------------ choose a zone in Preferences
  await ev(() => window.__fw.wm.open({ kind: 'prefs', path: '/system/user/preferences', row: '' }));
  await visible(page, '[data-testid="prefs-window"]');
  const prefs = page.locator('[data-testid="prefs-window"]');
  check(`${fam}: T-UI-41: Preferences' Time zone section offers Box time zone, This browser's zone and Another zone`, (await prefs.getByTestId('prefs-tz-mode').innerText()).replace(/\s+/g, ' ').trim() === "Box time zone This browser's zone Another zone");
  await shot(page, `uxt1-prefs-${fam}`).catch(() => {});
  const pickZone = async (q, id) => {
    await prefs.getByTestId('prefs-tz-mode').getByText('Another zone', { exact: true }).click();
    const input = prefs.locator('#prefs-tz-input');
    await input.waitFor({ timeout: 5000 });
    await input.fill('');
    await input.fill(q);
    await page.locator(`[data-testid="tz-option"][data-value="${id}"]`).first().waitFor({ timeout: 8000 });
    await page.locator(`[data-testid="tz-option"][data-value="${id}"]`).first().click();
    await wait(600);
  };
  for (const [q, zone] of [['tokyo', 'Asia/Tokyo'], ['london', 'Europe/London'], ['new york', 'America/New_York']]) {
    await ev(() => window.__fw.wm.closeAll());
    await ev(() => window.__fw.wm.open({ kind: 'prefs', path: '/system/user/preferences', row: '' }));
    await visible(page, '[data-testid="prefs-window"]');
    await pickZone(q, zone);
    const chip = page.getByTestId('zone-chip');
    // The chip is for a zone that is not the box's: where the choice is the box's own zone there is none (the control).
    check(`${fam}: T-UI-41: choosing ${zone} ${zone === boxZone ? "which is the box's own zone shows no chip" : 'puts a chip in the top bar naming it'}`, zone === boxZone ? (await chip.count()) === 0 : (await chip.count()) === 1 && (await chip.getAttribute('data-zone')) === zone, await chip.getAttribute('data-zone').catch(() => 'none'));
    check(`${fam}: T-UI-41: Preferences says the times are shown in ${zone}`, (await page.getByTestId('prefs-tz-now').getAttribute('data-zone')) === zone);
    const stored = ((await api('/rest/system/user/ui-state')).options ?? []).filter((o) => o.startsWith('time-zone='));
    await wait(700);
    const stored2 = ((await api('/rest/system/user/ui-state')).options ?? []).filter((o) => o.startsWith('time-zone='));
    check(`${fam}: T-UI-41: the choice is kept for the user on the box (time-zone=${zone})`, stored2.length === 1 && stored2[0] === `time-zone=${zone}`, JSON.stringify([stored, stored2]));
    const r = await verify(zone, zone);
    check(`${fam}: T-UI-41: ${zone}: the times are those of the zone, not the box's (control: they differ from the box zone's where the zone's clock differs at this date, e.g. London in winter is the same as a box on GMT, and then they are the same)`, (expect(Date.parse(alarmRaw), zone) === expect(Date.parse(alarmRaw), boxZone)) ? r.alarm === base.alarm : r.alarm !== base.alarm);
  }
  await shot(page, `uxt1-london-${fam}`).catch(() => {});

  // ------------------------------------------------------------------ kept across a reload, then the browser's zone, then the box's
  await page.reload();
  await visible(page, '[data-testid="shell"]', 20000);
  await page.waitForFunction(() => document.querySelector('[data-testid="zone-chip"]'), null, { timeout: 15000 }).catch(() => {});
  check(`${fam}: T-UI-41: after a reload the choice is still America/New_York`, (await page.getByTestId('zone-chip').getAttribute('data-zone').catch(() => '')) === 'America/New_York');
  await verify('America/New_York', 'after a reload');
  await ev(() => window.__fw.wm.open({ kind: 'prefs', path: '/system/user/preferences', row: '' }));
  await visible(page, '[data-testid="prefs-window"]');
  await prefs.getByTestId('prefs-tz-mode').getByText("This browser's zone", { exact: true }).click();
  await wait(500);
  check(`${fam}: T-UI-41: "This browser's zone" follows the browser (${browserZone}); the chip shows only where that is not the box's`, (await page.getByTestId('prefs-tz-now').getAttribute('data-zone')) === browserZone && (await page.getByTestId('zone-chip').count()) === (browserZone === boxZone ? 0 : 1));
  await verify(browserZone, 'the browser zone');
  await ev(() => window.__fw.wm.open({ kind: 'prefs', path: '/system/user/preferences', row: '' }));
  await visible(page, '[data-testid="prefs-window"]');
  await prefs.getByTestId('prefs-tz-mode').getByText('Box time zone', { exact: true }).click();
  await wait(900);
  check(`${fam}: T-UI-41: Box time zone puts it back: no chip, and the stored choice is gone`, (await page.getByTestId('zone-chip').count()) === 0 && !((await api('/rest/system/user/ui-state')).options ?? []).some((o) => o.startsWith('time-zone=')));
  await verify(boxZone, 'back to the box zone');

  // ------------------------------------------------------------------ another user is not affected
  // alice chooses Tokyo; bob, in his own session, reads the box's zone and has no choice stored.
  await ev(() => window.__fw.wm.open({ kind: 'prefs', path: '/system/user/preferences', row: '' }));
  await visible(page, '[data-testid="prefs-window"]');
  await pickZone('tokyo', 'Asia/Tokyo');
  await wait(900);
  const bob = await openSession(cfg.urls[fam]);
  await login(bob.page, 'bob', cfg.password, { expect: false });
  await bob.page.locator('#fw-code').waitFor({ timeout: 10000 });
  if (!lastCode) lastCode = totp(cfg.bobTOTP);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  while (totp(cfg.bobTOTP) === lastCode) await sleep(1000);
  lastCode = totp(cfg.bobTOTP);
  await bob.page.locator('#fw-code').fill(lastCode);
  await bob.page.getByTestId('second-submit').click();
  check(`${fam}: T-UI-41: bob reaches the shell`, await visible(bob.page, '[data-testid="shell"]', 20000));
  await bob.page.waitForFunction(() => window.__fw?.wm?.restored === true, null, { timeout: 15000 }).catch(() => {});
  const bobOpts = ((await bob.page.evaluate((h) => fetch('/rest/system/user/ui-state', h).then((r) => r.json()), bg)).options ?? []).filter((o) => o.startsWith('time-zone='));
  check(`${fam}: T-UI-41: bob has no time zone choice stored, while alice's is Asia/Tokyo (the control)`, bobOpts.length === 0 && ((await api('/rest/system/user/ui-state')).options ?? []).includes('time-zone=Asia/Tokyo'), JSON.stringify(bobOpts));
  check(`${fam}: T-UI-41: bob sees no zone chip`, (await bob.page.getByTestId('zone-chip').count()) === 0);
  const lid = await bob.page.evaluate((a) => window.__fw.wm.open({ kind: 'logline', path: '/log', arg: a }), JSON.stringify({ raw: { id: 'tz-1', time: DST, severity: 'info', topic: 'test', event: 'tz', message: 'a line at the jump', program: 'tour', object: '' } }));
  await bob.page.locator(`[data-winid="${lid}"] [data-testid="log-line-window"]`).waitFor({ timeout: 10000 });
  const bobLine = (await bob.page.locator(`[data-winid="${lid}"] .fw-ev-head .fw-note`).first().innerText()).split(',')[0].trim();
  check(`${fam}: T-UI-41: bob reads the same instant in the box's zone (${expect(Date.parse(DST), boxZone, true)}), not alice's Tokyo time`, bobLine === expect(Date.parse(DST), boxZone, true) && bobLine !== BY_HAND['Asia/Tokyo'][0], bobLine);
  await done(bob, `${fam} uxt1 bob`);

  // ------------------------------------------------------------------ leave it as found
  await ev(() => window.__fw.wm.open({ kind: 'prefs', path: '/system/user/preferences', row: '' }));
  await visible(page, '[data-testid="prefs-window"]');
  await prefs.getByTestId('prefs-tz-mode').getByText('Box time zone', { exact: true }).click();
  await wait(900);
  check(`${fam}: T-UI-41: left as found: no zone chip`, (await page.getByTestId('zone-chip').count()) === 0);
  await csrfPost('/rest/system/health/action/acknowledge', { id: alarmId, comment: 'tour' });
  await closeAll();
}

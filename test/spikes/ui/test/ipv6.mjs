// IPv6 in the UI: a real share of rows, nothing clipped at normal sizes, the end of the
// address kept when a column is forced narrow, the whole address on hover and on copy.
import { mkdirSync, writeFileSync } from 'node:fs';
import { open, setMode, settle, start } from './lib.mjs';

const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd', 'antd-tanstack', 'mantine'];
mkdirSync('test/results', { recursive: true });
mkdirSync('screenshots/ipv6', { recursive: true });
const checks = [];
const check = (name, pass, detail = '') => {
  checks.push({ name, pass, detail });
  console.log(`${pass ? 'PASS' : 'FAIL'} ${name}${detail ? ` (${detail})` : ''}`);
};

const holderSel = '[data-kind="conn"] .ant-table-tbody-virtual-holder, [data-kind="conn"] .fw-grid';

// Every address on screen in the top window: is any of it clipped?
const addrReport = (page, sel = '[data-kind="conn"] .fw-addr') => page.evaluate((s) => {
  const out = { total: 0, v6: 0, full: 0, clipped: [], outside: [], titleWrong: [], textWrong: [], maxChars: 0 };
  for (const a of document.querySelectorAll(s)) {
    out.total++;
    const value = a.dataset.addr;
    out.maxChars = Math.max(out.maxChars, value.length);
    if (value.includes('::') || value.split(':').length > 3) out.v6++;
    if (/^\[?(?:[0-9a-f]{4}:|2001:db8:)(?:[0-9a-f]{4}:){5}[0-9a-f]{4}\]?/.test(value)) out.full++;
    if (a.title !== value) out.titleWrong.push(value);
    if (a.textContent !== value) out.textWrong.push(value);
    const head = a.querySelector('.fw-addr-head');
    if (head && head.scrollWidth > head.clientWidth + 1) out.clipped.push(value);
    const box = a.getBoundingClientRect();
    const cell = a.closest('.ant-table-cell, .fw-grid-cell, td').getBoundingClientRect();
    if (box.right > cell.right + 0.5) out.outside.push(value);
  }
  return out;
}, sel);

const env = await start();
for (const v of variants) {
  const s = await open(env, v, { query: 'still' });
  const { page, ctx } = s;
  page.setDefaultTimeout(8000);
  await page.waitForSelector(`${holderSel}`);

  // The data itself
  const data = await page.evaluate(() => {
    const rows = window.__spike.store.getRows();
    const addrs = rows.flatMap((r) => [r.src, r.dst]);
    const v6 = addrs.filter((a) => a.includes(':') && !/^\d+\.\d+\.\d+\.\d+:\d+$/.test(a));
    const bad6 = v6.filter((a) => !/^\[?2001:db8:/i.test(a));
    const bad4 = addrs.filter((a) => /^\d+\.\d+\./.test(a) && !/^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(a));
    const full = v6.filter((a) => /^\[?2001:db8:(?:[0-9a-f]{4}:){5}[0-9a-f]{4}\]?/.test(a));
    const fullWithPort = full.filter((a) => a.startsWith('['));
    return { rows: rows.length, share: v6.length / addrs.length, bad6: bad6.length, bad4: bad4.length, full: full.length, fullWithPort: fullWithPort.length, longest: Math.max(...addrs.map((a) => a.length)), sample: fullWithPort[0] };
  });
  check(`${v}: a good share of addresses are IPv6`, data.share > 0.3, `${(data.share * 100).toFixed(1)}%, ${data.full} at full length, ${data.fullWithPort} with a port, longest ${data.longest} chars, e.g. ${data.sample}`);
  check(`${v}: every IPv6 address is in 2001:db8::/32`, data.bad6 === 0);
  check(`${v}: every IPv4 address is in a documentation range`, data.bad4 === 0);
  check(`${v}: some are the full 39 characters, plus brackets and port`, data.longest >= 45, String(data.longest));

  for (const density of ['compact', 'comfortable']) {
    await setMode(page, 'light', density);
    await page.locator('[data-kind="conn"] [data-testid="win-max"]').click();
    await page.waitForTimeout(300);
    let worst = { total: 0, v6: 0, full: 0, clipped: [], outside: [], titleWrong: [], textWrong: [], maxChars: 0 };
    for (const top of [0, 2400, 48000, 120000]) {
      await page.evaluate(([sel, y]) => { document.querySelector(sel).scrollTop = y; }, [holderSel, top]);
      await page.waitForTimeout(150);
      const r = await addrReport(page);
      worst = { total: worst.total + r.total, v6: worst.v6 + r.v6, full: worst.full + r.full, clipped: [...worst.clipped, ...r.clipped], outside: [...worst.outside, ...r.outside], titleWrong: [...worst.titleWrong, ...r.titleWrong], textWrong: [...worst.textWrong, ...r.textWrong], maxChars: Math.max(worst.maxChars, r.maxChars) };
    }
    const hscroll = await page.evaluate((sel) => {
      const h = document.querySelector(sel);
      const cols = [...document.querySelectorAll('[data-kind="conn"] .ant-table-thead th, [data-kind="conn"] [role="columnheader"]')];
      const ws = document.querySelector('[data-kind="conn"]').getBoundingClientRect();
      const last = cols[cols.length - 1].getBoundingClientRect();
      return { lastRight: Math.round(last.right), winRight: Math.round(ws.right), scrollW: h.scrollWidth, clientW: h.clientWidth };
    }, holderSel);
    const label = `${v} ${density} maximised 1920x1080`;
    check(`${label}: no address clipped`, worst.clipped.length === 0 && worst.outside.length === 0, `${worst.total} checked, ${worst.v6} IPv6, ${worst.full} full length, longest ${worst.maxChars}; clipped ${worst.clipped.length}, outside ${worst.outside.length}`);
    check(`${label}: hover title is the whole address`, worst.titleWrong.length === 0);
    check(`${label}: all columns fit with no sideways scrolling`, hscroll.lastRight <= hscroll.winRight + 1, JSON.stringify(hscroll));
    await page.screenshot({ path: `screenshots/ipv6/${v}-${density}-max.png` });
    await page.locator('[data-kind="conn"] [data-testid="win-max"]').click();
    await page.waitForTimeout(150);
  }

  // Forced narrow: the check must see clipping (control), and the end must stay.
  await setMode(page, 'light', 'compact');
  await page.evaluate((sel) => { document.querySelector(sel).scrollTop = 0; }, holderSel);
  await page.waitForTimeout(200);
  const narrow = await page.evaluate(() => {
    const cells = [...document.querySelectorAll('[data-kind="conn"] .fw-addr[data-addr^="[2001:db8"]')].map((a) => a.closest('.ant-table-cell, .fw-grid-cell'));
    const longest = [...document.querySelectorAll('[data-kind="conn"] .fw-addr')].filter((a) => a.dataset.addr.length >= 45);
    if (!longest.length) return { none: true };
    const a = longest[0];
    const cell = a.closest('.ant-table-cell, .fw-grid-cell');
    const saved = { w: cell.style.width, f: cell.style.flex, m: cell.style.minWidth, x: cell.style.maxWidth };
    cell.style.width = '220px';
    cell.style.flex = '0 0 220px';
    cell.style.minWidth = '220px';
    cell.style.maxWidth = '220px';
    const head = a.querySelector('.fw-addr-head');
    const tail = a.querySelector('.fw-addr-tail');
    const c = cell.getBoundingClientRect();
    const t = tail.getBoundingClientRect();
    const res = { value: a.dataset.addr, tail: tail.textContent, headClipped: head.scrollWidth > head.clientWidth + 1, tailInside: t.right <= c.right + 0.5 && t.left >= c.left, title: a.title, cellW: c.width, count: cells.length };
    Object.assign(cell.style, { width: saved.w, flex: saved.f, minWidth: saved.m, maxWidth: saved.x });
    return res;
  });
  check(`${v}: forced to 220 px, the clip check does fire (control)`, narrow.headClipped === true, narrow.value);
  check(`${v}: forced to 220 px, interface ID and port stay in full`, narrow.tailInside === true, `keeps "${narrow.tail}"`);
  check(`${v}: forced to 220 px, hover still has the whole address`, narrow.title === narrow.value);

  // Copy: the real clipboard, as flex children can add newlines to copied text.
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write']);
  const copied = await page.evaluate(async () => {
    const a = [...document.querySelectorAll('[data-kind="conn"] .fw-addr')].find((x) => x.dataset.addr.length >= 45);
    const range = document.createRange();
    range.selectNodeContents(a);
    const sel = getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    const selection = sel.toString();
    document.execCommand('copy');
    const clip = await navigator.clipboard.readText();
    sel.removeAllRanges();
    return { want: a.dataset.addr, selection, clip };
  });
  check(`${v}: selected text is the exact address`, copied.selection === copied.want, JSON.stringify(copied.selection));
  check(`${v}: copied text is the exact address`, copied.clip === copied.want, JSON.stringify(copied.clip));

  // Mouse selection by double click isn't blocked by the window manager.
  const selectable = await page.evaluate(() => getComputedStyle(document.querySelector('[data-kind="conn"] .fw-addr')).userSelect);
  check(`${v}: addresses can be selected with the mouse`, selectable !== 'none', selectable);

  // Other windows
  await page.evaluate(() => {
    const { wm } = window.__spike;
    wm.closeAll();
    wm.open('log', { x: 10, y: 10, w: 1500, h: 360 });
    wm.open('routes', { x: 10, y: 380, w: 1100, h: 320 });
  });
  await page.waitForSelector('[data-kind="log"] .fw-addr');
  await page.waitForSelector('[data-kind="routes"] .fw-addr');
  for (const kind of ['log', 'routes']) {
    const r = await addrReport(page, `[data-kind="${kind}"] .fw-addr`);
    check(`${v}: ${kind} window: addresses whole`, r.clipped.length === 0 && r.outside.length === 0 && r.v6 > 0, `${r.total} checked, ${r.v6} IPv6, longest ${r.maxChars}`);
  }
  check(`${v}: no CSP violations`, s.log.csp.length === 0, String(s.log.csp.length));
  check(`${v}: no console errors`, s.log.console.length === 0, s.log.console[0] ?? '');
  await s.close();

  // Phone. The spec forces comfortable there, and the table scrolls sideways.
  const p = await open(env, v, { width: 390, height: 844, dsf: 2, query: 'still' });
  await p.page.evaluate(() => { const { wm } = window.__spike; wm.focus(wm.get()[0].id); });
  await p.page.waitForSelector(holderSel);
  await p.page.waitForTimeout(400);
  await settle(p.page);
  const phone = await addrReport(p.page);
  const docFits = await p.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
  const longestFits = await p.page.evaluate(() => {
    const a = [...document.querySelectorAll('[data-kind="conn"] .fw-addr')].sort((x, y) => y.dataset.addr.length - x.dataset.addr.length)[0];
    return { width: a.getBoundingClientRect().width, screen: innerWidth, text: a.dataset.addr };
  });
  check(`${v} phone: no address clipped`, phone.clipped.length === 0 && phone.outside.length === 0, `${phone.total} checked, ${phone.v6} IPv6`);
  check(`${v} phone: the longest address fits on one screen when scrolled to`, longestFits.width <= longestFits.screen, `${Math.round(longestFits.width)} of ${longestFits.screen} px: ${longestFits.text}`);
  check(`${v} phone: the page itself doesn't scroll sideways`, docFits);
  await p.close();
}
await env.stop();
writeFileSync('test/results/ipv6.json', JSON.stringify(checks, null, 2));
const failed = checks.filter((c) => !c.pass);
console.log(`\n${checks.length - failed.length}/${checks.length} checks passed`);
failed.forEach((f) => console.log(`FAILED ${f.name} (${f.detail})`));

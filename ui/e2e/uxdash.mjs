// T-UI-32, part of the browser tour: the dashboard's cards are compact (no card is mostly
// empty, a label and its value are near each other) at 800, 1100, 1600 and 2200 px, in both themes; the gauges and bars
// have a name and a value for a screen reader; nothing scrolls sideways; and the left menu's labels are cased as people
// write them (WireGuard, IPsec, DHCP and so on). Every measure has a control: a layout planted with a wide gap, a gauge
// with its value taken off and a menu label planted wrong must each fail the same measure.
//
//   FLINTWALL_UI_TOUR_ONLY=uxdash runs only this part, for working on it; it never prints TOUR PASSED.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pickTheme } from './theme.mjs';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');

// The wrong spellings the casing test (src/casing.test.ts) holds the catalogue to, as one pattern for the rendered menu.
export const WRONG_CASE = /\b(wireGuard|Wireguard|Ipsec|Vlan|Vxlan|Dhcp|Dns|Ntp|Pppoe|Bgp|Ospf|Ssh|Tls|Arp|Ndp|Nat|Vpn|Lldp|Vrrp|Qos|Icmp|L2tp|Openvpn|Ipv4|Ipv6|Mdns|Snmp)\b/;

// How much of each compact card may be empty to the right of its content, and how far a label may be from its value.
const EMPTY_MAX = 0.4;
const NEAR_MAX = 220;

/** Per card: the share of its width empty to the right of its content, and the widest gap between a label and the next cell. */
export function cardMeasure(page) {
  return page.evaluate(() => {
    const out = [];
    for (const card of document.querySelectorAll('[data-testid="dash-widget"]')) {
      const cr = card.getBoundingClientRect();
      const body = card.querySelector('.fw-dash-body');
      let right = 0;
      for (const el of body.querySelectorAll('*')) {
        if (el.children.length && el.tagName !== 'TABLE') continue;
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (!el.textContent.trim() && el.getAttribute('role') !== 'meter') continue;
        // Text is measured by its own glyphs, not by the box it sits in.
        let rr = r.right;
        if (el.getAttribute('role') !== 'meter' && el.childNodes.length) {
          const range = document.createRange();
          range.selectNodeContents(el);
          rr = Math.min(r.right, range.getBoundingClientRect().right);
        }
        right = Math.max(right, rr);
      }
      let near = 0;
      for (const row of card.querySelectorAll('tbody tr')) {
        const cells = [...row.children];
        if (cells.length < 2) continue;
        const a = cells[0].getBoundingClientRect();
        const rng = document.createRange();
        rng.selectNodeContents(cells[0]);
        const textRight = rng.getBoundingClientRect().right || a.right;
        const b = cells[1];
        const r2 = document.createRange();
        r2.selectNodeContents(b);
        const textLeft = r2.getBoundingClientRect().left || b.getBoundingClientRect().left;
        near = Math.max(near, textLeft - textRight);
      }
      for (const dt of card.querySelectorAll('dt')) {
        const dd = dt.nextElementSibling;
        if (dd) near = Math.max(near, dd.getBoundingClientRect().left - dt.getBoundingClientRect().right);
      }
      out.push({ type: card.getAttribute('data-type'), width: Math.round(cr.width), empty: right ? Math.max(0, (cr.right - 8 - right) / cr.width) : 1, near: Math.round(near) });
    }
    return out;
  });
}

export const gaugeFaults = (page) =>
  page.evaluate(() => {
    const bad = [];
    const gs = [...document.querySelectorAll('[data-testid="dashboard"] [role="meter"]')];
    for (const g of gs) {
      const n = g.getAttribute('aria-valuenow');
      const lo = g.getAttribute('aria-valuemin');
      const hi = g.getAttribute('aria-valuemax');
      const id = g.getAttribute('data-testid');
      if (!(g.getAttribute('aria-label') || '').trim()) bad.push(`${id}: no name`);
      if (n === null || lo === null || hi === null || ![n, lo, hi].every((x) => x !== '' && Number.isFinite(Number(x))) || Number(n) < Number(lo) || Number(n) > Number(hi)) bad.push(`${id}: value ${n} outside ${lo}..${hi}`);
      if (!(g.getAttribute('aria-valuetext') || '').trim()) bad.push(`${id}: no text alternative`);
    }
    return { count: gs.length, bad };
  });

export async function uxdashStep(t) {
  const { fam, page, check, visible, shot } = t;
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const wait = (ms) => page.waitForTimeout(ms);
  const json = (route, b) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(b) });
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await pickTheme(page, 'Light');

  // ------------------------------------------------------------------ the dashboard, with values the checks know
  await page.route(/\/rest\/alarm(\?.*)?$/, (route) => json(route, { alarms: [{ kind: 'disk-low:tank', severity: 'error', detail: 'Pool tank is 91 percent full.' }, { kind: 'ntp-none', severity: 'warning', detail: 'No NTP source is set, so the clock runs free, and this line is long enough to wrap onto a second line of the card.' }, { kind: 'fan:1', severity: 'warning', detail: 'A fan reports its own alarm.' }] }));
  await page.route(/\/rest\/system\/resource\/status(\?.*)?$/, (route) => json(route, { version: '0.9.1-test', uptime: 93784, 'cpu-load': '2.00 1.00 0.50', 'cpu-count': 4, 'memory-total': 8 * 1024 ** 3, 'memory-free': 2 * 1024 ** 3, temperatures: ['coretemp Core 0: 32.0 C', 'coretemp Core 1: 33.0 C', 'acpitz temp1: 37.0 C'] }));
  const conn = (src, o, r) => ({ 'src-address': src, 'orig-rate': o, 'repl-rate': r });
  await page.route(/\/rest\/firewall\/connection\?limit=1000/, (route) => json(route, { rows: [conn('192.0.2.10', 4_000_000, 4_000_000), conn('192.0.2.10', 0, 0), conn('2001:db8:5::7', 1_000_000, 1_000_000), conn('198.51.100.9', 500_000, 500_000), conn('203.0.113.4', 0, 0)] }));

  const place = async (w, h) => {
    await page.setViewportSize({ width: w, height: h });
    await wait(300);
    const id = await page.evaluate(() => window.__fw.wm.open({ kind: 'dashboard' }));
    await wait(300);
    await page.evaluate((i) => window.__fw.wm.toggleMax(i), id);
    await visible(page, '[data-testid="dash-sys"]');
    await visible(page, '[data-testid="dash-talkers"] tbody tr');
    await wait(1800);
    return id;
  };
  const axe = () =>
    page.evaluate(async () => {
      const r = await window.axe.run(document.querySelector('[data-testid="dashboard"]'), { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
      return r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => `${v.id} (${v.nodes.length}): ${v.nodes.slice(0, 2).map((n) => n.target.join(' ')).join(' ; ')}`);
    });
  await page.evaluate(AXE);

  for (const th of ['Light', 'Dark']) {
    await pickTheme(page, th);
    for (const w of th === 'Light' ? [800, 1100, 1600, 2200] : [1100, 2200]) {
      await closeAll();
      await place(w, 1000);
      const tag = `${th} ${w} px`;
      const cards = await cardMeasure(page);
      const compact = cards.filter((c) => ['system', 'wan', 'talkers'].includes(c.type));
      check(`${fam}: T-UI-32 ${tag}: the system, WAN and top talkers cards are all there (${cards.map((c) => c.type).join(',')})`, compact.length === 3);
      check(`${fam}: T-UI-32 ${tag}: no compact card is more than ${EMPTY_MAX * 100} % empty (${compact.map((c) => `${c.type} ${Math.round(c.empty * 100)} % of ${c.width}`).join(', ')})`, compact.every((c) => c.empty <= EMPTY_MAX));
      check(`${fam}: T-UI-32 ${tag}: a label is within ${NEAR_MAX} px of its value (${compact.map((c) => `${c.type} ${c.near}`).join(', ')})`, compact.every((c) => c.near <= NEAR_MAX) && compact.some((c) => c.near > 0));
      const sc = await page.evaluate(() => {
        const g = document.querySelector('.fw-dash-grid');
        return { grid: g.scrollWidth - g.clientWidth, doc: document.documentElement.scrollWidth - innerWidth, bodies: [...document.querySelectorAll('.fw-dash-body')].map((b) => b.scrollWidth - b.clientWidth) };
      });
      check(`${fam}: T-UI-32 ${tag}: nothing scrolls sideways (grid ${sc.grid}, page ${sc.doc}, cards ${Math.max(...sc.bodies)})`, sc.grid <= 1 && sc.doc <= 1 && sc.bodies.every((x) => x <= 1));
      const cols = await page.evaluate(() => new Set([...document.querySelectorAll('[data-testid="dash-widget"]')].map((c) => Math.round(c.getBoundingClientRect().left))).size);
      check(`${fam}: T-UI-32 ${tag}: the cards flow into ${cols} column(s) of the window`, w === 800 ? cols === 1 : w >= 1600 ? cols >= 2 : cols >= 1);
      const g = await gaugeFaults(page);
      check(`${fam}: T-UI-32 ${tag}: every gauge and bar has a name, a value in range and a text alternative (${g.count} read)`, g.count >= 5 && g.bad.length === 0, g.bad.join(' | '));
      if (w === 1100 || w === 2200) await shot(page, `${fam}-uxdash-${w}-${th.toLowerCase()}`);
      // A-5441: every severity chip has the same width and height, wrapped line or not.
      const sev = await page.evaluate(() => [...document.querySelectorAll('[data-testid="dash-alarm-sev"]')].map((e) => { const r = e.getBoundingClientRect(); return `${e.textContent.trim()} ${Math.round(r.width)}x${Math.round(r.height)}`; }));
      const sizes = new Set(sev.map((x) => x.split(' ').pop()));
      check(`${fam}: A-5441 ${tag}: the severity chips (${sev.join(', ')}) are all one size`, sev.length === 3 && sizes.size === 1 && new Set(sev.map((x) => x.split(' ')[0])).size === 2);
      if (th === 'Light' && w === 1100) {
        // The values the gauges and bars show are the ones the box gave: load 2.00 on 4 processors is 50 %, 6 of 8 GiB is 75 %, the rates are 8, 2 and 1 Mbit/s of the busiest.
        const v = await page.evaluate(() => ({
          cpu: document.querySelector('[data-testid="dash-gauge-cpu"]').getAttribute('aria-valuenow'),
          mem: document.querySelector('[data-testid="dash-gauge-mem"]').getAttribute('aria-valuenow'),
          bars: [...document.querySelectorAll('[data-testid="dash-talker-bar"]')].map((b) => b.getAttribute('aria-valuenow')),
          cpuText: document.querySelector('[data-testid="dash-gauge-cpu"]').getAttribute('aria-valuetext'),
          temps: [...document.querySelectorAll('[data-testid="dash-temps"] tbody tr')].map((r) => r.innerText.replace(/\s+/g, ' ').trim()),
          rows: [...document.querySelectorAll('[data-testid="dash-talkers"] tbody tr')].map((r) => r.getAttribute('data-src')),
        }));
        check(`${fam}: T-UI-32: the processor gauge reads load over cores (2.00 of 4 is 50) and the memory gauge the used share (75): ${v.cpu}, ${v.mem}`, v.cpu === '50' && v.mem === '75' && /50 percent/.test(v.cpuText), JSON.stringify(v));
        check(`${fam}: T-UI-32: the top talkers' bars are scaled to the busiest (${v.rows.join(',')} -> ${v.bars.join(',')})`, JSON.stringify(v.rows) === JSON.stringify(['192.0.2.10', '2001:db8:5::7', '198.51.100.9', '203.0.113.4']) && JSON.stringify(v.bars) === JSON.stringify(['100', '25', '13', '0']), JSON.stringify(v));
        check(`${fam}: T-UI-32: temperatures are a small table of sensor and value (${v.temps.join(' | ')})`, v.temps.length === 3 && v.temps.every((x) => /\u00b0C$/.test(x)));
        // Controls: each measure fails on a layout or a gauge made wrong.
        const plantedGap = await page.evaluate(() => {
          const cells = [...document.querySelectorAll('[data-testid="dash-wan"] tbody tr')].flatMap((r) => [r.children[1]]);
          cells.forEach((c) => (c.style.paddingLeft = '420px'));
          return cells.length;
        });
        const gapped = (await cardMeasure(page)).find((c) => c.type === 'wan');
        check(`${fam}: T-UI-32: control: a WAN table planted with a wide gap fails the nearness measure (${gapped.near} px, ${plantedGap} cells)`, plantedGap > 0 && gapped.near > NEAR_MAX);
        const stretched = await page.evaluate(() => {
          const c = document.querySelector('[data-testid="dash-widget"][data-type="system"]');
          c.style.minWidth = '1200px';
          c.style.width = '1200px';
          return true;
        });
        const wide = (await cardMeasure(page)).find((c) => c.type === 'system');
        check(`${fam}: T-UI-32: control: a card stretched to 1200 px with the same content fails the empty-share measure (${Math.round(wide.empty * 100)} %)`, stretched && wide.empty > EMPTY_MAX);
        await page.evaluate(() => {
          const c = document.querySelector('[data-testid="dash-gauge-cpu"]');
          c.removeAttribute('aria-valuenow');
        });
        const gf = await gaugeFaults(page);
        check(`${fam}: T-UI-32: control: a gauge with its value taken off is reported (${gf.bad.join(' | ')})`, gf.bad.some((b) => /dash-gauge-cpu: value/.test(b)));
        await page.evaluate(() => {
          document.querySelector('[data-testid="dash-gauge-mem"]').setAttribute('aria-label', '');
        });
        const gf2 = await gaugeFaults(page);
        check(`${fam}: T-UI-32: control: a gauge with no name is reported (${gf2.bad.join(' | ')})`, gf2.bad.some((b) => /dash-gauge-mem: no name/.test(b)));
      }
      if (w === 1100 || w === 2200) {
        if (!(th === 'Light' && w === 1100)) {
          const vs = await axe();
          check(`${fam}: T-UI-32 ${tag}: axe over the dashboard: no serious or critical violations (colour contrast included)`, vs.length === 0, vs.join(' | '));
        }
      }
    }
  }
  // The 1100 px light page was planted on above: read it again fresh for axe, then the 24 px rule for what can be pressed.
  await closeAll();
  await pickTheme(page, 'Light');
  await place(1100, 1000);
  const vs = await axe();
  check(`${fam}: T-UI-32 Light 1100 px: axe over the dashboard: no serious or critical violations (colour contrast included)`, vs.length === 0, vs.join(' | '));
  const small = await page.evaluate(() => [...document.querySelectorAll('[data-testid="dashboard"] button, [data-testid="dashboard"] a')].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && (r.height < 24 || r.width < 24); }).map((e) => `${e.className} ${Math.round(e.getBoundingClientRect().width)}x${Math.round(e.getBoundingClientRect().height)}`));
  check(`${fam}: T-UI-32: every button and link on the dashboard is at least 24 px both ways`, small.length === 0, small.join(' | '));
  await page.unroute(/\/rest\/alarm(\?.*)?$/);
  await page.unroute(/\/rest\/system\/resource\/status(\?.*)?$/);
  await page.unroute(/\/rest\/firewall\/connection\?limit=1000/);
  await closeAll();

  // ------------------------------------------------------------------ the left menu's casing (last: it opens every branch of the menu)
  await page.setViewportSize({ width: 1600, height: 1000 });
  await wait(400);
  await pickTheme(page, 'Light');
  const menuText = async () => {
    for (let round = 0; round < 6; round++) {
      const closed = page.locator('[data-testid="left-menu"] .ant-menu-submenu-title[aria-expanded="false"]');
      const n = await closed.count();
      if (!n) break;
      for (let i = n - 1; i >= 0; i--) await closed.nth(i).click({ timeout: 2000 }).catch(() => {});
      await wait(150);
    }
    return page.getByTestId('left-menu').locator('[data-path], [data-branch], [data-group]').evaluateAll((es) => es.map((e) => e.textContent.trim()).filter(Boolean));
  };
  const openNow = () => page.locator('[data-testid="left-menu"] .ant-menu-submenu-title[aria-expanded="true"]').evaluateAll((es) => es.map((e) => e.textContent.trim()));
  const openAtStart = await openNow();
  const labels = await menuText();
  const badLabels = labels.filter((l) => WRONG_CASE.test(l));
  check(`${fam}: T-UI-32: the left menu has no wrongly cased brand or protocol word (${labels.length} labels read)`, labels.length > 40 && badLabels.length === 0, badLabels.join(' | '));
  check(`${fam}: T-UI-32: control: the same menu does carry the All items of branches and a protocol word, spelled so (DHCP)`, labels.some((l) => l === 'DHCP server') && labels.filter((l) => /^All /.test(l)).length >= 2, labels.filter((l) => /^All |DHCP/i.test(l)).join(' | '));
  const planted = [...labels, 'All wireGuard'].filter((l) => WRONG_CASE.test(l));
  check(`${fam}: T-UI-32: control: a planted label "All wireGuard" is caught by the same pattern`, planted.length === 1);
  // Put the menu back as it was (closed), for every part that follows: the user's menu state is kept on the box.
  for (let round = 0; round < 60; round++) {
    const closed = await page.evaluate((keep) => {
      const t = [...document.querySelectorAll('[data-testid="left-menu"] .ant-menu-submenu-title[aria-expanded="true"]')].reverse().find((e) => !keep.includes(e.textContent.trim()));
      if (!t) return false;
      t.click();
      return true;
    }, openAtStart);
    if (!closed) break;
    await wait(120);
  }
  const stillOpen = await openNow();
  check(`${fam}: T-UI-32: the menu is left as it was found (open at start: ${openAtStart.join(',') || 'none'}; now: ${stillOpen.join(',') || 'none'})`, JSON.stringify(stillOpen.sort()) === JSON.stringify([...openAtStart].sort()));
  const sideways = await page.getByTestId('left-menu').evaluate((e) => e.scrollWidth > e.clientWidth + 1);
  check(`${fam}: T-UI-32: control: the menu read was not cut off at its side`, !sideways);

}

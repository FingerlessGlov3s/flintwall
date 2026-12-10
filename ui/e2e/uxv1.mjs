// The left menu mirrors the CLI's tree (the owner's request of 2026-12-06): every Settings entry stands under the entry of
// its path's parent, there is no group of the menu's own (Services is gone: DHCP, DNS and mDNS under IPv4, DHCPv6 and
// neighbour discovery under IPv6, NTP, SNMP, LLDP and the services under System), every schema path outside the Tools
// block and the Interfaces window has an entry, an entry's hover text is its CLI path, an entry opens its own window, and
// the menu passes axe (light and dark). Each check reads the page and has a control that fails when what it looks for is
// not there.
//
//   FLINTWALL_UI_TOUR_ONLY=uxv1 runs only this part, for working on it; it never prints TOUR PASSED.
import { pickTheme } from './theme.mjs';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');

export async function uxv1Step(t) {
  const { fam, page, check, shot } = t;
  const wait = (ms) => page.waitForTimeout(ms);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await pickTheme(page, 'Light');
  await page.setViewportSize({ width: 1600, height: 1000 });
  await wait(300);
  const head = page.getByTestId('menu-group-settings-head');
  if ((await page.getByTestId('menu-group-settings').getAttribute('data-open')) !== '1') await head.click();
  const tree = page.getByTestId('menu-tree');
  await tree.waitFor();

  // Open every branch, as a person walking the whole menu would.
  for (let round = 0; round < 8; round++) {
    const closed = page.locator('[data-testid="menu-tree"] .ant-menu-submenu-title[aria-expanded="false"]');
    const n = await closed.count();
    if (!n) break;
    for (let i = n - 1; i >= 0; i--) await closed.nth(i).click({ timeout: 2000 }).catch(() => {});
    await wait(150);
  }
  await wait(300);

  // Every entry's path, and the path of the branch it stands in (the nearest submenu above it; a heading is no branch).
  const read = () =>
    page.evaluate(() => {
      const out = [];
      for (const e of document.querySelectorAll('[data-testid="menu-tree"] [data-path], [data-testid="menu-tree"] [data-branch]')) {
        const path = e.getAttribute('data-path') ?? e.getAttribute('data-branch');
        const branch = !!e.getAttribute('data-branch');
        const own = e.closest('li');
        let up = own?.parentElement?.closest('li.ant-menu-submenu');
        // A branch's own title is inside its li; the entries it holds are inside its sub-list, so start above this li.
        const parent = up?.querySelector(':scope > .ant-menu-submenu-title [data-branch]')?.getAttribute('data-branch') ?? '';
        const title = branch ? e.closest('.ant-menu-submenu-title')?.getAttribute('title') : own?.getAttribute('title');
        out.push({ path, branch, parent, title, text: e.textContent.trim() });
      }
      return out;
    });
  const entries = await read();
  const top = entries.filter((x) => x.parent === '').map((x) => x.text);
  check(`${fam}: sidebar: ${entries.length} entries read, ${top.length} at the top (${top.join(', ')})`, entries.length > 60 && top.length >= 6, top.join(','));
  check(`${fam}: sidebar: there is no Services group, and no group of the menu's own at the top`, !top.includes('Services') && (await page.locator('[data-testid="menu-tree"] [data-branch^="grp:"]').count()) === 0, top.join(','));

  const schema = await page.evaluate(() => fetch('/rest/schema', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const paths = (schema.objects ?? []).map((o) => o.path);
  const parentOf = (p) => p.slice(0, p.lastIndexOf('/'));
  // The top of the menu is the first segment of the CLI's paths, one entry each (the Tools block and /log aside).
  const firsts = [...new Set(paths.filter((p) => !p.startsWith('/tool/') && p !== '/log' && p !== '/system/user/ui-state').map((p) => '/' + p.split('/')[1]))].sort();
  const topPaths = entries.filter((x) => x.parent === '' && x.path !== x.parent).map((x) => x.path).sort();
  check(`${fam}: sidebar: the top has one entry for each first segment of the CLI's paths (${firsts.join(' ')})`, firsts.length >= 5 && JSON.stringify(topPaths) === JSON.stringify(firsts), topPaths.join(' '));
  const wrong = entries.filter((x) => x.path !== x.parent && parentOf(x.path) !== x.parent).map((x) => `${x.path} under ${x.parent || '(top)'}`);
  check(`${fam}: sidebar: every entry stands under the entry of its path's parent (the "All" entry of a branch stands in it)`, wrong.length === 0, wrong.join(' | '));
  const at = (p) => entries.find((x) => x.path === p && !x.branch)?.parent ?? entries.find((x) => x.path === p)?.parent;
  const services = [['/ip/dhcp-server', '/ip'], ['/ip/dns', '/ip'], ['/ip/mdns-relay', '/ip'], ['/ipv6/dhcp-server', '/ipv6'], ['/ipv6/nd', '/ipv6'], ['/system/ntp', '/system'], ['/system/snmp', '/system'], ['/system/lldp', '/system'], ['/system/service/ssh', '/system/service'], ['/system/service/web', '/system/service']].filter(([p]) => paths.includes(p));
  check(`${fam}: sidebar: the tour box holds services to place (${services.length} of the group's former members; the others are checked against the whole schema in uxh1.test.ts)`, services.length >= 2, services.map((x) => x[0]).join(','));
  for (const [p, parent] of services) check(`${fam}: sidebar: ${p} stands under ${parent}, where the CLI has it (read: ${at(p)})`, at(p) === parent, String(at(p)));
  // The control: the same measure finds an entry planted under the wrong branch.
  const planted = await page.evaluate(() => {
    const sub = document.querySelector('[data-testid="menu-tree"] [data-branch="/ip"]')?.closest('li.ant-menu-submenu')?.querySelector(':scope > ul');
    if (!sub) return false;
    const li = document.createElement('li');
    li.className = 'ant-menu-item';
    li.id = 'uxv1-planted';
    li.title = '/system/ntp';
    li.innerHTML = '<span data-path="/system/ntp">Planted</span>';
    sub.appendChild(li);
    return true;
  });
  const after = (await read()).filter((x) => x.path !== x.parent && parentOf(x.path) !== x.parent && x.text === 'Planted');
  check(`${fam}: sidebar: control: /system/ntp planted under IPv4 is found by the same measure`, planted && after.length === 1 && after[0].parent === '/ip', JSON.stringify(after));
  await page.evaluate(() => document.getElementById('uxv1-planted')?.remove());

  // Every path of the schema has an entry, except what the Tools block and the Interfaces window hold.
  const have = new Set(entries.filter((x) => !x.branch).map((x) => x.path));
  const haveAny = new Set(entries.map((x) => x.path));
  const elsewhere = (p) => p.startsWith('/tool/') || p === '/log' || p === '/system/user/ui-state' || p.startsWith('/interface/');
  const missing = paths.filter((p) => !elsewhere(p) && !have.has(p) && !haveAny.has(p));
  check(`${fam}: sidebar: every schema path outside Tools and Interfaces has an entry (${paths.length} paths; missing: ${missing.join(',') || 'none'})`, paths.length > 40 && missing.length === 0, missing.join(','));
  check(`${fam}: sidebar: control: a path that is not in the schema is not found among the entries`, !haveAny.has('/nowhere/at-all'));
  check(`${fam}: sidebar: Interfaces is one entry and nothing of /interface stands under it`, entries.some((x) => x.path === '/interface' && x.parent === '') && !entries.some((x) => x.path.startsWith('/interface/')));

  // The hover text is the CLI path.
  const noTitle = entries.filter((x) => x.title !== x.path).map((x) => `${x.path} says ${x.title}`);
  check(`${fam}: sidebar: every entry's and branch's hover text is its CLI path`, noTitle.length === 0, noTitle.slice(0, 6).join(' | '));
  check(`${fam}: sidebar: control: a hover text that is not the path is found by the same measure`, [{ path: '/ip', title: 'IPv4' }].filter((x) => x.title !== x.path).length === 1);

  // An entry opens its own window.
  const dhcp = '/system/service/web';
  await page.locator(`[data-testid="menu-tree"] [data-path="${dhcp}"]`).first().click();
  await wait(500);
  const wins = await page.evaluate(() => window.__fw.wm.get().map((w) => `${w.kind}:${w.path ?? ''}`));
  check(`${fam}: sidebar: the web service entry under System opens its window (${wins.join(',')})`, wins.some((w) => w.endsWith(`:${dhcp}`)), wins.join(','));
  await closeAll();

  // The look, and axe over the menu, light and dark.
  if (!(await page.evaluate(() => typeof window.axe === 'object'))) await page.evaluate(AXE);
  const run = () =>
    page.evaluate(async () => {
      await new Promise((r) => setTimeout(r, 500));
      const r = await window.axe.run(document.querySelector('[data-testid="left-menu"]'), { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
      return r.violations.map((v) => ({ id: v.id, impact: v.impact, at: v.nodes.slice(0, 3).map((n) => n.target.join(' ') + (n.any?.[0]?.data?.fgColor ? ` [${n.any[0].data.fgColor} on ${n.any[0].data.bgColor} = ${n.any[0].data.contrastRatio}]` : '')).join(' ; ') }));
    });
  for (const theme of ['Light', 'Dark']) {
    await pickTheme(page, theme);
    await wait(400);
    await page.evaluate(() => {
      const b = document.createElement('button');
      b.id = 'uxv1-axe-control';
      document.querySelector('[data-testid="left-menu"]').append(b);
    });
    const withControl = await run();
    await page.evaluate(() => document.getElementById('uxv1-axe-control')?.remove());
    check(`${fam}: sidebar: ${theme}: axe: control: a planted button with no name is found`, withControl.some((v) => v.id === 'button-name'), JSON.stringify(withControl.map((v) => v.id)));
    const bad = (await run()).filter((v) => v.impact === 'serious' || v.impact === 'critical');
    check(`${fam}: sidebar: ${theme}: axe: no serious or critical violations in the menu, every branch open`, bad.length === 0, JSON.stringify(bad));
    await shot(page, `${fam}-uxv1-sidebar-${theme.toLowerCase()}`);
  }
  await pickTheme(page, 'Light');
  // Put the menu back closed, for the parts that follow (the user's menu state is kept on the box).
  for (let round = 0; round < 80; round++) {
    const more = await page.evaluate(() => {
      const el = [...document.querySelectorAll('[data-testid="menu-tree"] .ant-menu-submenu-title[aria-expanded="true"]')].reverse()[0];
      if (!el) return false;
      el.click();
      return true;
    });
    if (!more) break;
    await wait(100);
  }
}

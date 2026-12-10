// The accessibility sweep over the generated windows and the states that once failed it (T-UI-21; A-4830 to A-4836):
// the Status tab of an object window, the time zone field once it holds a value (its clear icon), an empty list, the
// alarm list's Actions button and the alias lookup's chips, each alone and then one after another (the findings of
// they came in a sweep, not alone), in a window and maximised, light and dark. axe at WCAG 2.0 to 2.2 AA;
// every serious or critical finding fails, and a planted button with no name is found first (the control). A
// colour finding prints the pair, from the rendered styles, so a fix is made to the token.
//
//   FLINTWALL_UI_TOUR_ONLY=axe runs only this part, for working on it; it never prints TOUR PASSED.

import { pressAction } from './actions.mjs';
import { pickTheme } from './theme.mjs';
import { RES, SENSORS } from './uxu5.mjs';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const AXE = readFileSync(join(import.meta.dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');

export async function axeSweepStep(t) {
  const { fam, page, check, visible } = t;
  const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const theme = (name) => pickTheme(page, name);
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const rest = (path) =>
    page.evaluate(async (p) => {
      const r = await fetch(p, { headers: { Accept: 'application/json', 'X-Flintwall-Background': '1' } });
      return r.json().catch(() => null);
    }, path);
  await page.setViewportSize({ width: 1600, height: 900 });
  // The resources window and an addon's route (U5, A-5160 and A-5163) are scanned with values the checks know.
  await page.evaluate(() => window.__fw.push.off(true));
  page.__fwAllow404 = [...(page.__fwAllow404 ?? []), '/rest/test/route/'];
  await page.route(/\/rest\/system\/resource\/status(\?.*)?$/, (route) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(RES) }));
  await page.route(/\/rest\/system\/health\/sensor-reading/, (route) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ rows: SENSORS }) }));
  if (!(await page.evaluate(() => typeof window.axe === 'object'))) await page.evaluate(AXE);
  const run = (sel) =>
    page.evaluate(async (s) => {
      // A colour in the middle of a transition is not the colour the page rests in: wait for the animations to end.
      await Promise.race([Promise.all(document.getAnimations().filter((a) => a.effect?.getComputedTiming().iterations !== Infinity).map((a) => a.finished.catch(() => {}))), new Promise((r) => setTimeout(r, 2000))]);
      await new Promise((r) => setTimeout(r, 400));
      const root = document.querySelector(s);
      if (!root) return null;
      const r = await window.axe.run(root, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] }, resultTypes: ['violations'] });
      return r.violations.map((v) => ({
        id: v.id,
        impact: v.impact,
        at: v.nodes
          .slice(0, 3)
          .map((n) => {
            const d = n.any?.[0]?.data;
            const pair = d && d.fgColor ? ` [${d.fgColor} on ${d.bgColor} = ${d.contrastRatio}, ${d.fontSize}]` : '';
            const why = !pair && n.any?.[0]?.message ? ` (${n.any[0].message.slice(0, 160)})` : '';
            return n.target.join(' ') + pair + why;
          })
          .join(' ; '),
      }));
    }, sel);
  // The planted control: a button with no name inside what is scanned is found first.
  const control = async (sel, tag) => {
    await page.evaluate((s) => {
      const b = document.createElement('button');
      b.id = 'fw-axe-control-s';
      document.querySelector(s).append(b);
    }, sel);
    const r = await run(sel);
    if (!r) console.log(`axe: nothing found at ${sel}`);
    await page.evaluate(() => document.getElementById('fw-axe-control-s')?.remove());
    check(`${tag}: axe: control: a planted button with no name is found`, !!r && r.some((v) => v.id === 'button-name'), JSON.stringify(r?.map((v) => v.id)));
  };
  const scan = async (sel, tag) => {
    await control(sel, tag);
    const r = (await run(sel))?.filter((v) => v.impact === 'serious' || v.impact === 'critical');
    check(`${tag}: axe: no serious or critical violations`, !!r && r.length === 0, JSON.stringify(r));
  };

  // What there is to scan. Each opens its window and leaves it in the state to scan; every window is opened afresh
  // for a scan and the lot is run again in one go, as the lab found them in the sweep.
  const ruleRows = (await rest('/rest/firewall/rule'))?.rows ?? [];
  const ruleId = ruleRows[0]?.id ?? '';
  check(`${fam}: sweep: the tour box has a rule to open`, !!ruleId, JSON.stringify(ruleRows.slice(0, 1)));
  const status = async (id) => {
    await win(id).getByRole('tab', { name: 'Status' }).click();
    await page.waitForTimeout(500);
  };
  const specs = [
    {
      name: 'time zone window, field holding a value',
      open: async () => {
        const id = await open({ kind: 'object', path: '/system/clock', row: '' });
        await visible(page, `[data-winid="${id}"] [data-field="time-zone-name"] [data-testid="tz-picker"]`);
        const input = win(id).locator('[data-field="time-zone-name"] input').first();
        if (!(await input.inputValue())) {
          await input.click();
          await page.keyboard.type('london');
          await page.waitForTimeout(500);
          await page.locator('[data-testid="tz-option"][data-value="Europe/London"]').click();
        }
        check(`${fam}: sweep: the time zone field holds a value, so its clear icon is there`, (await input.inputValue()) !== '');
        return id;
      },
    },
    {
      name: 'time zone window, Status tab',
      open: async () => {
        const id = await open({ kind: 'object', path: '/system/clock', row: '' });
        await status(id);
        return id;
      },
    },
    {
      name: 'rule window, Status tab',
      open: async () => {
        const id = await open({ kind: 'object', path: '/firewall/rule', row: ruleId });
        await visible(page, `[data-winid="${id}"] [data-testid="form"], [data-winid="${id}"] [data-testid="field"]`);
        await status(id);
        return id;
      },
    },
    {
      name: 'disk window, Status tab',
      open: async () => {
        const id = await open({ kind: 'object', path: '/system/disk', row: '' });
        await status(id);
        return id;
      },
    },
    {
      name: 'resources window',
      open: async () => {
        const id = await open({ kind: 'object', path: '/system/resource', row: '' });
        await visible(page, `[data-winid="${id}"] [data-testid="resource-status"]`);
        await page.waitForTimeout(600);
        return id;
      },
    },
    {
      name: 'an Ethernet port window, Status tab (cards, offloads open)',
      open: async () => {
        const id = await open({ kind: 'object', path: '/interface/ethernet', row: 'ether3' });
        await status(id);
        await visible(page, `[data-winid="${id}"] [data-testid="if-queues"]`);
        await win(id).getByTestId('if-offloads-details').locator('summary').click();
        await page.mouse.move(1500, 880);
        return id;
      },
    },
    {
      name: 'an addon route window (read-only, made by an addon)',
      open: async () => {
        const id = await open({ kind: 'object', path: '/test/route', row: fam === 'IPv6' ? 'dyn-route-v6' : 'dyn-route-v4' });
        await visible(page, `[data-winid="${id}"] [data-testid="row-published"]`);
        // The pointer left where the last click was can sit on this window's tab, and a hovered tab is another colour: move it off.
        await page.mouse.move(1500, 880);
        return id;
      },
    },
    {
      name: 'an empty list',
      open: async () => {
        const id = await open({ kind: 'list', path: '/firewall/mangle' });
        await page.waitForTimeout(700);
        const rows = await win(id).locator('[data-testid="list-row"]').count();
        check(`${fam}: sweep: the list is empty (control: a list with rows has some)`, rows === 0, String(rows));
        return id;
      },
    },
    {
      name: 'alarm list',
      open: async () => {
        const id = await open({ kind: 'list', path: '/system/health' });
        await page.waitForTimeout(700);
        return id;
      },
    },
    {
      name: 'rule list (control: rows)',
      open: async () => {
        const id = await open({ kind: 'list', path: '/firewall/rule' });
        await page.waitForTimeout(700);
        return id;
      },
    },
  ];
  const lookup = async () => {
    const list = await open({ kind: 'list', path: '/firewall/alias-list' });
    await pressAction(page.locator(`[data-testid="window"][data-winid="${list}"]`), 'lookup');
    const look = page.locator('[data-testid="action-panel"][data-action="lookup"]');
    await visible(page, '[data-testid="action-panel"][data-action="lookup"]');
    await look.locator('[data-testid="field"][data-field="address"] input').fill(fam === 'IPv6' ? '2001:db8:100::20' : '198.51.100.21');
    await page.getByTestId('action-run').click();
    await visible(page, '[data-testid="action-panel"] [data-testid="data-aliases"] [data-alias="lab"]', 8000);
  };

  // The rule form's Logging section opens on a rule in a stateless pair however its window was opened: by the row's id, as
  // a list's double-click does, or by its name, as a script or a link does (A-4836). A rule that is not stateless is the
  // control: closed both ways.
  {
    await closeAll();
    const rows = (await rest('/rest/firewall/rule'))?.rows ?? [];
    const by = (name) => rows.find((r) => r.name === name);
    for (const [name, want] of [['dns-v6', 'yes'], ['web-out', 'no']]) {
      const r = by(name);
      check(`${fam}: logging: the tour box has the rule ${name}`, !!r, JSON.stringify(rows.map((x) => x.name)));
      for (const how of ['id', 'name']) {
        await closeAll();
        const id = await open({ kind: 'object', path: '/firewall/rule', row: how === 'id' ? r?.id : name });
        await visible(page, `[data-winid="${id}"] [data-testid="section"][data-group="Logging"]`);
        const got = await page
          .waitForFunction(([i, w]) => document.querySelector(`[data-winid="${i}"] [data-testid="section"][data-group="Logging"]`)?.getAttribute('data-open') === w, [id, want], { timeout: 6000 })
          .then(() => want, () => 'not ' + want);
        check(`${fam}: logging: the Logging section of ${name}, opened by its ${how}, is ${want === 'yes' ? 'open' : 'closed'}`, got === want, got);
      }
    }
    await closeAll();
  }

  if (process.env.AXE_LOGGING_ONLY) return;
  for (const th of ['Light', 'Dark']) {
    await theme(th);
    for (const maxed of [false, true]) {
      const mode = maxed ? 'maximised' : 'window';
      // The sweep: one window after another, none closed between (a state left by one is what the next is scanned in).
      await closeAll();
      for (const s of specs) {
        const id = await s.open();
        if (maxed) await page.evaluate((i) => window.__fw.wm.setMax(i, true), id);
        await page.waitForTimeout(300);
        await scan(`[data-testid="window"][data-winid="${id}"]`, `${fam} ${th} ${mode}: ${s.name}, in the sweep`);
      }
      // Each alone.
      for (const s of specs) {
        await closeAll();
        const id = await s.open();
        if (maxed) await page.evaluate((i) => window.__fw.wm.setMax(i, true), id);
        await page.waitForTimeout(300);
        await scan(`[data-testid="window"][data-winid="${id}"]`, `${fam} ${th} ${mode}: ${s.name}, alone`);
      }
    }
    await closeAll();
    await lookup();
    await scan('[data-testid="action-panel"][data-action="lookup"]', `${fam} ${th}: alias lookup result`);
    await page.keyboard.press('Escape');
    await page.locator('[data-testid="action-panel"]').first().waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
    await closeAll();
  }
  await theme('Light');
  await closeAll();
}

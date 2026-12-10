// T-UI-42.
import { pickTheme } from './theme.mjs';

// The health list's own Acknowledge and Unacknowledge (A-5460): toolbar buttons and right-click items that act on the
// selected alarms with the id taken from the row, the one that applies to the row's state, several rows at once, and
// neither for a user who may only read. Each check reads the core's own state (the alarm's acknowledged flag through
// REST) and has a control.
//
//   FLINTWALL_UI_TOUR_ONLY=uxhl1 runs only this part, for working on it; it never prints TOUR PASSED.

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

export async function uxhl1Step(t) {
  const { fam, page, check, visible } = t;
  const wmOpen = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
  const fan = 'it8786/it8786.2608/fan1';
  const intr = 'it8786/it8786.2608/intrusion0';
  const A = `fan-stopped:${fan}`;
  const B = `sensor-alarm:${intr}`;
  const flag = async (id) => ((await rest(page, 'GET', '/rest/system/health')).body?.rows ?? []).find((r) => r.id === id)?.acknowledged === true;
  const waitFlag = async (id, want, ms = 8000) => {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      if ((await flag(id)) === want) return true;
      await page.waitForTimeout(250);
    }
    return false;
  };
  await page.setViewportSize({ width: 1600, height: 900 });
  await page.evaluate(() => window.__fw.wm.closeAll());
  await rest(page, 'POST', '/rest/test/tour-sensor/action/set', { fan: 0, intrusion: true });
  const raised = async () => {
    const end = Date.now() + 25000;
    while (Date.now() < end) {
      const ids = ((await rest(page, 'GET', '/rest/system/health')).body?.rows ?? []).map((r) => r.id);
      if (ids.includes(A) && ids.includes(B)) return true;
      await page.waitForTimeout(300);
    }
    return false;
  };
  check(`${fam}: ack: two alarms are raised to work on`, await raised());
  const win = await wmOpen({ kind: 'list', path: '/system/health' });
  const w = `[data-winid="${win}"]`;
  const row = (id) => page.locator(`${w} [data-row="${id}"]`);
  await visible(page, `${w} [data-row="${A}"]`);
  const enabled = async (tid) => !(await page.locator(`${w} [data-testid="${tid}"]`).isDisabled());
  const menuKeys = async () => page.locator('[data-testid="context-menu"] [data-key]').evaluateAll((els) => els.map((e) => e.getAttribute('data-key')));

  // Nothing selected: both buttons are there and off.
  check(`${fam}: ack: with no row selected both buttons are off`, !(await enabled('row-ack')) && !(await enabled('row-unack')));
  // Select a live alarm: Acknowledge on, Unacknowledge off (the control).
  await row(A).click();
  check(`${fam}: ack: a live alarm selected turns Acknowledge on and leaves Unacknowledge off`, (await enabled('row-ack')) && !(await enabled('row-unack')));
  // The menu offers only the one that applies.
  await row(A).click({ button: 'right' });
  await visible(page, '[data-testid="context-menu"]');
  let keys = await menuKeys();
  check(`${fam}: ack: a live alarm's menu offers Acknowledge and not Unacknowledge`, keys.includes('row-action:acknowledge') && !keys.includes('row-action:unacknowledge'), keys.join(','));
  await page.locator('[data-testid="context-menu"] [data-key="row-action:acknowledge"]').click();
  check(`${fam}: ack: the menu's Acknowledge acknowledges that alarm, no id typed, and not the other (control)`, (await waitFlag(A, true)) && !(await flag(B)));
  // The acknowledged row: the control, only Unacknowledge.
  await row(A).click({ button: 'right' });
  await visible(page, '[data-testid="context-menu"]');
  keys = await menuKeys();
  check(`${fam}: ack: an acknowledged alarm's menu offers Unacknowledge and not Acknowledge`, keys.includes('row-action:unacknowledge') && !keys.includes('row-action:acknowledge'), keys.join(','));
  await page.keyboard.press('Escape');
  await row(A).click();
  check(`${fam}: ack: an acknowledged alarm selected turns Unacknowledge on and Acknowledge off`, (await enabled('row-unack')) && !(await enabled('row-ack')));
  await page.locator(`${w} [data-testid="row-unack"]`).click();
  check(`${fam}: ack: the toolbar's Unacknowledge undoes it`, await waitFlag(A, false));
  // Several: Ctrl-click a second row, one button acts on both.
  await row(A).click();
  await row(B).click({ modifiers: ['Control'] });
  check(`${fam}: ack: two rows selected, both highlighted`, (await page.locator(`${w} [data-testid="list-row"].fw-selected`).count()) === 2);
  check(`${fam}: ack: and the button says how many`, (await page.locator(`${w} [data-testid="row-ack"]`).innerText()).includes('2'));
  await page.locator(`${w} [data-testid="row-ack"]`).click();
  check(`${fam}: ack: one press acknowledges both selected alarms`, (await waitFlag(A, true)) && (await waitFlag(B, true)));
  // Looked at, in both themes: two rows selected, and the menu open on one of them.
  const out = process.env.FLINTWALL_UI_TOUR_OUT; // screenshots only when asked for: never into the source tree
  for (const theme of ['Dark', 'Light']) {
    await pickTheme(page, theme);
    await row(A).click({ button: 'right' });
    await visible(page, '[data-testid="context-menu"]');
    if (out) await page.screenshot({ path: `${out}/hl1-${fam}-${theme}.png` });
    await page.keyboard.press('Escape');
  }
  await page.locator(`${w} [data-testid="row-unack"]`).click();
  check(`${fam}: ack: and one press of Unacknowledge undoes both`, (await waitFlag(A, false)) && (await waitFlag(B, false)));
  // A plain click selects one again (the control for the multi-select).
  await row(A).click();
  check(`${fam}: ack: a plain click goes back to one row`, (await page.locator(`${w} [data-testid="list-row"].fw-selected`).count()) === 1);

  // Put the board back.
  await rest(page, 'POST', '/rest/test/tour-sensor/action/set', { fan: 900, intrusion: false });
  await page.evaluate(() => window.__fw.wm.closeAll());

  // A user who may only read gets neither the buttons nor the items.
  const s = await t.open(t.base);
  await t.login(s.page, 'gina', t.cfg.password);
  await t.visible(s.page, '[data-testid="shell"]');
  const rw = await s.page.evaluate(() => window.__fw.wm.open({ kind: 'list', path: '/system/health' }));
  await s.page.waitForSelector(`[data-winid="${rw}"] [data-testid="list-count"]`);
  check(`${fam}: ack: a read-only user has no Acknowledge or Unacknowledge button`, (await s.page.locator(`[data-winid="${rw}"] [data-testid="row-ack"], [data-winid="${rw}"] [data-testid="row-unack"]`).count()) === 0);
  check(`${fam}: ack: and the toolbar is there (the control)`, (await s.page.locator(`[data-winid="${rw}"] [data-testid="list-reload"], [data-winid="${rw}"] [data-testid="list-columns"]`).count()) > 0);
  await t.done(s, `${fam} uxhl1 read-only`);
}

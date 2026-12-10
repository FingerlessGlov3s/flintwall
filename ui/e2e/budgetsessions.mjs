// The performance budget script leaves no web session behind (T-UI-21; A-4836). The box allows a limited number of web
// sessions and refuses a login past it, so a measuring run that left each one it opened would lock the next run out.
// This part runs ui/e2e/budget.mjs against the tour's box, counts the web sessions the core holds before and after (by
// a session of its own that is ended again and not counted), and fails if the run left any. The control: contexts closed
// the old way, with no logout, are counted, so the count can tell; they are then ended through the core's kill action.
//
//   FLINTWALL_UI_TOUR_ONLY=budget runs only this part, for working on it; it never prints TOUR PASSED.

import { chromium } from 'playwright-core';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { countSessions, logoutOf, runBudget } from './budget.mjs';

export async function budgetSessionsStep(t) {
  const { fam, check, cfg } = t;
  const url = cfg.urls[fam];
  const bc = { url, user: 'alice', password: cfg.password, out: mkdtempSync(join(tmpdir(), 'fw-budget-')) };
  const probe = await chromium.launch({ channel: 'msedge', headless: true });
  try {
    const before = await countSessions(bc, probe);
    const run = await runBudget(bc).then((r) => ({ failed: r.failed }), (e) => ({ error: String(e) }));
    const after = await countSessions(bc, probe);
    check(`${fam}: budget: the run finished (its own budgets are measured on the lab box, not here)`, run.error === undefined, run.error ?? `${run.failed} over budget on this machine`);
    // The tour's own earlier sessions may end by themselves while it runs (an idle end): fewer is fine, one more is a leak.
    check(`${fam}: budget: the run leaves no web session behind`, after <= before, `${before} before, ${after} after`);
    // The control: sessions that are not logged out are counted, so a leak would show. A page of its own holds the list
    // of web sessions before the two are made, so that only they are ended again, through the core's kill action.
    const sign = async () => {
      const ctx = await probe.newContext({ ignoreHTTPSErrors: true });
      const page = await ctx.newPage();
      await page.goto(url + '/');
      await page.locator('#fw-name').fill('alice');
      await page.locator('#fw-password').fill(cfg.password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('shell').waitFor({ timeout: 30000 });
      return { ctx, page };
    };
    const webIds = (page) => page.evaluate(() => fetch('/rest/system/user/session', { headers: { Accept: 'application/json', 'X-Flintwall-Background': '1' } }).then((r) => r.json()).then((d) => (d.rows ?? []).filter((x) => x.via === 'web').map((x) => String(x.id))));
    const holder = await sign();
    const ids0 = await webIds(holder.page);
    for (let i = 0; i < 2; i++) await (await sign()).ctx.close();
    const rows = await webIds(holder.page);
    const mine = rows.filter((id) => !ids0.includes(id));
    check(`${fam}: budget: control: two contexts closed with no logout are two sessions the core still holds`, mine.length === 2, `${ids0.length} before, ${rows.length} after`);
    const killed = await holder.page.evaluate(async (ids) => {
      const me = await fetch('/rest/session', { headers: { Accept: 'application/json', 'X-Flintwall-Background': '1' } }).then((r) => r.json());
      let n = 0;
      for (const id of ids) {
        const k = await fetch(`/rest/system/user/session/${encodeURIComponent(id)}/action/kill`, { method: 'POST', headers: { Accept: 'application/json', 'X-Flintwall-Background': '1', 'Content-Type': 'application/json', 'X-Flintwall-CSRF': me.csrf ?? '' }, body: '{}' });
        if (k.ok) n++;
      }
      return n;
    }, mine);
    const left = (await webIds(holder.page)).filter((id) => !ids0.includes(id));
    check(`${fam}: budget: the two the control left are ended again`, killed === 2 && left.length === 0, `${killed} killed, ${left.length} left`);
    await logoutOf(holder.page);
    await holder.ctx.close();
  } finally {
    await probe.close();
  }
}

// Holds T-SAFE-2 and T-UI-7, T-COMMIT-2, and the commit flow of T-UI-14 (12-testing.md).
// M8 step 4a's part of the browser tour (T-UI-TOUR): the commit flow, T-COMMIT-2, the review window, History and
// rollback, auto-commit, the Firewall rules window, the zone matrix, the simulator and the alias lookup, on the
// page the full tour has logged in; and T-SAFE-2, safe mode through the web UI, in pages of its own. Run from
// tour.mjs, which passes its helpers in h. The firewall's matrix, chains and simulator are the tour box's stand-in
// (internal/web/specialtour_test.go); the commits, the history, rollback, auto-commit and safe mode are the real core.

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** The page's own REST, as the session: a write carries the session's CSRF token, as the interface's do. */
async function rest(page, method, path, body, candidate) {
  return page.evaluate(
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
}

const pending = (page) => page.getByTestId('pending').getAttribute('data-count');
const waitPending = (page, n, timeout = 10000) => page.waitForFunction((n) => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === String(n), n, { timeout }).then(() => true, () => false);
const kinds = (page) => page.evaluate(() => window.__fw.wm.layout().map((w) => w.kind));
const head = async (page) => (await rest(page, 'GET', '/rest/history?limit=1')).body?.commits?.[0] ?? {};

/** Opens a row's object window, fills one text field, and saves it to the candidate. */
async function setField(page, h, path, row, field, value) {
  await page.evaluate(({ path, row }) => window.__fw.wm.open({ kind: 'object', path, row }), { path, row });
  const win = page.locator(`[data-testid="object-window"][data-path="${path}"]`).last();
  await win.waitFor({ state: 'visible' });
  await page.waitForTimeout(400);
  await h.fieldInput(win, field).fill(value);
  await win.getByTestId('form-save').click();
  return win;
}

async function closeKind(page, kind) {
  await page.evaluate((k) => window.__fw.wm.layout().filter((w) => w.kind === k).forEach((w) => window.__fw.wm.close(w.id)), kind);
}

export async function specialStep(fam, page, h) {
  const { check, used, visible } = h;
  await page.evaluate(() => window.__fw.wm.closeAll());
  await waitPending(page, 0);

  // T-COMMIT-2 (R-04): a form opened and saved with no change makes no diff. Its Save is off while nothing is
  // edited; a field set to its own default, and a field typed and put back, stage nothing in the core either. The
  // control is a real change, which is counted.
  await page.evaluate(() => window.__fw.wm.open({ kind: 'object', path: '/firewall/alias-list', row: 'lab' }));
  const lab = page.locator('[data-testid="object-window"][data-path="/firewall/alias-list"]').last();
  await lab.waitFor({ state: 'visible' });
  await page.waitForTimeout(500);
  check(`${fam}: T-COMMIT-2: an untouched form's Save is off`, await lab.getByTestId('form-save').isDisabled());
  const was = await h.fieldInput(lab, 'comment').inputValue();
  await h.fieldInput(lab, 'comment').fill(`${was}x`);
  await h.fieldInput(lab, 'comment').fill(was);
  await lab.locator('[data-field="family"] .ant-select').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: /^both/ }).click();
  if (!(await lab.getByTestId('form-save').isDisabled())) await lab.getByTestId('form-save').click();
  // The save goes on behind the click, as long as the core takes: the next edit waits for it to end, or Save is
  // still loading (which takes no click) when that edit's own Save is pressed.
  await page.waitForFunction(() => !document.querySelector('[data-testid="object-window"][data-path="/firewall/alias-list"] [data-testid="form-save"].ant-btn-loading'), null, { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(1200);
  const cands = (await rest(page, 'GET', '/rest/candidate')).body?.candidates ?? [];
  const staged = cands.reduce((n, c) => n + (c.pending ?? 0), 0);
  check(`${fam}: T-COMMIT-2: a field set to its default and one put back stage nothing`, (await pending(page)) === '0' && staged === 0, `bar ${await pending(page)}, candidates ${staged}`);
  await h.fieldInput(lab, 'comment').fill(`lab ${fam} reviewed`);
  await lab.getByTestId('form-save').click();
  check(`${fam}: T-COMMIT-2's control: a real change is counted`, await waitPending(page, 1));

  // The Diff window: the pending change by object, the field's old and new value, the impact, then a commit with a
  // message, whose result says the revision.
  await page.getByTestId('diff').click();
  const cw = page.getByTestId('commit-window');
  check(`${fam}: Diff opens the review window`, await visible(page, '[data-testid="commit-window"]'));
  await page.waitForFunction(() => document.querySelector('[data-testid="commit-window"] [data-testid="diff-row"][data-name="lab"]'), null, { timeout: 8000 }).catch(() => {});
  const newVal = await cw.locator('[data-testid="diff-row"][data-name="lab"] [data-field="comment"] [data-testid="diff-new"]').innerText().catch(() => '');
  check(`${fam}: it lists the change under its object, with the new value`, newVal.includes(`lab ${fam} reviewed`), newVal);
  check(`${fam}: and its impact is live, nothing disturbed`, (await cw.getByTestId('commit-impact').getAttribute('data-max')) === 'live');
  await cw.getByTestId('commit-message').fill(`reviewed from ${fam}`);
  await cw.getByTestId('commit-go').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="commit-window"] [data-testid="commit-result"]')?.getAttribute('data-status') === 'applied', null, { timeout: 15000 }).catch(() => {});
  check(`${fam}: the window's commit applies, and says so`, (await cw.getByTestId('commit-result').getAttribute('data-status').catch(() => '')) === 'applied');
  const h1 = await head(page);
  check(`${fam}: the commit carries the message`, h1.message === `reviewed from ${fam}`, JSON.stringify(h1));
  await h.shot(page, `${fam}-commit-window`);
  await closeKind(page, 'commit');

  // Commit straight through: a live change and no warning applies at once, with no window.
  await setField(page, h, '/firewall/alias-list', 'lab', 'comment', `lab ${fam} direct`);
  await waitPending(page, 1);
  await page.getByTestId('commit').click();
  check(`${fam}: Commit applies a live change at once`, await waitPending(page, 0, 15000));
  check(`${fam}: and opens no review window`, !(await kinds(page)).includes('commit'));
  check(`${fam}: the bar says the revision`, (await page.getByTestId('commit-last').getAttribute('data-status').catch(() => '')) === 'applied');

  // A disturbing change goes to review first: a link's speed flaps it. Not committed until the window commits it
  // (the deny), then applied (its control).
  const before = (await rest(page, 'GET', '/rest/status')).body?.running;
  await page.evaluate(() => window.__fw.wm.open({ kind: 'object', path: '/test/link', row: 'ether1' }));
  const link = page.locator('[data-testid="object-window"][data-path="/test/link"]').last();
  await link.waitFor({ state: 'visible' });
  await page.waitForTimeout(400);
  await link.locator('[data-field="speed"] .ant-select').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: /^1g/ }).click();
  await link.getByTestId('form-save').click();
  await waitPending(page, 1);
  await page.getByTestId('commit').click();
  check(`${fam}: a flapping change opens the review window`, await visible(page, '[data-testid="commit-window"] [data-testid="commit-why"]'));
  check(`${fam}: which says it disturbs something`, (await cw.getByTestId('commit-why').innerText()).includes('disturbs'));
  check(`${fam}: and nothing is committed meanwhile`, (await pending(page)) === '1' && (await rest(page, 'GET', '/rest/status')).body?.running === before);
  await page.waitForFunction(() => document.querySelector('[data-testid="commit-window"] [data-testid="impact"][data-impact="flap"]'), null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: the impact says flap`, (await cw.locator('[data-testid="impact"][data-impact="flap"]').count()) > 0);
  check(`${fam}: the preview lists the plan by subsystem`, (await cw.getByTestId('plan-subsystem').count()) > 0);
  await cw.getByTestId('commit-go').click();
  check(`${fam}: the reviewed commit applies (the control)`, await waitPending(page, 0, 15000));
  const revFlap = (await head(page)).rev;
  await closeKind(page, 'commit');
  await closeKind(page, 'object');

  // A new warning needs acknowledging: commit stays off until it is ticked (the deny), then applies (the control).
  await page.evaluate(() => window.__fw.wm.open({ kind: 'object', path: '/system/user/settings', row: '' }));
  const us = page.locator('[data-testid="object-window"][data-path="/system/user/settings"]').last();
  await us.waitFor({ state: 'visible' });
  await page.waitForTimeout(400);
  await h.fieldInput(us, 'lockout-threshold').fill('0');
  await us.getByTestId('form-save').click();
  await waitPending(page, 1);
  await page.getByTestId('commit').click();
  check(`${fam}: a new warning opens the review window`, await visible(page, '[data-testid="commit-window"] [data-testid="lint-warning"][data-code="W-USER-3"]'));
  used('Checkbox');
  check(`${fam}: Commit is off until it is acknowledged`, await cw.getByTestId('commit-go').isDisabled());
  await cw.locator('[data-testid="lint-warning"][data-code="W-USER-3"] .ant-checkbox-wrapper').click();
  await page.waitForFunction(() => !document.querySelector('[data-testid="commit-window"] [data-testid="commit-go"]')?.disabled, null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: and on once it is`, !(await cw.getByTestId('commit-go').isDisabled()));
  await cw.getByTestId('commit-go').click();
  check(`${fam}: the acknowledged commit applies`, await waitPending(page, 0, 15000));
  const revWarn = (await head(page)).rev;
  await closeKind(page, 'commit');
  await closeKind(page, 'object');

  // History: the list, a diff between two picked commits, and a rollback to before both, which a dry run shows first.
  await page.getByTestId('menu-history').click();
  const hw = page.getByTestId('history-window');
  check(`${fam}: History lists the commits`, await visible(page, `[data-testid="hist-row"][data-rev="${revWarn}"]`));
  await hw.locator(`[data-testid="hist-row"][data-rev="${revFlap}"] .ant-checkbox-wrapper`).click();
  await hw.locator(`[data-testid="hist-row"][data-rev="${revWarn}"] .ant-checkbox-wrapper`).click();
  await hw.getByTestId('hist-compare').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="hist-diff"]'), null, { timeout: 8000 }).catch(() => {});
  const dpaths = await hw.locator('[data-testid="hist-diff"] [data-testid="diff-object"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-path')));
  check(`${fam}: the diff of two commits is what changed between them, and not before (the control)`, dpaths.includes('/system/user/settings') && !dpaths.includes('/test/link'), dpaths.join(','));
  await hw.locator(`[data-testid="hist-row"][data-rev="${before}"]`).click();
  await hw.getByTestId('hist-rollback').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="hist-rb"] [data-testid="hist-rb-go"]'), null, { timeout: 10000 }).catch(() => {});
  const rbPaths = await hw.locator('[data-testid="hist-rb"] [data-testid="diff-object"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-path')));
  check(`${fam}: the rollback's dry run lists both commits' objects`, rbPaths.includes('/test/link') && rbPaths.includes('/system/user/settings'), rbPaths.join(','));
  check(`${fam}: and applies nothing yet`, (await head(page)).rev === revWarn);
  await hw.getByTestId('hist-rb-go').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="hist-rb"] [data-testid="commit-result"]')?.getAttribute('data-status') === 'applied', null, { timeout: 15000 }).catch(() => {});
  const speed = (await rest(page, 'GET', '/rest/test/link/ether1')).body?.speed;
  const lock = (await rest(page, 'GET', '/rest/system/user/settings')).body?.['lockout-threshold'];
  check(`${fam}: the rollback puts both back`, (speed === undefined || speed === 'auto') && lock !== 0 && lock !== '0', `speed ${speed}, lockout ${lock}`);
  check(`${fam}: as a new commit`, (await head(page)).rev > revWarn);
  await h.shot(page, `${fam}-history`);
  await closeKind(page, 'history');

  // A change under the window between the check and the commit (A-5720): the commit sends the digest and the revision
  // the dry run was made from, so a candidate or running configuration that moved since is refused and nothing
  // applies; the window says which, checks again, and the same commit then applies (the control). The change lands
  // exactly between the two: the commit request is held in the browser until it is made.
  const underCommit = async (change) => {
    let landed = false;
    const handler = async (route) => {
      let dry = false;
      try {
        dry = JSON.parse(route.request().postData() ?? '{}')['dry-run'] === true;
      } catch {
        /* not JSON: not ours */
      }
      if (route.request().method() === 'POST' && !dry && !landed) {
        landed = true;
        await change();
      }
      await route.continue();
    };
    await page.route(/\/rest\/commit(\?.*)?$/, handler);
    return async () => {
      await page.unroute(/\/rest\/commit(\?.*)?$/, handler);
      return landed;
    };
  };
  const candidateId = async () => ((await rest(page, 'GET', '/rest/candidate')).body?.candidates ?? []).find((c) => (c.pending ?? 0) > 0)?.id;
  for (const [which, label] of [['candidate', 'the candidate changed'], ['running', 'the running configuration changed']]) {
    await page.evaluate(() => window.__fw.wm.open({ kind: 'object', path: '/test/link', row: 'ether1' }));
    const lk = page.locator('[data-testid="object-window"][data-path="/test/link"]').last();
    await lk.waitFor({ state: 'visible' });
    await page.waitForTimeout(400);
    await lk.locator('[data-field="speed"] .ant-select').click();
    await page.locator('.ant-select-dropdown:visible .ant-select-item-option', { hasText: /^1g/ }).click();
    await lk.getByTestId('form-save').click();
    await waitPending(page, 1);
    await closeKind(page, 'object');
    await page.getByTestId('diff').click();
    await page.waitForFunction(() => document.querySelector('[data-testid="commit-window"] [data-testid="impact"][data-impact="flap"]'), null, { timeout: 8000 }).catch(() => {});
    const cid = await candidateId();
    const revStale = (await head(page)).rev;
    const done = await underCommit(async () => {
      if (which === 'candidate') await rest(page, 'PATCH', '/rest/firewall/alias-list/lab', { comment: `lab ${fam} under the window` }, cid);
      else {
        const o = await rest(page, 'POST', '/rest/candidate', {});
        await rest(page, 'PATCH', '/rest/firewall/alias-list/lab', { comment: `lab ${fam} landed elsewhere` }, o.body?.id);
        await rest(page, 'POST', '/rest/commit', { message: 'tour: lands under the window' }, o.body?.id);
      }
    });
    await cw.getByTestId('commit-go').click();
    await page.waitForFunction(() => document.querySelector('[data-testid="commit-window"] [data-testid="commit-changed"]'), null, { timeout: 15000 }).catch(() => {});
    const landed = await done();
    check(`${fam}: ${label} under the window: the change landed between the check and the commit`, landed);
    check(`${fam}: and the window says which changed`, (await cw.getByTestId('commit-changed').getAttribute('data-which').catch(() => '')) === which);
    const headNow = await head(page);
    const expectRev = which === 'running' ? revStale + 1 : revStale;
    check(`${fam}: and nothing of the window's was applied`, headNow.rev === expectRev && (await rest(page, 'GET', '/rest/test/link/ether1')).body?.speed !== '1g', `head ${headNow.rev}, want ${expectRev}`);
    check(`${fam}: the change is still staged`, (await rest(page, 'GET', '/rest/candidate')).body?.candidates?.some((c) => c.id === cid && (c.pending ?? 0) > 0));
    await page.waitForFunction(() => !document.querySelector('[data-testid="commit-window"] [data-testid="commit-go"]')?.disabled, null, { timeout: 8000 }).catch(() => {});
    await cw.getByTestId('commit-review-again').click();
    await page.waitForFunction(() => document.querySelector('[data-testid="commit-window"] [data-testid="impact"][data-impact="flap"]') && !document.querySelector('[data-testid="commit-changed"]'), null, { timeout: 8000 }).catch(() => {});
    check(`${fam}: Review again checks again, and the window shows the change that landed`, which === 'running' || (await cw.locator('[data-testid="diff-row"][data-name="lab"]').count()) > 0);
    await cw.getByTestId('commit-go').click();
    check(`${fam}: the same commit, on what was looked at again, applies (the control)`, await waitPending(page, 0, 15000));
    check(`${fam}: as a new commit`, (await head(page)).rev > headNow.rev);
    await closeKind(page, 'commit');
    // Put the link back, so the next case starts from the same place.
    const c2 = await rest(page, 'POST', '/rest/candidate', {});
    await rest(page, 'PATCH', '/rest/test/link/ether1', { speed: 'auto' }, c2.body?.id);
    await rest(page, 'POST', '/rest/commit', { message: 'tour: link back' }, c2.body?.id);
    await page.waitForTimeout(500);
  }
  // The bar's straight-through commit carries them too: a live change, checked, then another change lands in the
  // candidate before the commit goes: refused, nothing applied, and the review window opens on what is there now.
  await setField(page, h, '/firewall/alias-list', 'lab', 'comment', `lab ${fam} direct stale`);
  await waitPending(page, 1);
  await closeKind(page, 'object');
  {
    const cid = await candidateId();
    const rev0 = (await head(page)).rev;
    const done = await underCommit(async () => {
      await rest(page, 'PATCH', '/rest/test/link/ether2', { speed: '100m' }, cid);
    });
    await page.getByTestId('commit').click();
    check(`${fam}: a change landing before the bar's straight-through commit opens the review window`, await visible(page, '[data-testid="commit-window"] [data-testid="commit-why"]'));
    const landed = await done();
    check(`${fam}: it said the change landed, and nothing was applied`, landed && (await cw.getByTestId('commit-why').innerText()).includes('changed since you looked') && (await head(page)).rev === rev0);
    check(`${fam}: and the bar shows no refusal of its own`, (await page.getByTestId('commit-last').count()) === 0 || (await page.getByTestId('commit-last').getAttribute('data-status').catch(() => '')) !== 'refused');
    await page.waitForFunction(() => document.querySelector('[data-testid="commit-window"] [data-testid="impact"][data-impact="flap"]'), null, { timeout: 8000 }).catch(() => {});
    await cw.getByTestId('commit-go').click();
    check(`${fam}: the reviewed commit applies both (the control)`, await waitPending(page, 0, 15000) && (await head(page)).rev > rev0);
    await closeKind(page, 'commit');
    const c3 = await rest(page, 'POST', '/rest/candidate', {});
    await rest(page, 'PATCH', '/rest/test/link/ether2', { speed: 'auto' }, c3.body?.id);
    await rest(page, 'POST', '/rest/commit', { message: 'tour: link back' }, c3.body?.id);
    await page.waitForTimeout(500);
  }

  // Auto-commit: on, a saved change commits itself, marked auto; off (the control), it stays staged.
  await page.getByTestId('auto-switch').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="auto-commit"]')?.getAttribute('data-mode') === 'auto', null, { timeout: 5000 }).catch(() => {});
  // The switch shows its new state at once and saves behind it (state.ts setMode), so the page's state is not the core's:
  // poll the core's own word, bounded, and fail with what it last said.
  const coreMode = async (want, ms = 8000) => {
    let got;
    for (const end = Date.now() + ms; Date.now() < end; await page.waitForTimeout(150)) {
      got = (await rest(page, 'GET', '/rest/session')).body?.['commit-mode'];
      if (got === want) break;
    }
    return got;
  };
  const modeOn = await coreMode('auto');
  check(`${fam}: Auto-commit turns on, and the core holds it on the session`, modeOn === 'auto', String(modeOn));
  const revBefore = (await head(page)).rev;
  await setField(page, h, '/firewall/alias-list', 'lab', 'comment', `lab ${fam} auto`);
  // The bar was at 0 before the save as well, so it says nothing alone: the commit is the head moving on, bounded.
  let ha = {};
  for (const end = Date.now() + 15000; Date.now() < end; await page.waitForTimeout(150)) {
    ha = await head(page);
    if (ha.rev > revBefore) break;
  }
  check(`${fam}: a saved change commits itself`, ha.rev > revBefore && (await waitPending(page, 0, 15000)), `head ${ha.rev}, before ${revBefore}`);
  check(`${fam}: marked auto, with the change as its message`, ha.auto === true && String(ha.message ?? '').includes('/firewall/alias-list lab comment'), JSON.stringify(ha));
  await page.getByTestId('auto-switch').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="auto-commit"]')?.getAttribute('data-mode') === 'staged', null, { timeout: 5000 }).catch(() => {});
  await coreMode('staged');
  await setField(page, h, '/firewall/alias-list', 'lab', 'comment', `lab ${fam} staged`);
  await waitPending(page, 1);
  await page.waitForTimeout(1500);
  check(`${fam}: with it off, the change stays staged (the control)`, (await pending(page)) === '1');
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await waitPending(page, 0);
  await closeKind(page, 'object');

  // The Firewall rules window: pairs in their zones' colours, implicit rows with their counters, the rules in order,
  // the default last; a rule of another pair not shown here (the control); drag and the keyboard stage moves.
  await page.getByTestId('menu-rules').click();
  const rw = page.getByTestId('rules-window').last();
  check(`${fam}: Firewall rules opens`, await visible(page, '[data-testid="rules-pair"][data-pair="TRUST>INTERNET"]'));
  // By from zone (A-4504): TRUST's section, open with few pairs, holds its pair; DMZ's holds its own.
  check(`${fam}: the rules are by from zone`, (await rw.locator('[data-testid="rules-zone"][data-zone="TRUST"] [data-testid="rules-pair"][data-pair="TRUST>INTERNET"]').count()) === 1 && (await rw.locator('[data-testid="rules-zone"][data-zone="DMZ"] [data-testid="rules-pair"][data-pair="DMZ>INTERNET"]').count()) === 1);
  check(`${fam}: and a pair is not under another zone (the control)`, (await rw.locator('[data-testid="rules-zone"][data-zone="TRUST"] [data-testid="rules-pair"][data-pair="DMZ>INTERNET"]').count()) === 0);
  // The search narrows the pairs to those with a rule it finds.
  await rw.getByTestId('rules-search').locator('input').fill('web-out');
  await rw.getByTestId('rules-search').locator('input').press('Enter');
  await page.waitForTimeout(400);
  check(`${fam}: a search keeps the pairs with a rule it finds`, (await rw.locator('[data-testid="rules-pair"][data-pair="DMZ>INTERNET"]').count()) === 1 && (await rw.locator('[data-testid="rules-pair"][data-pair="TRUST>INTERNET"]').count()) === 0);
  await rw.getByTestId('rules-search').locator('input').fill('');
  await rw.getByTestId('rules-search').locator('input').press('Enter');
  // The global order: every rule once, in the list's order.
  await rw.getByTestId('rules-view').getByText('Global order').click();
  const flat = await rw.locator('[data-testid="rules-flat-rule"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-name')));
  check(`${fam}: the global view is every rule in the list's order`, flat.join(',') === 'web-out,dns-v6,web-v4,ssh-block', flat.join(','));
  check(`${fam}: the global view says it is the processing order, the first match deciding`, (await rw.getByTestId('rules-global-help').innerText().catch(() => '')).includes('first rule in this order'));
  await rw.getByTestId('rules-view').getByText('By zone').click();
  await page.waitForTimeout(300);
  used('Segmented', 'Input.Search');
  const sec = rw.locator('[data-testid="rules-pair"][data-pair="TRUST>INTERNET"]');
  const chips = await sec.locator('header [data-testid="zone-chip"]').evaluateAll((els) => els.map((e) => `${e.getAttribute('data-zone')}:${e.getAttribute('data-color')}`));
  check(`${fam}: the section is headed in its zones' colours`, chips.join(',') === 'TRUST:green,INTERNET:red', chips.join(','));
  // Each pair is a row of its own, the from zone only a group header with no destination chips (A-4551).
  check(`${fam}: a from zone's header lists no destination zones`, (await rw.locator('[data-testid="rules-zone"] > header [data-testid="zone-chip"]').count()) === (await rw.locator('[data-testid="rules-zone"]').count()), String(await rw.locator('[data-testid="rules-zone"] > header [data-testid="zone-chip"]').count()));
  check(`${fam}: each pair has its own row with its counts`, (await rw.locator('[data-testid="rules-pair"] header').count()) === (await rw.locator('[data-testid="rules-pair"]').count()) && (await sec.locator('header [data-testid="rules-pair-implicit"]').count()) === 1);
  check(`${fam}: Include pairs with no rules is labelled so`, (await rw.locator('.fw-switch', { has: page.getByTestId('rules-all') }).innerText()).includes('Include pairs with no rules'));
  // The implicit rows are hidden until asked for, and the pair says how many (A-4541); the switch shows them, and is
  // kept for the user in ui-state's options.
  await page.waitForFunction(() => document.querySelector('[data-pair="TRUST>INTERNET"] [data-testid="rules-implicit-hidden"]'), null, { timeout: 10000 }).catch(() => {});
  check(`${fam}: the implicit rows are hidden by default`, (await sec.locator('[data-testid="rules-implicit"]').count()) === 0 && Number(await sec.getByTestId('rules-implicit-hidden').getAttribute('data-n').catch(() => '0')) > 0);
  check(`${fam}: and the pair's rules are shown (the control)`, (await sec.locator('[data-testid="rules-rule"]').count()) === 3);
  await rw.getByTestId('rules-implicit-show').click();
  await page.waitForFunction(() => document.querySelector('[data-pair="TRUST>INTERNET"] [data-testid="rules-implicit"][data-tag="implicit:established"]'), null, { timeout: 10000 }).catch(() => {});
  check(`${fam}: Show implicit rows shows them`, (await sec.locator('[data-testid="rules-implicit"]').count()) > 0 && (await sec.getByTestId('rules-implicit-hidden').count()) === 0);
  await page.waitForTimeout(900);
  const opts = (await rest(page, 'GET', '/rest/system/user/ui-state')).body?.options ?? [];
  check(`${fam}: and the choice is kept for the user`, opts.includes('rules.implicit=on'), JSON.stringify(opts));
  check(`${fam}: the implicit established row is there, with its counter`, (await sec.locator('[data-testid="rules-implicit"][data-tag="implicit:established"] [data-testid="counter"]').first().getAttribute('data-packets').catch(() => '')) === '100');
  // Two rows of one counter (both directions' established rows): the count once, the second saying whose it is; a
  // row with a counter of its own shows it (the control).
  const est = sec.locator('[data-testid="rules-implicit"][data-tag="implicit:established"]');
  check(`${fam}: a counter two rows share is shown once`, (await est.count()) === 2 && (await est.nth(0).getByTestId('counter').count()) === 1 && (await est.nth(1).getByTestId('counter').count()) === 0 && (await est.nth(1).getByTestId('counter-shared').count()) === 1);
  check(`${fam}: and a row's own counter is shown (the control)`, (await sec.locator('[data-testid="rules-implicit"][data-tag="implicit:invalid-drop"] [data-testid="counter"]').count()) === 1);
  const order = () => sec.locator('[data-testid="rules-rule"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-name')));
  check(`${fam}: the pair's rules in the list's order, both families`, (await order()).join(',') === 'dns-v6,web-v4,ssh-block', (await order()).join(','));
  check(`${fam}: a rule's live counter`, (await sec.locator('[data-testid="rules-rule"][data-name="web-v4"] [data-testid="counter"]').getAttribute('data-packets').catch(() => '')) === '7');
  check(`${fam}: the default action last, with what it caught`, (await sec.locator('[data-testid="rules-default"]').getAttribute('data-verdict')) === 'drop' && (await sec.locator('tr').last().getAttribute('data-testid')) === 'rules-default');
  check(`${fam}: a rule of another pair is not in this one (the control)`, (await sec.locator('[data-name="web-out"]').count()) === 0 && (await rw.locator('[data-pair="DMZ>INTERNET"] [data-name="web-out"]').count()) === 1);
  await sec.locator('[data-testid="rules-rule"][data-name="web-v4"]').dragTo(sec.locator('[data-testid="rules-rule"][data-name="dns-v6"]'));
  check(`${fam}: dragging a rule up stages a move`, await waitPending(page, 1));
  await page.waitForFunction(() => [...document.querySelectorAll('[data-pair="TRUST>INTERNET"] [data-testid="rules-rule"]')].map((e) => e.getAttribute('data-name')).join(',') === 'web-v4,dns-v6,ssh-block', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: and the pair shows the new order`, (await order()).join(',') === 'web-v4,dns-v6,ssh-block', (await order()).join(','));
  check(`${fam}: nothing is committed by a move`, (await rest(page, 'GET', '/rest/status')).body?.running === (await head(page)).rev);
  await sec.locator('[data-testid="rules-rule"][data-name="ssh-block"]').focus();
  await page.keyboard.press('Alt+ArrowUp');
  await page.waitForFunction(() => [...document.querySelectorAll('[data-pair="TRUST>INTERNET"] [data-testid="rules-rule"]')].map((e) => e.getAttribute('data-name')).join(',') === 'web-v4,ssh-block,dns-v6', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: Alt and the up arrow move a rule up`, (await order()).join(',') === 'web-v4,ssh-block,dns-v6', (await order()).join(','));
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await waitPending(page, 0);
  await page.waitForFunction(() => [...document.querySelectorAll('[data-pair="TRUST>INTERNET"] [data-testid="rules-rule"]')].map((e) => e.getAttribute('data-name')).join(',') === 'dns-v6,web-v4,ssh-block', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: discard puts the order back`, (await order()).join(',') === 'dns-v6,web-v4,ssh-block', (await order()).join(','));
  await sec.getByTestId('rules-alone').click();
  check(`${fam}: a pair opens alone in a window of its own`, await visible(page, '[data-testid="rules-window"][data-only="TRUST>INTERNET"]'));
  const alone = page.locator('[data-testid="rules-window"][data-only="TRUST>INTERNET"]');
  check(`${fam}: holding that pair only`, (await alone.getByTestId('rules-pair').count()) === 1);
  check(`${fam}: titled by its name and pair, with its path as the subtitle`, (await h.winOf(alone).getByTestId('win-title').innerText()).includes('Firewall rules: TRUST > INTERNET') && (await h.winOf(alone).getByTestId('win-subtitle').innerText()) === '/firewall/rule');
  used('Select', 'Switch');
  await h.shot(page, `${fam}-rules`);
  // The implicit rows hidden again, as the user's choice, for what follows.
  await rw.getByTestId('rules-implicit-show').click();
  await closeKind(page, 'rules');

  // The zone matrix: each cell's verdict, rules and drops; a pair with no row denies (the control); a cell opens it.
  await page.getByTestId('menu-matrix').click();
  check(`${fam}: the zone matrix opens`, await visible(page, '[data-testid="matrix-cell"][data-pair="TRUST>INTERNET"]'));
  const cell = (p) => page.locator(`[data-testid="matrix-cell"][data-pair="${p}"]`);
  check(`${fam}: TRUST to INTERNET drops, with 3 rules and 3 caught`, (await cell('TRUST>INTERNET').getAttribute('data-verdict')) === 'drop' && (await cell('TRUST>INTERNET').getAttribute('data-rules')) === '3' && (await cell('TRUST>INTERNET').getAttribute('data-drops')) === '3');
  check(`${fam}: INTERNET to TRUST has no row, so denies (the control)`, (await cell('INTERNET>TRUST').getAttribute('data-verdict')) === 'deny (no row)' && (await cell('INTERNET>TRUST').getAttribute('data-rules')) === '0');
  check(`${fam}: the box to a zone accepts`, (await cell('self>TRUST').getAttribute('data-verdict')) === 'accept (default)');
  check(`${fam}: unzoned interfaces are said`, await visible(page, '[data-testid="matrix-unzoned"]'));
  await cell('DMZ>INTERNET').click();
  check(`${fam}: a cell opens its pair's rules`, await visible(page, '[data-testid="rules-window"][data-only="DMZ>INTERNET"] [data-name="web-out"]'));
  // Add rule there fills in the pair (A-4505); the form's names are pickers (A-4501).
  const shown = (w, f) => w.locator(`[data-field="${f}"] .ant-select-content-has-value`).first().getAttribute('title', { timeout: 1500 }).then((x) => x ?? '', () => '');
  await page.locator('[data-testid="rules-window"][data-only="DMZ>INTERNET"]').getByTestId('rules-add').click();
  const filled = page.locator('[data-testid="object-window"][data-path="/firewall/rule"]').last();
  await filled.waitFor();
  await page.waitForTimeout(500);
  check(`${fam}: Add rule from a pair fills in its from and to`, (await shown(filled, 'from')) === 'DMZ' && (await shown(filled, 'to')) === 'INTERNET', `${await shown(filled, 'from')} > ${await shown(filled, 'to')}`);
  check(`${fam}: and stages nothing`, (await page.getByTestId('pending').getAttribute('data-count')) === '0');
  // in-interface is a common field of the rule form since A-4901 (Source beside Destination); a field that is advanced
  // (src-mac-address) still waits behind the form's one Show advanced switch, which is the control.
  check(`${fam}: in-interface is common, in the source column`, (await filled.locator('[data-field="in-interface"]').count()) === 1);
  check(`${fam}: src-mac-address waits behind Show advanced`, (await filled.locator('[data-field="src-mac-address"]').count()) === 0);
  await filled.getByTestId('show-advanced').click();
  check(`${fam}: the rule's interfaces are picked`, (await filled.locator('[data-field="in-interface"] .fw-control').getAttribute('data-control')) === 'pick');
  used('AutoComplete');
  await h.winOf(filled).getByTestId('win-close').click();
  await closeKind(page, 'rules');
  // A zone's row header opens its pairs, and Add there fills in from alone.
  await page.locator('[data-testid="matrix-zone"][data-zone="TRUST"]').click();
  const zw = page.locator('[data-testid="rules-window"][data-zone="TRUST"]');
  check(`${fam}: a zone's header in the matrix opens its pairs`, await visible(page, '[data-testid="rules-window"][data-zone="TRUST"] [data-testid="rules-pair"][data-pair="TRUST>INTERNET"]'));
  await zw.getByTestId('rules-add').click();
  const fromZone = page.locator('[data-testid="object-window"][data-path="/firewall/rule"]').last();
  await fromZone.waitFor();
  await page.waitForTimeout(500);
  check(`${fam}: and Add rule there fills in from alone`, (await shown(fromZone, 'from')) === 'TRUST' && (await shown(fromZone, 'to')) === '', `${await shown(fromZone, 'from')} > ${await shown(fromZone, 'to')}`);
  await h.winOf(fromZone).getByTestId('win-close').click();
  await closeKind(page, 'rules');
  // The control: Add from the window on every pair fills in nothing.
  await page.getByTestId('menu-rules').click();
  await page.getByTestId('rules-window').last().getByTestId('rules-add').click();
  const blank = page.locator('[data-testid="object-window"][data-path="/firewall/rule"]').last();
  await blank.waitFor();
  await page.waitForTimeout(500);
  check(`${fam}: Add rule from the window on every pair fills in nothing (the control)`, (await shown(blank, 'from')) === '' && (await shown(blank, 'to')) === '', `${await shown(blank, 'from')} > ${await shown(blank, 'to')}`);
  await h.winOf(blank).getByTestId('win-close').click();
  await closeKind(page, 'rules');
  await page.getByTestId('menu-matrix').click();
  await h.shot(page, `${fam}-matrix`);
  await closeKind(page, 'rules');
  await closeKind(page, 'matrix');

  // The simulator, both families; a packet of mixed families is refused by the form (the Go side checks it never
  // reached the core).
  await page.getByTestId('menu-simulator').click();
  const sw = page.getByTestId('simulator-window');
  await sw.waitFor({ state: 'visible' });
  const run = async (src, dst, dport, inIf = 'ether1') => {
    await sw.getByTestId('sim-src').fill(src);
    await sw.getByTestId('sim-dst').fill(dst);
    await sw.getByTestId('sim-dport').fill(dport);
    if (await sw.getByTestId('sim-in-interface').count()) await sw.getByTestId('sim-in-interface').fill(inIf);
    await sw.getByTestId('sim-run').click();
    await page.waitForTimeout(700);
  };
  // A host's packet needs the interface it arrives on: without one the form says so and
  // sends nothing.
  await run('192.0.2.80', '203.0.113.9', '443', '');
  check(`${fam}: a host's packet with no in-interface is refused by the form`, await visible(page, '[data-testid="sim-error"]', 3000) && (await sw.getByTestId('sim-answer').count()) === 0);
  await run('192.0.2.80', '203.0.113.9', '443');
  check(`${fam}: an IPv4 packet is accepted by web-out`, (await sw.getByTestId('sim-answer').first().getAttribute('data-verdict').catch(() => '')) === 'accept' && (await sw.getByTestId('sim-answer').first().getAttribute('data-rule')) === 'web-out');
  check(`${fam}: the answer says it is for a host arriving on ether1`, (await sw.getByTestId('sim-assumed').getAttribute('data-from').catch(() => '')) === 'ether1');
  check(`${fam}: its zones as chips`, (await sw.locator('[data-testid="sim-zones"] [data-testid="zone-chip"]').count()) === 2);
  await sw.getByTestId('sim-origin').getByText('this box').click();
  await run('192.0.2.1', '203.0.113.9', '443');
  check(`${fam}: chosen as the box's own, the answer says so (the control)`, (await sw.getByTestId('sim-assumed').getAttribute('data-from').catch(() => 'x')) === '');
  await sw.getByTestId('sim-origin').getByText('a host').click();
  await run('2001:db8:5::7', '2001:db8::1', '22', 'ether2');
  check(`${fam}: an IPv6 packet meets the default drop`, (await sw.getByTestId('sim-answer').first().getAttribute('data-verdict').catch(() => '')) === 'drop' && (await sw.getByTestId('sim-answer').first().getAttribute('data-rule')) === 'default-drop');
  await run('192.0.2.10', '2001:db8::1', '22');
  check(`${fam}: a packet of two families is refused before it is sent`, await visible(page, '[data-testid="sim-error"]', 3000));
  used('Segmented');
  await closeKind(page, 'simulator');

  // Which aliases? from an address in the firewall log, then the window's own lookups; an address in no alias says
  // so (the control).
  // The log searched for the address, as the live tail has grown long by now and the table draws what is on screen.
  await page.evaluate(() => window.__fw.wm.open({ kind: 'firewall', path: '/firewall', arg: JSON.stringify({ tab: 'log', query: 'dst:198.51.100.20', range: 'last:24h' }) }));
  const fwWin = page.locator('[data-testid="window"][data-kind="firewall"]').last();
  await page.waitForFunction(() => document.querySelector('[data-kind="firewall"] [data-testid="addr"][data-addr="198.51.100.20"]'), null, { timeout: 10000 }).catch(() => {});
  await fwWin.locator('[data-testid="addr"][data-addr="198.51.100.20"]').first().click({ button: 'right' });
  await page.locator('[data-testid="context-menu"] [data-key^="which-aliases"]').click();
  check(`${fam}: Which aliases? opens the lookup for the address`, await visible(page, '[data-testid="aliases-window"] [data-testid="aliases-row"][data-alias="lab"]'));
  const aw = page.getByTestId('aliases-window');
  await aw.getByTestId('aliases-address').fill('2001:db8::10');
  await aw.getByTestId('aliases-go').click();
  check(`${fam}: an IPv6 address finds its alias`, await visible(page, '[data-testid="aliases-window"] [data-testid="aliases-row"][data-alias="office"]'));
  await aw.getByTestId('aliases-address').fill('203.0.113.77');
  await aw.getByTestId('aliases-go').click();
  check(`${fam}: an address in no alias says so (the control)`, await visible(page, '[data-testid="aliases-none"]'));
  await page.evaluate(() => window.__fw.wm.closeAll());
  await labFixes(fam, page, h);
  // What the rest of the tour reads: a list window.
  await page.evaluate(() => window.__fw.wm.open({ kind: 'list', path: '/firewall/alias-list' }));
  await page.waitForTimeout(600);
}

// T-SAFE-2: safe mode through the web UI. erin turns it on from the top bar, which shows it held with its count;
// frank, another admin, sees it held by erin and his commit is refused; erin's page losing its connection reverts
// her commits after the grace (10 s in the tour box), and the page says so when it is back; turning it off keeps or
// reverts, as chosen (the controls); and a page that is gone altogether is reverted too, and the next login is told.
export async function safeTour(fam, base, h) {
  const { check, visible, open, login, done, waitLive, cfg } = h;
  const e = await open(base);
  const f = await open(base);
  await login(e.page, 'erin', cfg.password);
  await login(f.page, 'frank', cfg.password);
  check(`${fam}: T-SAFE-2: erin and frank reach the shell`, (await visible(e.page, '[data-testid="shell"]')) && (await visible(f.page, '[data-testid="shell"]')));
  await waitLive(e.page);
  await waitLive(f.page);
  const state = (p) => p.getByTestId('safe-mode').first().getAttribute('data-state');
  const waitState = (p, s, timeout = 10000) => p.waitForFunction((s) => document.querySelector('[data-testid="safe-mode"]')?.getAttribute('data-state') === s, s, { timeout }).then(() => true, () => false);
  check(`${fam}: safe mode is off by default`, (await state(e.page)) === 'off');
  const comment = async () => (await rest(e.page, 'GET', '/rest/firewall/alias-list/office')).body?.comment;
  const commitOffice = async (text) => {
    await setField(e.page, h, '/firewall/alias-list', 'office', 'comment', text);
    await waitPending(e.page, 1);
    await e.page.getByTestId('commit').click();
    return waitPending(e.page, 0, 15000);
  };
  const frankCommit = async (text) => {
    const c = await rest(f.page, 'POST', '/rest/candidate', {});
    await rest(f.page, 'PATCH', '/rest/firewall/alias-list/lab', { comment: text }, c.body?.id);
    return rest(f.page, 'POST', '/rest/commit', { message: 'frank' }, c.body?.id);
  };

  const checkpoint = await comment();
  await e.page.getByTestId('safe-mode').click();
  check(`${fam}: erin turns it on: the top bar holds it, highlighted`, (await waitState(e.page, 'mine')) && (await e.page.locator('.fw-safe-on').count()) === 1);
  check(`${fam}: other sessions see it held, and by whom`, (await waitState(f.page, 'other')) && (await f.page.getByTestId('safe-mode').getAttribute('data-holder')) === 'erin');
  const refused = await frankCommit(`frank ${fam} held`);
  check(`${fam}: frank's commit is refused while it is held`, refused.status !== 200 && JSON.stringify(refused.body).includes('E-GUARD'), `${refused.status} ${JSON.stringify(refused.body).slice(0, 160)}`);
  await commitOffice(`office ${fam} one`);
  await commitOffice(`office ${fam} two`);
  await e.page.waitForFunction(() => document.querySelector('[data-testid="safe-mode"]')?.getAttribute('data-commits') === '2', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: the top bar counts the commits made under it`, (await e.page.getByTestId('safe-mode').getAttribute('data-commits')) === '2');
  check(`${fam}: and says the guard is kept alive by this page`, (await e.page.getByTestId('safe-guard').getAttribute('data-socket')) === 'open');
  await h.shot(e.page, `${fam}-safe-on`);

  // The page loses its connection for longer than the grace, and comes back.
  await e.page.evaluate(() => window.__fw.events.stop());
  await e.page.waitForTimeout(300);
  check(`${fam}: with the connection gone, the guard says it will revert`, (await e.page.getByTestId('safe-guard').getAttribute('data-socket')) !== 'open');
  await sleep(13_000);
  await e.page.evaluate(() => window.__fw.events.start());
  await waitLive(e.page);
  check(`${fam}: back, the page says safe mode reverted the two commits`, await visible(e.page, '[data-testid="safe-notice"][data-kind="reverted"]', 10000));
  check(`${fam}: naming how many`, (await e.page.getByTestId('safe-notice').innerText()).includes('2'));
  check(`${fam}: the revert went back to the checkpoint`, (await comment()) === checkpoint, `${await comment()} / ${checkpoint}`);
  check(`${fam}: and the guard is off for everyone`, (await waitState(e.page, 'off')) && (await waitState(f.page, 'off')));
  await e.page.locator('[data-testid="safe-notice"] .ant-alert-close-icon').click().catch(() => {});

  // The controls: turned off with Keep, the change stays past the grace; with Revert, it goes at once.
  await e.page.getByTestId('safe-mode').click();
  await waitState(e.page, 'mine');
  await commitOffice(`office ${fam} kept`);
  await e.page.getByTestId('safe-mode').click();
  check(`${fam}: turning it off asks keep or revert`, await visible(e.page, '[data-testid="safe-off-ask"]'));
  await e.page.getByTestId('safe-keep').click();
  check(`${fam}: Keep turns it off`, await waitState(e.page, 'off'));
  await sleep(12_000);
  check(`${fam}: and the change stays past the grace (the control)`, (await comment()) === `office ${fam} kept`);
  await e.page.locator('[data-testid="safe-notice"] .ant-alert-close-icon').click().catch(() => {});
  await e.page.getByTestId('safe-mode').click();
  await waitState(e.page, 'mine');
  await commitOffice(`office ${fam} to revert`);
  await e.page.getByTestId('safe-mode').click();
  await e.page.getByTestId('safe-revert').click();
  check(`${fam}: Revert turns it off`, await waitState(e.page, 'off'));
  await e.page.waitForTimeout(800);
  check(`${fam}: and puts the checkpoint back at once`, (await comment()) === `office ${fam} kept`, String(await comment()));
  check(`${fam}: saying it was reverted by choice`, await visible(e.page, '[data-testid="safe-notice"][data-kind="discarded"]'));
  const allowed = await frankCommit(`frank ${fam} after`);
  check(`${fam}: frank commits once it is off (the control for his refusal)`, allowed.status === 200 && allowed.body?.status === 'applied', `${allowed.status} ${allowed.body?.status}`);

  // The page goes altogether, holding it: reverted after the grace, and the next login is told.
  await e.page.locator('[data-testid="safe-notice"] .ant-alert-close-icon').click().catch(() => {});
  await e.page.getByTestId('safe-mode').click();
  await waitState(e.page, 'mine');
  await commitOffice(`office ${fam} lost`);
  await done(e, `${fam} safe mode`);
  await sleep(13_000);
  const e2 = await open(base);
  await login(e2.page, 'erin', cfg.password);
  check(`${fam}: after the page was lost, a new login is told of the revert`, await visible(e2.page, '[data-testid="safe-notice"][data-kind="reverted"]', 10000));
  check(`${fam}: and the change is gone`, (await (async () => (await rest(e2.page, 'GET', '/rest/firewall/alias-list/office')).body?.comment)()) === `office ${fam} kept`);
  await e2.page.locator('[data-testid="safe-notice"] .ant-alert-close-icon').click();
  await e2.page.reload({ waitUntil: 'load' });
  await e2.page.waitForTimeout(1500);
  check(`${fam}: once dismissed, it is not told again in this browser (the control)`, (await e2.page.locator('[data-testid="safe-notice"][data-kind="reverted"]').count()) === 0);
  // The office alias as the full tour left it, for the next family's run, which reads it.
  const back = await rest(e2.page, 'POST', '/rest/candidate', {});
  await rest(e2.page, 'PATCH', '/rest/firewall/alias-list/office', { comment: checkpoint }, back.body?.id);
  const restored = await rest(e2.page, 'POST', '/rest/commit', { message: 'tour: the office alias as it was' }, back.body?.id);
  check(`${fam}: the office alias is put back as it was`, restored.body?.status === 'applied' && (await rest(e2.page, 'GET', '/rest/firewall/alias-list/office')).body?.comment === checkpoint);
  await done(e2, `${fam} safe mode, after`);
  await done(f, `${fam} safe mode, frank`);
}

// Lab findings, fixed: a candidate gone under the page is said once and not
// asked about again; a confirm's countdown is never ahead of the core; and a path the page cannot reach is said as
// such, not as the core being down.
async function labFixes(fam, page, h) {
  const { check, visible } = h;
  // The control for the tour's REST error check: an answer of 404 is recorded and not allowed by itself (then let
  // through, as it was asked for here).
  await rest(page, 'GET', '/rest/firewall/alias-list/no-such-alias-tour-control');
  await page.waitForTimeout(200);
  const ctl = (page.__fwHttp ?? []).find((e) => e.u.includes('no-such-alias-tour-control'));
  check(`${fam}: control: a REST error answer is recorded for the check`, !!ctl && ctl.s === 404 && ctl.allowed === false, JSON.stringify(ctl));
  if (ctl) ctl.allowed = true;
  // A candidate discarded behind the page's back (as another tab would): the windows that ask with it get the core's
  // 404 (no longer a 500), the bar says the changes are gone, and the id is not asked about again.
  await setField(page, h, '/firewall/alias-list', 'lab', 'comment', `lab ${fam} to vanish`);
  await waitPending(page, 1);
  const cands = (await rest(page, 'GET', '/rest/candidate')).body?.candidates ?? [];
  const gone = cands.filter((c) => (c.pending ?? 0) > 0).map((c) => c.id)[0] ?? '';
  page.__fwAllow404 = [...(page.__fwAllow404 ?? []), gone];
  const asked = [];
  const onReq = (r) => (r.url().includes(gone) || (r.headers()['x-flintwall-candidate'] ?? '') === gone || (r.postData() ?? '').includes(gone)) && asked.push(r.url());
  page.on('request', onReq);
  const del = await rest(page, 'DELETE', `/rest/candidate/${gone}`);
  check(`${fam}: (setup) the candidate is discarded behind the page`, del.status === 200, String(del.status));
  await page.getByTestId('menu-rules').click();
  check(`${fam}: the bar says the pending changes are gone`, await visible(page, '[data-testid="candidate-gone"]', 10000));
  check(`${fam}: and counts none pending`, (await pending(page)) === '0');
  const n = asked.length;
  await page.waitForTimeout(6000);
  check(`${fam}: and nothing asks about the gone candidate again`, asked.length === n, `${n} then ${asked.length}`);
  page.off('request', onReq);
  await page.getByTestId('candidate-gone').click();
  await closeKind(page, 'rules');
  await closeKind(page, 'object');

  // A commit with a confirm time: the bar's countdown is never more than the core's own time left (finding 2).
  await setField(page, h, '/firewall/alias-list', 'lab', 'comment', `lab ${fam} confirmed`);
  await waitPending(page, 1);
  await page.getByTestId('diff').click();
  const cw = page.getByTestId('commit-window');
  await cw.locator('.fw-commit-foot .ant-checkbox-wrapper').first().click();
  await cw.getByTestId('commit-confirm-time').fill('1m');
  await cw.getByTestId('commit-go').click();
  check(`${fam}: a commit with a confirm time shows its countdown in the bar`, await visible(page, '[data-testid="confirm-pending"]', 15000));
  let ahead = 0;
  let samples = 0;
  for (let i = 0; i < 6; i++) {
    const t0 = Date.now();
    const core = (await rest(page, 'GET', '/rest/safe-mode')).body?.confirm?.left;
    const t1 = Date.now();
    const text = await page.getByTestId('confirm-pending').innerText();
    const shown = Number(/reverts in (\d+) s/.exec(text)?.[1]);
    // The core's left was true at some instant between t0 and t1; at the bar's reading (after t1) the true time left
    // is at most core + 1 (its rounding) less what has passed since t0.
    const bound = core + 1 - (Date.now() - t1) / 1000;
    samples++;
    if (!(shown <= bound)) ahead++;
    await page.waitForTimeout(700);
  }
  check(`${fam}: the countdown is never ahead of the core's time left (6 readings)`, ahead === 0 && samples === 6, `${ahead} ahead`);
  await page.getByTestId('confirm-now').click();
  await page.waitForFunction(() => !document.querySelector('[data-testid="confirm-pending"]'), null, { timeout: 10000 }).catch(() => {});
  check(`${fam}: Confirm keeps it, and the countdown goes`, (await page.getByTestId('confirm-pending').count()) === 0 && (await rest(page, 'GET', '/rest/safe-mode')).body?.confirm == null);
  await closeKind(page, 'commit');
  await closeKind(page, 'object');

  // The box out of reach (the browser offline): the page says it cannot reach the box, not that the core is down,
  // and comes back by itself (finding 6).
  await page.context().setOffline(true);
  await page.getByTestId('menu-history').click().catch(() => {});
  check(`${fam}: with no path to the box, the page says it cannot be reached`, await visible(page, '[data-testid="box-unreachable"]', 15000));
  await page.context().setOffline(false);
  check(`${fam}: and comes back by itself when the path does`, await visible(page, '[data-testid="shell"]', 20000));
  await h.waitLive(page, 20000);
  await page.evaluate(() => window.__fw.wm.closeAll());
}

// After the core ends an idle session, the page goes to the login by itself and says why (finding 3): dave's limit
// is a minute, and nothing is done after login.
export async function idleLogout(base, h) {
  const { check, visible, open, login, done, cfg } = h;
  const s = await open(base);
  s.page.__fwAllowAll401 = true;
  await login(s.page, 'dave', cfg.password);
  check('idle end: dave reaches the shell', await visible(s.page, '[data-testid="shell"]'));
  check('idle end: at the limit the page goes to the login by itself', await visible(s.page, '[data-testid="login-note"]', 90_000));
  const note = await s.page.getByTestId('login-note').innerText().catch(() => '');
  check('idle end: saying it was for no activity', /no activity/.test(note), note);
  await done(s, 'idle end');
}

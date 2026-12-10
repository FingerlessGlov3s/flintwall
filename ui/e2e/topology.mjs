// The full reference topology configured from the web interface alone (M8's exit), in a browser, against a real web
// process and core. The lines are the CLI's own (internal/testbox/reftopo, the same lines test/e2e types into the
// CLI), and each one is done as an operator would do it in the interface: the path found with the menu's search, a
// list window's Add or a row's double-click, every field typed, picked or switched in the object window's form,
// Save; and at the end the Diff and commit window, with the message, the confirm time and the warnings the lines
// acknowledge ticked, then Confirm in the bar. Nothing is written through the API: the page does every write.
//
//   node e2e/topology.mjs <config.json>
//
// The config names the page's URL, the user and password, the lines, an output folder, and optionally the browser
// (chromium channel msedge by default) and a proxy. internal/web/uitopo_test.go runs this and compares the box's
// export with the CLI's; on a real box the lab run does the same with the box's own CLI. It prints TOPOLOGY
// CONFIGURED only when every line went in, the commit was applied and confirmed, and the page logged no policy
// violation and no error.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as pw from 'playwright-core';

const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
mkdirSync(cfg.out, { recursive: true });
const kind = cfg.browser ?? 'chromium';
const launch = kind === 'chromium' ? { channel: cfg.channel ?? 'msedge', headless: true } : { headless: true };
if (cfg.executablePath) launch.executablePath = cfg.executablePath;
if (cfg.proxy) launch.proxy = { server: cfg.proxy };
const browser = await pw[kind].launch(launch);

let failed = 0;
const t0 = Date.now();
function check(name, ok, detail = '') {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? `: ${detail}` : ''}`);
  if (!ok) failed++;
  return ok;
}
function die(msg) {
  console.log(`FAIL ${msg}`);
  failed++;
  throw new Error(msg);
}

const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: cfg.width ?? 1600, height: cfg.height ?? 1000 } });
const page = await ctx.newPage();
const csp = [];
const errors = [];
const writes = [];
await page.exposeBinding('__cspReport', (_s, v) => csp.push(v));
await page.addInitScript(() => {
  document.addEventListener('securitypolicyviolation', (e) => window.__cspReport({ directive: e.effectiveDirective, blocked: e.blockedURI, sample: (e.sample || '').slice(0, 80) }));
});
page.on('pageerror', (e) => errors.push(String(e).slice(0, 300)));
page.on('console', (m) => m.type() === 'error' && !/Failed to load resource|status of 40[134]|status of 409|status of 422/.test(m.text()) && errors.push(m.text().slice(0, 300)));
// Every write the page makes, so the run can say the page made them all (and the test, that nothing else did).
page.on('request', (r) => r.url().includes('/rest/') && r.method() !== 'GET' && writes.push(`${r.method()} ${new URL(r.url()).pathname}`));
page.setDefaultTimeout(15000);

// --- the CLI's words, as its tokenizer reads them: a word, or name="quoted text" ---
function words(line) {
  const out = [];
  let cur = '';
  let q = false;
  let any = false;
  for (const ch of line) {
    if (ch === '"') {
      q = !q;
      any = true;
    } else if (ch === ' ' && !q) {
      if (any || cur) out.push(cur);
      cur = '';
      any = false;
    } else {
      cur += ch;
      any = true;
    }
  }
  if (any || cur) out.push(cur);
  return out;
}
const args = (ws) => ws.map((w) => [w.slice(0, w.indexOf('=')), w.slice(w.indexOf('=') + 1)]);

// --- the page ---
const pending = async () => Number((await page.getByTestId('pending').getAttribute('data-count')) ?? '0');
async function closeAll() {
  for (let i = 0; i < 50; i++) {
    const c = page.locator('[data-testid="window"] [data-testid="win-close"]');
    if (!(await c.count())) return;
    await c.last().click({ force: true });
    await page.waitForTimeout(40);
  }
}
const winIds = async (sel) => page.locator(sel).evaluateAll((els) => els.map((e) => Number(e.getAttribute('data-winid'))));
async function newestWindow(sel, before = []) {
  for (let i = 0; i < 100; i++) {
    const ids = (await winIds(sel)).filter((x) => !before.includes(x));
    if (ids.length) return page.locator(`[data-testid="window"][data-winid="${Math.max(...ids)}"]`);
    await page.waitForTimeout(100);
  }
  die(`no window ${sel} opened`);
}

/** Opens the window for a path from the menu's search, as a user finds it: the hit whose path is the one asked. */
async function openPath(path) {
  await closeAll();
  const search = page.locator('[data-testid="menu-search"] input, input[data-testid="menu-search"]').first();
  await search.fill('');
  await search.fill(path);
  const hit = page.locator('[data-testid="menu-hits"] .fw-hit').filter({ has: page.locator('.fw-hit-path', { hasText: new RegExp(`^${path.replace(/[/]/g, '\\/')}$`) }) });
  await hit.first().click();
  await search.fill('');
  return newestWindow(`[data-testid="window"][data-path="${path}"]`);
}

async function showAdvanced(win) {
  const sw = win.locator('[data-testid="show-advanced"][aria-checked="false"]');
  for (let i = 0; i < 20 && (await sw.count()); i++) {
    await sw.first().click();
    await page.waitForTimeout(30);
  }
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Picks one option, by its exact value or label, from the open dropdown, scrolling its virtual list to find it. */
async function pick(value) {
  const dd = page.locator('.ant-select-dropdown:not(.ant-select-dropdown-hidden)').last();
  await dd.waitFor({ state: 'visible' });
  for (let i = 0; i < 80; i++) {
    // The option's value: an enum's is in its mono span (its help follows), a reference's is its label.
    const at = await dd.locator('.ant-select-item-option').evaluateAll((els, v) => els.findIndex((e) => {
      const mono = e.querySelector('.fw-opt > .fw-mono');
      const label = (mono ? mono.textContent : e.querySelector('.ant-select-item-option-content')?.textContent) ?? '';
      return label.trim() === v || e.getAttribute('title') === v;
    }), value);
    if (at >= 0) return dd.locator('.ant-select-item-option').nth(at).click();
    // The list draws only what is in view: scroll it as a wheel does, and read again.
    const before = await dd.locator('.ant-select-item-option').evaluateAll((els) => els.map((e) => e.textContent).join('|'));
    const b = await dd.boundingBox();
    if (b) {
      await page.mouse.move(b.x + b.width / 2, b.y + Math.min(b.height / 2, 60));
      await page.mouse.wheel(0, 120);
    }
    await page.waitForTimeout(80);
    const moved = before !== (await dd.locator('.ant-select-item-option').evaluateAll((els) => els.map((e) => e.textContent).join('|')));
    if (!moved && i > 3) break;
  }
  const shown = await dd.locator('.ant-select-item-option').evaluateAll((els) => els.map((e) => (e.querySelector('.fw-opt > .fw-mono') ?? e).textContent.slice(0, 40)));
  die(`no option ${value} in the list (${shown.slice(0, 12).join(' | ')})`);
}

/** Sets one field of the open form to the CLI's text for it, with the control the form drew for its type. */
async function setField(win, name, text) {
  let f = win.locator(`[data-testid="field"][data-field="${name}"]`);
  if (!(await f.count())) {
    await showAdvanced(win);
    f = win.locator(`[data-testid="field"][data-field="${name}"]`);
  }
  if (!(await f.count())) die(`${name}: the form has no such field (shown fields: ${(await win.locator('[data-testid="field"]').evaluateAll((e) => e.map((x) => x.getAttribute('data-field')))).join(' ')})`);
  await f.first().scrollIntoViewIfNeeded();
  const control = await f.first().locator('.fw-control').getAttribute('data-control');
  const box = f.first().locator('.fw-control');
  const items = text.split(',').map((s) => s.trim()).filter(Boolean);
  switch (control) {
    case 'switch': {
      const want = /^(yes|true|on)$/i.test(text);
      const sw = box.locator('[role="switch"]').first();
      if (((await sw.getAttribute('aria-checked')) === 'true') !== want) await sw.click();
      break;
    }
    case 'select':
      await box.locator('.ant-select').first().click();
      await pick(text);
      break;
    case 'ref': {
      await box.locator('.ant-select').first().click();
      await box.locator('input').first().fill(text);
      await pick(text);
      break;
    }
    case 'multi':
    case 'refs':
      for (const v of items) {
        await box.locator('.ant-select').first().click();
        await box.locator('input').first().fill(v);
        await pick(v);
      }
      // Only an open list takes Escape: with none open, Escape would close the form (A-4481).
      if (await page.locator('.ant-select-dropdown:visible').count()) await page.keyboard.press('Escape');
      break;
    case 'list':
      // Chips: what the row had taken away first (the CLI's set replaces a list), then each value typed into the box
      // and ended by Enter (A-4486).
      while (await box.locator('[data-testid="tag-remove"]').count()) await box.locator('[data-testid="tag-remove"]').first().click();
      for (const v of items) {
        await box.locator('[data-testid="tags"] input').first().fill(v);
        await box.locator('[data-testid="tags"] input').first().press('Enter');
      }
      break;
    // A name picked from the live names, or typed where the type takes other text too (A-4501): typed whole, so
    // the value is the CLI's and never a near name the list offers.
    case 'pick':
      await box.locator('input').first().fill(text);
      // Esc closes the list the box opened; with no list open it would close the window (A-4373), so only then.
      await page.waitForTimeout(80);
      if (await page.locator('.ant-select-dropdown:visible').count()) await page.keyboard.press('Escape');
      break;
    case 'picks':
      // What the row had taken away first, as for chips: the CLI's set replaces a list.
      while (await box.locator('.fw-pick-x').count()) await box.locator('.fw-pick-x').first().click();
      for (const v of items) {
        await box.locator('input').first().fill(v);
        await page.waitForTimeout(50);
        await page.keyboard.press('Enter');
      }
      await page.waitForTimeout(80);
      if (await page.locator('.ant-select-dropdown:visible').count()) await page.keyboard.press('Escape');
      break;
    case 'or': {
      const tags = box.locator('[data-testid="tags"] input');
      if (await tags.count()) while (await box.locator('[data-testid="tag-remove"]').count()) await box.locator('[data-testid="tag-remove"]').first().click();
      if (await tags.count())
        for (const v of items) {
          await tags.first().fill(v);
          await tags.first().press('Enter');
        }
      else await box.locator('input').first().fill(text);
      break;
    }
    case 'secret':
    case 'password':
      await box.locator('input[type="password"]').first().fill(text);
      break;
    default:
      await box.locator('input').first().fill(text);
  }
  if (await page.locator('.ant-select-dropdown:visible').count()) await page.keyboard.press('Escape');
}

async function problemsOf(win) {
  return [...(await win.locator('[data-testid="form-problems"], [data-testid="field-problem"]').allInnerTexts())].join(' | ');
}

/** Fills a form and saves it; a new row's window closes on success. Checks the pending count went up. */
async function fillAndSave(win, kv, isNew, label) {
  await showAdvanced(win);
  for (const [k, v] of kv) await setField(win, k, v);
  const n0 = await pending();
  const save = win.getByTestId('form-save');
  if (!(await save.isEnabled())) {
    // Every value asked for is what the form already shows (a field set to its default): the form stages nothing,
    // by design (T-COMMIT-2). Said, and left to the export's comparison to judge against the CLI's.
    if (!isNew) {
      console.log(`note ${label}: already so in the form, nothing to save`);
      return n0;
    }
    die(`${label}: Save is off after filling ${kv.map(([k]) => k).join(',')}`);
  }
  await save.click();
  for (let i = 0; i < 100; i++) {
    const p = await problemsOf(win).catch(() => '');
    if (p) die(`${label}: refused: ${p}`);
    const n = await pending();
    if (n > n0 || (!isNew && !(await save.isEnabled().catch(() => false)) && n >= n0)) return n;
    await page.waitForTimeout(100);
  }
  die(`${label}: the save did not stage a change (pending ${n0})`);
}

/** The list window of a path: the firewall's rules open by zone, and their Table button is the list (A-4504). */
async function listOf(path) {
  const win = await openPath(path);
  if (path !== '/firewall/rule' || !(await win.getByTestId('rules-window').waitFor({ timeout: 10000 }).then(() => true, () => false))) return win;
  await win.getByTestId('rules-table').click();
  return newestWindow(`[data-testid="window"][data-kind="list"][data-path="${path}"]`);
}

async function addRow(path, kv, label) {
  const list = await listOf(path);
  if (!(await list.getByTestId('list-window').waitFor({ timeout: 10000 }).then(() => true, () => false))) die(`${label}: ${path} did not open a list`);
  const before = await winIds('[data-testid="window"][data-kind="object"]');
  await list.getByTestId('list-add').click();
  const form = await newestWindow(`[data-testid="window"][data-kind="object"][data-path="${path}"]`, before);
  return fillAndSave(form, kv, true, label);
}

async function setRow(path, row, kv, label) {
  const list = await listOf(path);
  const r = list.locator(`[data-testid="list-row"][data-row="${row}"]`);
  await r.first().waitFor({ state: 'visible' });
  const before = await winIds('[data-testid="window"][data-kind="object"]');
  await r.first().dblclick();
  const form = await newestWindow(`[data-testid="window"][data-kind="object"][data-path="${path}"]`, before);
  await form.locator(`[data-testid="object-window"][data-row="${row}"]`).waitFor();
  await page.waitForTimeout(300); // the row's stored values, read before the edit so the save sends only what changed
  return fillAndSave(form, kv, false, label);
}

async function setSingleton(path, kv, label) {
  const win = await openPath(path);
  await win.locator('[data-testid="object-window"]').waitFor();
  await page.waitForTimeout(300);
  return fillAndSave(win, kv, false, label);
}

/** A checkbox's input, whether the test id is on the input or on its wrapper. */
const inputOf = (loc) => loc.locator('xpath=self::input | .//input').first();

/** The Diff and commit window: message, confirm time, the warnings the lines acknowledge; then Confirm in the bar. */
async function commit(kv) {
  const opts = Object.fromEntries(kv);
  const acks = (opts.acknowledge ?? '').split(',').filter(Boolean);
  await closeAll();
  await page.getByTestId('diff').click();
  const cw = page.getByTestId('commit-window');
  await cw.waitFor();
  // The dry run's checks: its changes listed, and Check no longer loading, twice in a row a moment apart.
  const settled = () => page.evaluate(() => {
    const c = document.querySelector('[data-testid="commit-check"]');
    return Number(document.querySelector('[data-testid="commit-pending"]')?.getAttribute('data-count') ?? '0') > 0 && c && !c.className.includes('ant-btn-loading') && !!document.querySelector('[data-testid="commit-impact"], [data-testid="commit-lint"] .ant-alert, [data-testid="commit-lint"] .fw-ack, [data-testid="commit-lint"] .fw-note');
  });
  for (let i = 0, ok = 0; i < 600 && ok < 3; i++) {
    ok = (await settled()) ? ok + 1 : 0;
    await page.waitForTimeout(200);
  }
  await page.waitForTimeout(1000);
  const errs = await cw.locator('[data-testid="lint-error"]').allInnerTexts();
  if (errs.length) die(`the review shows errors: ${errs.join(' | ')}`);
  if (opts.message) await cw.getByTestId('commit-message').fill(opts.message);
  if (opts.confirm) {
    const use = inputOf(cw.getByTestId('commit-use-confirm'));
    if (!(await use.isChecked())) await use.check();
    await cw.getByTestId('commit-confirm-time').fill(opts.confirm);
  }
  // A web session that changes SSH keys gives its own password again (A-2921).
  if (await cw.getByTestId('commit-password').count()) await cw.getByTestId('commit-password').fill(cfg.password);
  // The warnings the review asks for are ticked when the lines acknowledge them, and a commit refused for one not
  // yet shown asks again with it listed: each round ticks only what the lines acknowledge.
  const seen = new Set();
  for (let round = 0; round < 3; round++) {
    // The dry run has answered when it asks for warnings or lets the commit go.
    await page.waitForFunction(() => document.querySelector('[data-testid="lint-warning"]') || !document.querySelector('[data-testid="commit-go"]')?.disabled, null, { timeout: 90000 }).catch(() => {});
    await page.waitForTimeout(500);
    const asked = await cw.locator('[data-testid="lint-warning"]').evaluateAll((e) => e.map((x) => x.getAttribute('data-code')));
    asked.forEach((c) => seen.add(c));
    const extra = asked.filter((c) => !acks.includes(c));
    if (extra.length) {
      const why = await cw.locator('[data-testid="lint-warning"]').allInnerTexts();
      die(`the review asks for warnings the lines don't acknowledge: ${extra.join(',')}: ${why.join(' | ').slice(0, 900)}`);
    }
    for (const code of asked) {
      const box = inputOf(cw.locator(`[data-testid="lint-warning"][data-code="${code}"] [data-testid="ack"]`));
      if (!(await box.isChecked())) await box.check();
    }
    // The password box is emptied after each try.
    if (await cw.getByTestId('commit-password').count()) await cw.getByTestId('commit-password').fill(cfg.password);
    await shot(`review-${round}`);
    const go = cw.getByTestId('commit-go');
    if (!(await go.isEnabled())) die(`Commit is off in the review (${(await cw.locator('.fw-commit-foot').innerText()).replace(/\s+/g, ' ').slice(0, 200)})`);
    await go.click();
    // The commit has answered when the button is no longer busy (its result replaces the last one).
    await page.waitForTimeout(1000);
    await page.waitForFunction(() => !document.querySelector('[data-testid="commit-go"]')?.className.includes('ant-btn-loading'), null, { timeout: 180000 });
    await page.waitForTimeout(1500);
    if (await page.getByTestId('confirm-pending').count()) break;
    const res = (await cw.getByTestId('commit-result').first().innerText().catch(() => '')).replace(/\s+/g, ' ');
    if (!opts.confirm && /Committed as revision/.test(res)) break;
    if (!/acknowledg/i.test(res)) die(`the commit did not apply: ${res.slice(0, 300)}`);
    // Its warnings, listed now, to be ticked: the dry run is read again.
    await cw.getByTestId('commit-check').click();
    await page.waitForTimeout(2500);
  }
  check('the review asked for the warnings the lines acknowledge, and no other', [...seen].every((c) => acks.includes(c)), `asked ${[...seen].join(',')}; the lines acknowledge ${acks.join(',')}`);
  const res = (await cw.getByTestId('commit-result').first().innerText().catch(() => '')).replace(/\s+/g, ' ');
  if (opts.confirm) check('the commit applied, waiting for its confirm', (await page.getByTestId('confirm-pending').count()) > 0, res.slice(0, 300));
  else check('the commit applied', /Committed as revision/.test(res), res.slice(0, 300));
}

async function confirm() {
  const btn = page.getByTestId('confirm-now');
  await btn.waitFor({ timeout: 30000 });
  await btn.click();
  await page.getByTestId('confirm-pending').waitFor({ state: 'detached', timeout: 30000 });
  check('the commit is confirmed from the bar (no confirm waiting)', (await page.getByTestId('confirm-pending').count()) === 0);
}

const shot = (name) => page.screenshot({ path: join(cfg.out, `${name}.png`) }).catch(() => {});

/**
 * T-UI-1's in-browser half: every object of the box's schema opened as the menu opens it (a list, a singleton's
 * window, or the special window a view has), on the configured box: it draws its list or form, with no error shown,
 * no page error and no policy violation. The fields' own round trips are T-UI-REACH's.
 */
async function everyWindow() {
  const schema = await page.evaluate(() => fetch('/rest/schema', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const objs = schema.objects.filter((o) => !o.hidden);
  let opened = 0;
  const bad = [];
  for (const o of objs) {
    await page.evaluate(() => window.__fw.wm.closeAll());
    const e0 = errors.length;
    const search = page.locator('[data-testid="menu-search"] input, input[data-testid="menu-search"]').first();
    await search.fill(o.path);
    const hit = page.locator('[data-testid="menu-hits"] .fw-hit').filter({ has: page.locator('.fw-hit-path', { hasText: new RegExp(`^${o.path.replace(/[/]/g, '\/')}$`) }) });
    if (!(await hit.count())) {
      bad.push(`${o.path}: not in the menu's search`);
      continue;
    }
    await hit.first().click();
    await search.fill('');
    const drawn = await page
      .waitForFunction(() => {
        const w = [...document.querySelectorAll('[data-testid="window"]')].pop();
        if (!w) return false;
        const body = w.querySelector('[data-testid="list-window"] [data-testid="list-count"], [data-testid="object-window"] [data-testid="field"], [data-testid="object-window"] .fw-status, [data-testid="object-window"] .ant-tabs, [data-testid="firewall-window"], [data-testid="log-window"], .fw-special, [data-testid$="-window"]');
        return !!body && !w.querySelector('.ant-spin-spinning');
      }, null, { timeout: 8000 })
      .then(() => true, () => false);
    await page.waitForTimeout(150);
    const shownErr = await page.locator('[data-testid="window"] .ant-alert-error').allInnerTexts();
    if (!drawn) bad.push(`${o.path}: its window did not draw`);
    else if (shownErr.length) bad.push(`${o.path}: ${shownErr.join(' ').slice(0, 160)}`);
    else if (errors.length > e0) bad.push(`${o.path}: page error ${errors.slice(e0).join(' ').slice(0, 160)}`);
    else opened++;
  }
  check(`${cfg.family}: T-UI-1: every object's window opens and draws, ${objs.length} of them`, bad.length === 0 && opened === objs.length, `${opened} drawn; ${bad.slice(0, 8).join(' | ')}`);
  await page.evaluate(() => window.__fw.wm.closeAll());
}

// --- the run ---
let done = 0;
try {
  await page.goto(cfg.url + '/', { waitUntil: 'load' });
  await page.locator('#fw-name').fill(cfg.user);
  await page.locator('#fw-password').fill(cfg.password);
  await page.getByTestId('login-submit').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="socket-state"]')?.getAttribute('data-state') === 'open', null, { timeout: 30000 });
  check(`${cfg.family}: logged in, the event socket open`, true);
  for (const line of cfg.lines) {
    const ws = words(line);
    const [path, verb] = ws;
    const label = line.length > 110 ? line.slice(0, 110) + '...' : line;
    if (path === '/commit') await commit(args(ws.slice(1)));
    else if (path === '/confirm') await confirm();
    else if (verb === 'add') await addRow(path, args(ws.slice(2)), label);
    else if (verb === 'set' && ws[2] && !ws[2].includes('=')) await setRow(path, ws[2], args(ws.slice(3)), label);
    else if (verb === 'set') await setSingleton(path, args(ws.slice(2)), label);
    else die(`no way to do: ${line}`);
    done++;
    if (done % 25 === 0) console.log(`.... ${done} of ${cfg.lines.length} lines, ${Math.round((Date.now() - t0) / 1000)} s`);
  }
  await closeAll();
  await shot('done');
  if (cfg.everyWindow) await everyWindow();
  check(`${cfg.family}: every line done through the interface`, done === cfg.lines.length, `${done} of ${cfg.lines.length}`);
  check(`${cfg.family}: nothing left pending after the commit`, (await pending()) === 0, String(await pending()));
} catch (e) {
  await shot('failed');
  console.log(`FAIL stopped at line ${done + 1}: ${cfg.lines[done]}: ${String(e).slice(0, 400)}`);
  failed++;
}
check(`${cfg.family}: no policy violations`, csp.length === 0, csp.slice(0, 3).map((v) => `${v.directive} ${v.blocked} ${v.sample}`).join(' | '));
check(`${cfg.family}: no page errors`, errors.length === 0, errors.slice(0, 3).join(' | '));
writeFileSync(join(cfg.out, 'writes.txt'), writes.join('\n') + '\n');
console.log(`${done} lines, ${writes.length} writes by the page, ${Math.round((Date.now() - t0) / 1000)} s`);
await browser.close();
if (failed) {
  console.log(`${failed} failed`);
  process.exit(1);
}
console.log('TOPOLOGY CONFIGURED');

// The checks on the reference topology: a box with the product's whole schema and the
// reference topology typed into its CLI (internal/web/uxb_test.go), the page driven in headless Edge. It checks
// what the owner asked for, each with its control, and takes the screenshots of the firewall, NAT, routes and
// address windows in both themes at 1366x768 and 1920x1080 for the usability review.
//
//   node e2e/uxb.mjs <config.json>     (url, family, user, password, out)
//
// It prints UXB PASSED when every check held and the page logged no policy violation and no error.
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as pw from 'playwright-core';

const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
mkdirSync(cfg.out, { recursive: true });
const fam = cfg.family;
const browser = await pw.chromium.launch({ channel: cfg.channel ?? 'msedge', headless: true });
let failed = 0;
function check(name, ok, detail = '') {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${fam}: ${name}${detail ? `: ${detail}` : ''}`);
  if (!ok) failed++;
  return ok;
}
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1920, height: 1080 }, colorScheme: 'light' });
const page = await ctx.newPage();
const csp = [];
const errors = [];
await page.exposeBinding('__cspReport', (_s, v) => csp.push(v));
await page.addInitScript(() => {
  document.addEventListener('securitypolicyviolation', (e) => window.__cspReport({ directive: e.effectiveDirective, blocked: e.blockedURI, sample: (e.sample || '').slice(0, 80) }));
});
page.on('pageerror', (e) => errors.push(String(e).slice(0, 300)));
page.on('console', (m) => m.type() === 'error' && !/Failed to load resource|status of 40[134]|status of 409|status of 422|status of 50[0-9]/.test(m.text()) && errors.push(m.text().slice(0, 300)));
page.setDefaultTimeout(15000);
// What the box answered the page's own read of the built-in services.
let builtinsStatus = 0;
page.on('response', (r) => r.url().includes('/service-list/action/builtins') && (builtinsStatus = r.status()));

const open = (o) => page.evaluate((x) => window.__fw.wm.open(x), o);
const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
const maximise = (id) => page.evaluate((i) => window.__fw.wm.place(i, { x: 0, y: 0, w: window.innerWidth - 260, h: window.innerHeight - 90 }), id);
const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
const wait = (ms) => page.waitForTimeout(ms);
const shot = (name) => page.screenshot({ path: join(cfg.out, `${fam}-${name}.png`) });
const visible = (loc, timeout = 8000) => loc.first().waitFor({ state: 'visible', timeout }).then(() => true, () => false);
const ID = /^[0-9A-HJKMNP-TV-Z]{26}$/;

/** The newest object window for a path, opened by what the caller does. */
async function newObject(path, act) {
  const before = await page.evaluate(() => window.__fw.wm.get().map((w) => w.id));
  await act();
  for (let i = 0; i < 80; i++) {
    const id = await page.evaluate(([p, b]) => window.__fw.wm.get().filter((w) => w.kind === 'object' && w.path === p && !b.includes(w.id)).map((w) => w.id).pop(), [path, before]);
    if (id) return win(id);
    await wait(100);
  }
  return null;
}

/** A form's reference choice box's shown text, and a picker's typed value. */
const refShown = (w, field) => w.locator(`[data-testid="field"][data-field="${field}"] .ant-select-content-has-value`).first().getAttribute('title', { timeout: 1500 }).then((x) => x ?? '', () => '');
const control = (w, field) => w.locator(`[data-testid="field"][data-field="${field}"] .fw-control`).first().getAttribute('data-control').catch(() => '');

/** The options an open choice box offers, each with what it needs (empty when it is offered). */
async function options(w, field) {
  await w.locator(`[data-testid="field"][data-field="${field}"] .ant-select`).first().click();
  await wait(300);
  const out = await page.locator('.ant-select-dropdown:visible [data-testid="enum-option"]').evaluateAll((els) => Object.fromEntries(els.map((e) => [e.getAttribute('data-value'), e.getAttribute('data-needs') ?? ''])));
  await page.keyboard.press('Escape');
  return out;
}

async function chooseEnum(w, field, value) {
  await w.locator(`[data-testid="field"][data-field="${field}"] .ant-select`).first().click();
  await page.locator(`.ant-select-dropdown:visible [data-testid="enum-option"][data-value="${value}"]`).first().click();
  await wait(200);
}

const shots = [];
try {
  await page.goto(cfg.url + '/', { waitUntil: 'load' });
  await page.locator('#fw-name').fill(cfg.user);
  await page.locator('#fw-password').fill(cfg.password);
  await page.getByTestId('login-submit').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="socket-state"]')?.getAttribute('data-state') === 'open', null, { timeout: 30000 });
  await closeAll();

  // ---------------------------------------------- a rule list's from and to are zone names in their colours
  let id = await open({ kind: 'list', path: '/firewall/rule' });
  await maximise(id);
  const rl = win(id);
  await visible(rl.locator('[data-testid="list-row"]'));
  await wait(800);
  const row = rl.locator('[data-testid="list-row"]').filter({ hasText: 'trust-out' }).first();
  const cells = await row.locator('[data-testid="ref-cell"]').evaluateAll((els) => els.map((e) => ({ text: e.textContent, ids: e.getAttribute('data-ids'), chips: [...e.querySelectorAll('[data-testid="zone-chip"]')].map((c) => `${c.getAttribute('data-zone')}:${c.getAttribute('data-color')}`) })));
  check('the rule list shows from and to by name, as chips in the zones\' colours', cells.length >= 2 && cells[0].text === 'TRUST' && cells[1].text === 'INTERNET' && cells[0].chips[0] === 'TRUST:green' && cells[1].chips[0] === 'INTERNET:red', JSON.stringify(cells));
  check('and the id is kept for the hover, not shown (the control: the stored value is an id)', cells.length >= 2 && ID.test(cells[0].ids ?? '') && !ID.test(cells[0].text ?? ''), cells[0]?.ids);
  // The zone list: each zone's name is its chip in its own colour, as the rules window draws it (the colour column keeps its word).
  const zl = await open({ kind: 'list', path: '/firewall/zone' });
  await maximise(zl);
  await visible(win(zl).locator('[data-testid="list-row"]'));
  await wait(800);
  const zchips = await win(zl).locator('[data-testid="list-row"] [data-testid="zone-chip"]').evaluateAll((els) => els.map((c) => `${c.getAttribute('data-zone')}:${c.getAttribute('data-color')}:${c.classList.contains('fw-zone-' + c.getAttribute('data-color'))}`));
  check('the zone list shows each zone as its chip in its colour', ['TRUST:green:true', 'INTERNET:red:true'].every((x) => zchips.includes(x)), zchips.join(','));
  check('the zone list, the control: one chip for each row, with the name written in it', (await win(zl).locator('[data-testid="list-row"]').count()) === zchips.length && (await win(zl).locator('[data-testid="zone-chip"]').first().innerText()).length > 0);
  await closeAll();
  id = await open({ kind: 'list', path: '/firewall/rule' });
  await maximise(id);
  const rl2 = win(id);
  await visible(rl2.locator('[data-testid="list-row"]'));
  await wait(800);
  const words = await rl2.locator('[data-testid="list-row"]').filter({ hasText: 'admin-ping' }).first().locator('[data-testid="ref-cell"]').allInnerTexts();
  check('a word (self) is shown as itself', words.includes('self'), words.join(','));
  const anyId = await rl2.locator('[data-testid="list-row"]').evaluateAll((els, re) => els.some((e) => new RegExp(re).test(e.textContent ?? '')), '[0-9A-HJKMNP-TV-Z]{26}');
  check('no row of the list shows a raw id', !anyId);
  await closeAll();

  // ---------------------------------------------- an address list shows each address's network, one list per family
  let rowsSeen = 0;
  for (const [path, addr, net, fam] of [['/ip/address', '192.0.2.17/28', '192.0.2.16/28', 'IPv4'], ['/ipv6/address', '2001:db8:11::1/64', '2001:db8:11::/64', 'IPv6']]) {
    id = await open({ kind: 'list', path });
    await maximise(id);
    const al = win(id);
    await visible(al.locator('[data-testid="list-row"]'));
    await wait(1500);
    const heads = await al.locator('[role="columnheader"]').allInnerTexts();
    check(`${fam}: the address list has the network column (effective-network), not the far end field`, heads.some((h) => h.includes('effective-network')) && !heads.some((h) => /^network$/.test(h.trim())), heads.join('|'));
    const r = (await al.locator('[data-testid="list-row"]').filter({ hasText: addr }).first().innerText()).replace(/\s+/g, ' ');
    check(`${fam}: ${addr} is on ${net}`, r.includes(net), r);
    const n = await al.locator('[data-testid="list-row"]').evaluateAll((els) => els.length);
    rowsSeen += n;
    check(`${fam}: every row has its network`, (await al.locator('[data-testid="list-row"]').filter({ hasNotText: '/' }).count()) === 0 && n > 0, String(n));
    // The other family's address is not in this list (the control is the check above, which finds this family's).
    const other = fam === 'IPv4' ? '2001:db8:11::1/64' : '192.0.2.17/28';
    check(`${fam}: the other family's address is not in this list`, (await al.locator('[data-testid="list-row"]').filter({ hasText: other }).count()) === 0);
    if (fam === 'IPv4') {
      check('a column no row has a value in (label) is left out by default', !heads.some((h) => h.trim() === 'label'), heads.join('|'));
      await al.getByTestId('list-columns').click().catch(() => {});
      await wait(300);
      const chooser = await page.locator('.ant-dropdown:visible .ant-dropdown-menu-item').allInnerTexts();
      await page.keyboard.press('Escape');
      check('and the chooser still offers it (the control)', chooser.some((c) => c.trim() === 'label'), chooser.slice(0, 12).join('|'));
    }
    await closeAll();
  }
  check('the two address lists hold the topology between them', rowsSeen > 30, String(rowsSeen));

  // ---------------------------------------------- NAT: what the family and the action rule out
  const nat = await newObject('/firewall/nat', () => open({ kind: 'object', path: '/firewall/nat' }));
  let o = await options(nat, 'action');
  check('NAT: nptv6 is not offered on the default family (ipv4), and says why', !!o.nptv6 && /family/.test(o.nptv6), JSON.stringify(o));
  check('NAT: masquerade is (the control)', o.masquerade === '', JSON.stringify(o));
  check('NAT: the NPTv6 fields are out of sight with no action', (await nat.locator('[data-testid="field"][data-field="inside-prefix"]').count()) === 0);
  await chooseEnum(nat, 'family', 'ipv6');
  o = await options(nat, 'action');
  check('NAT: on family ipv6, nptv6 is offered', o.nptv6 === '', JSON.stringify(o));
  await chooseEnum(nat, 'action', 'nptv6');
  check('NAT: and with nptv6 chosen, its prefixes are in the form', (await nat.locator('[data-testid="field"][data-field="inside-prefix"]').count()) === 1);
  check('NAT: and the matches it takes none of are not (the control: src-address)', (await nat.locator('[data-testid="field"][data-field="src-address"]').count()) === 0);
  const fo = await options(nat, 'family');
  check('NAT: with nptv6, family ipv4 and both say what they need', !!fo.ipv4 && !!fo.both && fo.ipv6 === '', JSON.stringify(fo));
  await maximise(await page.evaluate(() => window.__fw.wm.get().slice(-1)[0].id));
  shots.push(['nat-form', null]);
  await shot('nat-nptv6-form');
  await closeAll();

  // ---------------------------------------------- the rule form: names are picked, protocols offered
  const rule = await newObject('/firewall/rule', () => open({ kind: 'object', path: '/firewall/rule' }));
  // The rule's interfaces and more are advanced (A-4850): the form's one Show advanced switch shows them.
  await rule.getByTestId('show-advanced').click();
  await wait(300);
  check('rule: in-interface is a picker', (await control(rule, 'in-interface')) === 'pick');
  check('rule: protocol, src-alias, dst-service are pickers', (await control(rule, 'protocol')) === 'picks' && (await control(rule, 'src-alias')) === 'pick' && (await control(rule, 'dst-service')) === 'picks');
  await rule.locator('[data-testid="field"][data-field="in-interface"] input').first().click();
  await rule.locator('[data-testid="field"][data-field="in-interface"] input').first().fill('e-tr');
  await wait(600);
  let opts = await page.locator('.ant-select-dropdown:visible [data-testid="pick-option"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-value')));
  check('rule: typing e-tr offers e-trust from the box\'s interfaces', opts.includes('e-trust') && !opts.includes('e-wan'), opts.join(','));
  await rule.locator('[data-testid="field"][data-field="in-interface"] input').first().fill('!e-w');
  await wait(400);
  opts = await page.locator('.ant-select-dropdown:visible [data-testid="pick-option"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-value')));
  check('rule: with ! it offers not e-wan', opts.includes('!e-wan'), opts.join(','));
  await page.keyboard.press('Escape');
  await rule.locator('[data-testid="field"][data-field="protocol"] .ant-select').first().click();
  await wait(400);
  opts = await page.locator('.ant-select-dropdown:visible [data-testid="pick-option"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-value')));
  check('rule: protocol offers tcp, udp and icmp', ['tcp', 'udp', 'icmp'].every((p) => opts.includes(p)), opts.join(','));
  await page.keyboard.type('47');
  await page.keyboard.press('Enter');
  await page.keyboard.press('Escape');
  const tags = await rule.locator('[data-testid="field"][data-field="protocol"] [data-testid="pick-tag"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-value')));
  check('rule: a protocol number is typed in', tags.includes('47'), tags.join(','));
  await rule.locator('[data-testid="field"][data-field="src-alias"] input').first().click();
  await wait(500);
  opts = await page.locator('.ant-select-dropdown:visible [data-testid="pick-option"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-value')));
  check('rule: src-alias offers the aliases', opts.includes('admins') && opts.includes('nas'), opts.join(','));
  await page.keyboard.press('Escape');
  // The list shows only its first dozen options on a box with a real firewall (the built-in services come first by
  // name), so each service is searched for and read from what the search offers; a search for a name no service
  // has offers neither (the control).
  const service = rule.locator('[data-testid="field"][data-field="dst-service"] .ant-select').first();
  const offered = async (term) => {
    await service.click();
    await page.keyboard.type(term);
    await wait(800);
    const got = await page.locator('.ant-select-dropdown:visible [data-testid="pick-option"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-value')));
    await page.keyboard.press('Escape');
    await page.keyboard.press('Control+a');
    await page.keyboard.press('Backspace');
    return got;
  };
  // The built-in services come from the service list's builtins action, which the firewall's subsystem answers:
  // on a box without it the box's own are offered alone.
  const builtins = builtinsStatus;
  const ownOffered = await offered('printing');
  const builtinOffered = await offered('https');
  const noneOffered = await offered('zz-no-such-service');
  if (builtins === 200) check("rule: dst-service offers the box's own (printing) and the built-in ones (https), each searched for", ownOffered.includes('printing') && builtinOffered.includes('https'), JSON.stringify({ ownOffered, builtinOffered }));
  else {
    check("rule: dst-service offers the box's own (printing), searched for", ownOffered.includes('printing'), ownOffered.join(','));
    console.log(`note ${fam}: this box does not answer the built-in services (${builtins}), so they are not offered here`);
  }
  check('rule: dst-service, the control: a search for no service offers neither', !noneOffered.includes('printing') && !noneOffered.includes('https'), noneOffered.join(','));
  await page.keyboard.press('Escape');
  await chooseEnum(rule, 'action', 'reject');
  o = await options(rule, 'reject-with');
  check('rule: tcp-reset is not offered while the protocols are not tcp alone', !!o['tcp-reset'] && o['icmp-port-unreachable'] === '', JSON.stringify(o));
  await maximise(await page.evaluate(() => window.__fw.wm.get().slice(-1)[0].id));
  await shot('rule-form');
  await closeAll();

  // ---------------------------------------------- Add from a zone fills it in; from the global list nothing
  const zw = await newObject('/firewall/zone', () => open({ kind: 'object', path: '/firewall/zone', row: 'TRUST' }));
  await visible(zw.getByTestId('zone-add-rule'));
  const fromZone = await newObject('/firewall/rule', () => zw.getByTestId('zone-add-rule').click());
  await wait(800);
  check('Add rule from a zone\'s window fills in from', (await refShown(fromZone, 'from')) === 'TRUST', await refShown(fromZone, 'from'));
  check('and leaves to for the user', (await refShown(fromZone, 'to')) === '', await refShown(fromZone, 'to'));
  await closeAll();
  id = await open({ kind: 'list', path: '/firewall/rule' });
  const plain = await newObject('/firewall/rule', () => win(id).getByTestId('list-add').click());
  await wait(800);
  check('Add from the global list fills in nothing (the control)', (await refShown(plain, 'from')) === '' && (await refShown(plain, 'to')) === '');
  await closeAll();

  // ---------------------------------------------- the rules window by from zone (its pairs need the firewall's matrix)
  id = await open({ kind: 'rules', path: '/firewall/rule', arg: '{}' });
  await maximise(id);
  const rw = win(id);
  await visible(rw.locator('[data-testid="rules-zone"]'), 10000);
  const zones = await rw.locator('[data-testid="rules-zone"]').count().catch(() => 0);
  check('the rules window lists the rules by from zone (the pairs the rules name, where the box has no matrix)', zones >= 15, String(zones));
  const trust = rw.locator('[data-testid="rules-zone"][data-zone="TRUST"]');
  if ((await trust.getAttribute('data-open')) !== '1') await trust.getByTestId('rules-zone-toggle').click();
  check('a zone opens onto its pairs', (await trust.locator('[data-testid="rules-pair"]').count()) === 3, String(await trust.locator('[data-testid="rules-pair"]').count()));
  const pairAdd = await newObject('/firewall/rule', () => trust.locator('[data-testid="rules-pair"][data-pair="TRUST>SERVERS"]').getByTestId('rules-pair-add').click());
  await wait(800);
  check('Add on a pair fills in its from and to', (await refShown(pairAdd, 'from')) === 'TRUST' && (await refShown(pairAdd, 'to')) === 'SERVERS', `${await refShown(pairAdd, 'from')} > ${await refShown(pairAdd, 'to')}`);
  await page.evaluate(() => { const w = window.__fw.wm.get().filter((x) => x.kind === 'object').pop(); if (w) window.__fw.wm.close(w.id); });
  const rerr = await rw.locator('.fw-list-error').allInnerTexts();
  console.log(`note ${fam}: the rules window shows ${zones} from zones${rerr.length ? `; it says ${rerr.join(' ').slice(0, 160)}` : ''}`);
  await shot('rules-window');

  // ---------------------------------------------- screenshots for the review: both themes, two sizes
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const [w, h] of [
      [1366, 768],
      [1920, 1080],
    ]) {
      await page.setViewportSize({ width: w, height: h });
      for (const [name, spec] of [
        ['rules', { kind: 'rules', path: '/firewall/rule', arg: '{}' }],
        ['rule-list', { kind: 'list', path: '/firewall/rule' }],
        ['nat-list', { kind: 'list', path: '/firewall/nat' }],
        ['routes', { kind: 'list', path: '/ip/route' }],
        ['routes6', { kind: 'list', path: '/ipv6/route' }],
        ['addresses', { kind: 'list', path: '/ip/address' }],
        ['zones', { kind: 'list', path: '/firewall/zone' }],
      ]) {
        await closeAll();
        const wid = await open(spec);
        await maximise(wid);
        await wait(1200);
        await shot(`${name}-${scheme}-${w}`);
      }
    }
  }
  await closeAll();
} catch (e) {
  await shot('failed').catch(() => {});
  check('the run went to the end', false, String(e?.stack ?? e).slice(0, 600));
}
check('no policy violations', csp.length === 0, csp.slice(0, 3).map((v) => `${v.directive} ${v.blocked} ${v.sample}`).join(' | '));
check('no page errors', errors.length === 0, errors.slice(0, 3).join(' | '));
await browser.close();
if (failed) {
  console.log(`${failed} failed`);
  process.exit(1);
}
console.log('UXB PASSED');

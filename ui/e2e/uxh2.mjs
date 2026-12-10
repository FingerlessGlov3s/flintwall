// T-UI-29, part of the browser tour: object forms and window chrome. A new GRE or
// WireGuard opens on its tunnel; no section holds one field; the Enabled switch is in the title bar and is the same
// `disabled` field (same pending change, same CLI); a window is titled by the menu's name with the CLI path as its small
// subtitle, and never by a row id; the Status, Traffic and Log tabs are there only for what has something to show, in
// one order; the bottom bar keeps the form's buttons apart from its links, and shows no Save on a tab that has none;
// a placeholder is never a value; a new interface name is typed, not chosen. Each check reads the page and has a
// control that fails when what it looks for is not there.
//
//   FLINTWALL_UI_TOUR_ONLY=uxh2 runs only this part, for working on it; it never prints TOUR PASSED.

/** The sections of one field in a schema: an object with two sections or more, a section with one field that is not `disabled`. */
export function oneFieldSections(objects) {
  const out = [];
  for (const o of objects) {
    if (o.path.startsWith('/test/')) continue; // the tour box's own stand-ins are not the product's
    const by = new Map();
    for (const f of o.fields ?? []) if (f.name !== 'disabled') by.set(f.group ?? '', [...(by.get(f.group ?? '') ?? []), f.name]);
    if (by.size < 2) continue;
    for (const [g, names] of by) if (names.length === 1) out.push(`${o.path} [${g}] ${names[0]}`);
  }
  return out;
}

/** A placeholder that reads as a value, a rule or an error, rather than a hint. */
export const badPlaceholder = (p, defaults = []) => !!p && (/must be|example|^not set$|^0$|^full$|^1$/.test(p) || defaults.includes(p));

export async function uxh2Step(t) {
  const { fam, page, check, visible, shot, fieldInput } = t;
  const openAt = (spec, at) => page.evaluate(([s, a]) => window.__fw.wm.open(s, a), [spec, at]);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  const tabsOf = (w) => w.locator('.ant-tabs-tab').evaluateAll((es) => es.map((e) => e.textContent.trim()));
  const schema = await page.evaluate(() => fetch('/rest/schema').then((r) => r.json()));
  const byPath = new Map(schema.objects.map((o) => [o.path, o]));
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  // The saved zone has no status in the running configuration yet, and its window reads the running row to compare: both
  // answer 404, as a new row's window does (the alias of the tour's own part is the same case).
  page.__fwAllow404 = [...(page.__fwAllow404 ?? []), '/rest/firewall/zone/h2zone'];

  // ------------------------------------------------------------------ no section holds one field
  const one = oneFieldSections(schema.objects);
  check(`${fam}: T-UI-29: no object of the schema has a section of one field`, one.length === 0, one.join('; '));
  const planted = oneFieldSections([{ path: '/x', fields: [{ name: 'a', group: 'General' }, { name: 'b', group: 'General' }, { name: 'mtu', group: 'MTU' }] }]);
  check(`${fam}: T-UI-29: control: a section of one field (the MTU alone) is one the check finds`, planted.length === 1, planted.join(';'));

  // ------------------------------------------------------------------ a new tunnel opens on its tunnel
  const gid = await openAt({ kind: 'object', path: '/interface/gre' }, { x: 20, y: 10, w: 640, h: 560 });
  let w = win(gid);
  await visible(page, `[data-winid="${gid}"] [data-testid="form"]`);
  await wait(300);
  const groups = await w.locator('[data-testid="section"]').evaluateAll((ss) => ss.map((s) => s.getAttribute('data-group')));
  check(`${fam}: T-UI-29: a new GRE's sections are General, then Tunnel, then Firewall`, JSON.stringify(groups) === JSON.stringify(['General', 'Tunnel', 'Firewall']), groups.join(','));
  const inView = async (name) =>
    w.locator(`[data-field="${name}"]`).evaluate((e) => {
      const r = e.getBoundingClientRect();
      const holder = e.closest('.ant-tabs-content-holder, .ant-tabs-body-holder').getBoundingClientRect();
      return r.top >= holder.top - 1 && r.bottom <= holder.bottom + 1;
    });
  check(`${fam}: T-UI-29: the tunnel's remote-address is on the first screen of a new GRE, with no scrolling`, await inView('remote-address'));
  check(`${fam}: T-UI-29: and so is its local-address`, await inView('local-address'));
  check(`${fam}: T-UI-29: the MTU is in General, not in a section of its own`, (await w.locator('[data-testid="section"][data-group="General"] [data-field="mtu"]').count()) === 1);
  check(`${fam}: T-UI-29: control: a field of the Firewall section is below the tunnel's`, (await w.locator('[data-field="remote-address"]').evaluate((e) => e.getBoundingClientRect().top)) < (await w.locator('[data-field="allow-from"]').evaluate((e) => e.getBoundingClientRect().top)));
  check(`${fam}: T-UI-29: a window of one tab has no tab bar`, await w.locator('.ant-tabs-nav').evaluate((e) => getComputedStyle(e).display === 'none'));
  check(`${fam}: T-UI-29: the form has no field called disabled; the title bar has the Enabled switch, on`, (await w.locator('[data-field="disabled"]').count()) === 0 && (await w.getByTestId('header-enabled-switch').getAttribute('aria-checked')) === 'true');
  const title = await w.getByTestId('win-title').innerText();
  const sub = await w.getByTestId('win-subtitle').innerText();
  check(`${fam}: T-UI-29: the title is the menu's name and the CLI path its subtitle`, !title.trim().startsWith('/') && sub === '/interface/gre' && title.includes('New '), title);
  await shot(page, `${fam}-uxh2-gre-add`);
  // WireGuard: the same order, and the private key and listen port are in the second section.
  await closeAll();
  const wid = await openAt({ kind: 'object', path: '/interface/wireguard' }, { x: 20, y: 10, w: 640, h: 560 });
  w = win(wid);
  await visible(page, `[data-winid="${wid}"] [data-testid="form"]`);
  await wait(300);
  const wg = await w.locator('[data-testid="section"]').evaluateAll((ss) => ss.map((s) => s.getAttribute('data-group')));
  check(`${fam}: T-UI-29: a new WireGuard interface is General, Tunnel, Firewall`, JSON.stringify(wg) === JSON.stringify(['General', 'Tunnel', 'Firewall']), wg.join(','));
  check(`${fam}: T-UI-29: its listen-port and private-key are drawn in the Tunnel section`, (await w.locator('[data-testid="section"][data-group="Tunnel"] [data-field="listen-port"]').count()) === 1 && (await w.locator('[data-testid="section"][data-group="Tunnel"] [data-field="private-key"]').count()) === 1);
  await closeAll();

  // ------------------------------------------------------------------ placeholders are hints, never values
  const PATHS = ['/system/user', '/system/notification', '/firewall/alias-list', '/interface/gre', '/interface/vlan', '/firewall/zone', '/ip/dhcp-server'];
  const seen = [];
  for (const path of PATHS) {
    const id = await openAt({ kind: 'object', path }, { x: 20, y: 10, w: 700, h: 700 });
    await visible(page, `[data-winid="${id}"] [data-testid="form"]`);
    const adv = win(id).getByTestId('show-advanced');
    if (await adv.count()) await adv.click();
    await wait(250);
    const defaults = (byPath.get(path)?.fields ?? []).filter((f) => f.default !== undefined).map((f) => String(f.default));
    const ph = await win(id).locator('input[placeholder], textarea[placeholder], .ant-select-selection-placeholder').evaluateAll((es) => es.map((e) => e.getAttribute('placeholder') ?? e.textContent ?? ''));
    seen.push(...ph.map((p) => [path, p, defaults]));
    await closeAll();
  }
  const bad = seen.filter(([, p, d]) => badPlaceholder(p, d));
  check(`${fam}: T-UI-29: no placeholder of ${PATHS.length} add forms (Show advanced on) is a rule, the word example, a default or a number`, seen.length > 0 && bad.length === 0, bad.map((b) => `${b[0]}: ${b[1]}`).join('; '));
  check(`${fam}: T-UI-29: control: the check finds each kind of bad placeholder`, ['must be 1 to 32 lowercase', 'example', 'not set', '0', 'full', '1500'].every((p, i) => badPlaceholder(p, ['1500'])) && !badPlaceholder('Type a value, then press Enter', ['1500']));

  // ------------------------------------------------------------------ a new interface name is typed
  const vid = await openAt({ kind: 'object', path: '/interface/vlan' }, { x: 20, y: 10, w: 700, h: 640 });
  await visible(page, `[data-winid="${vid}"] [data-testid="form"]`);
  w = win(vid);
  check(`${fam}: T-UI-29: a new VLAN's name is a plain text box, not a list to choose from`, (await w.locator('[data-field="name"] .ant-select').count()) === 0 && (await w.locator('[data-field="name"] input').count()) === 1);
  const order = await w.locator('[data-testid="section"][data-group="General"] [data-testid="field"]').evaluateAll((es) => es.map((e) => e.getAttribute('data-field')));
  check(`${fam}: T-UI-29: and the parent comes before the VLAN id and the protocol`, order.indexOf('parent') >= 0 && order.indexOf('parent') < order.indexOf('vlan-id') && order.indexOf('vlan-id') < order.indexOf('protocol') && order[0] === 'name', order.join(','));
  check(`${fam}: T-UI-29: control: the parent, which does choose among interfaces, is still a list`, (await w.locator('[data-field="parent"] .ant-select').count()) >= 1);
  await closeAll();

  // ------------------------------------------------------------------ the guarded badge says what to do
  const uid = await openAt({ kind: 'object', path: '/system/addon/settings', row: '' }, { x: 20, y: 10, w: 700, h: 700 });
  await visible(page, `[data-winid="${uid}"] [data-testid="form"]`);
  await wait(500);
  const marks = await win(uid).getByTestId('guard-mark').evaluateAll((es) => es.map((e) => e.textContent.trim()));
  check(`${fam}: T-UI-29: a guarded field's badge says what it needs, not only "guarded"`, marks.length > 0 && marks.every((m) => m !== 'guarded' && m.length > 8), `${marks.length} badges: ${marks.join('|')}; guarded fields: ${(byPath.get('/system/addon/settings')?.fields ?? []).filter((f) => f.guard).map((f) => f.name + (f.advanced ? '~' : '')).join(',')}`);
  await closeAll();

  // ------------------------------------------------------------------ the Enabled switch is the field disabled
  const zid = await openAt({ kind: 'object', path: '/firewall/zone' }, { x: 20, y: 10, w: 700, h: 640 });
  w = win(zid);
  await visible(page, `[data-winid="${zid}"] [data-testid="form"]`);
  await fieldInput(w, 'name').fill('h2zone');
  const saveBtn = w.getByTestId('form-save');
  check(`${fam}: T-UI-29: control: with only a name typed Save is on, and the switch is on`, !(await saveBtn.isDisabled()) && (await w.getByTestId('header-enabled-switch').getAttribute('aria-checked')) === 'true');
  const count0 = await w.locator('.fw-count').innerText();
  await w.getByTestId('header-enabled-switch').click();
  await wait(200);
  const count1 = await w.locator('.fw-count').innerText();
  check(`${fam}: T-UI-29: turning the switch off is one more pending change, as turning the old field on was`, count0.includes('1 changed') && count1.includes('2 changed'), `${count0} / ${count1}`);
  await w.getByTestId('form-save').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') !== '0', null, { timeout: 8000 }).catch(() => {});
  const rowWin = page.locator('[data-testid="window"][data-path="/firewall/zone"]').last();
  await rowWin.getByTestId('header-enabled-switch').waitFor({ timeout: 8000 }).catch(() => {});
  // The row is read before the switch shows it: the name box fills first.
  await page.waitForFunction(() => document.querySelector('[data-path="/firewall/zone"] [data-field="name"] input')?.value === 'h2zone', null, { timeout: 8000 }).catch(() => {});
  await wait(300);
  check(`${fam}: T-UI-29: the saved zone opens with the switch off: the same field, read back from the candidate`, (await rowWin.getByTestId('header-enabled-switch').getAttribute('aria-checked')) === 'false');
  await rowWin.getByTestId('copy-cli').click();
  const cli = await page.getByTestId('cli-text').innerText();
  check(`${fam}: T-UI-29: and its CLI line sets disabled, as before`, /disabled=yes/.test(cli), cli);
  await page.keyboard.press('Escape');
  const rowTitle = await rowWin.getByTestId('win-title').innerText();
  const task = await page.locator('[data-testid="task"]').allInnerTexts();
  check(`${fam}: T-UI-29: the row's title and its taskbar entry are the menu's name and the zone's name`, /: h2zone/.test(rowTitle) && task.some((x) => /: h2zone/.test(x)) && !task.some((x) => /[0-9A-Z]{26}/.test(x)), `${rowTitle} / ${task.join('|')}`);

  // ------------------------------------------------------------------ the bottom bar and the tabs of a row
  check(`${fam}: T-UI-29: the form's buttons are in a group of their own on General, and the links to other windows in another`, (await rowWin.getByTestId('foot-form').getByTestId('form-save').count()) === 1 && (await rowWin.getByTestId('foot-links').getByTestId('form-save').count()) === 0 && (await rowWin.getByTestId('foot-links').getByTestId('object-fw-log').count()) === 1 && (await rowWin.getByTestId('foot-form').getByTestId('object-fw-log').count()) === 0);
  const zt = await tabsOf(rowWin);
  check(`${fam}: T-UI-29: a zone has General and Status, and no Traffic tab (its totals are in Status)`, zt[0] === 'General' && zt.includes('Status') && !zt.includes('Traffic'), zt.join(','));
  await fieldInput(rowWin, 'comment').fill('changed here');
  await rowWin.locator('.ant-tabs-tab', { hasText: 'Status' }).click();
  await wait(300);
  check(`${fam}: T-UI-29: on the Status tab there is no Revert, no Save and no Copy as CLI`, (await rowWin.getByTestId('foot-form').count()) === 0 && (await rowWin.getByRole('button', { name: 'Revert' }).count()) === 0 && (await rowWin.getByTestId('form-save').count()) === 0);
  check(`${fam}: T-UI-29: the header switch waits on that tab, with the reason`, (await rowWin.getByTestId('header-enabled-switch').isDisabled()) && ((await rowWin.getByTestId('header-enabled').getAttribute('title')) ?? '').includes('General'));
  check(`${fam}: T-UI-29: the links stay, and an unsaved change is said, with a way back to it`, (await rowWin.getByTestId('foot-links').count()) === 1 && (await rowWin.getByTestId('unsaved-link').count()) === 1);
  await rowWin.getByTestId('unsaved-link').click();
  await wait(300);
  check(`${fam}: T-UI-29: it goes back to General, where Save is`, (await rowWin.getByTestId('form-save').count()) === 1 && (await rowWin.getByTestId('form-save').isEnabled()));
  await rowWin.getByRole('button', { name: 'Revert' }).click();
  await closeAll();

  // ------------------------------------------------------------------ a tool, and an interface
  const toolId = await openAt({ kind: 'object', path: '/tool/wol', row: '' }, { x: 20, y: 10, w: 760, h: 640 });
  await visible(page, `[data-winid="${toolId}"] [data-testid="object-window"]`);
  await wait(500);
  const tt = await tabsOf(win(toolId));
  check(`${fam}: T-UI-29: Wake-on-LAN has no Traffic and no Log tab`, !tt.includes('Traffic') && !tt.includes('Log') && tt[0] === 'General', tt.join(','));
  await closeAll();
  await openAt({ kind: 'list', path: '/interface/ethernet' }, { x: 20, y: 10, w: 900, h: 400 });
  const eth = page.locator('[data-testid="list-window"][data-path="/interface/ethernet"]');
  await eth.locator('[data-row="ether3"]').waitFor({ timeout: 10000 });
  await eth.locator('[data-row="ether3"]').dblclick();
  const ew = page.locator('[data-testid="window"][data-path="/interface/ethernet"]').last();
  await ew.getByTestId('form').waitFor();
  const et = await tabsOf(ew);
  check(`${fam}: T-UI-29: an Ethernet port has General and Status, and no Traffic tab (the graph is in Status; changed by T-UI-31)`, et.indexOf('General') === 0 && et.indexOf('Status') === 1 && !et.includes('Traffic'), et.join(','));
  const monitorInSchema = (byPath.get('/interface/ethernet')?.actions ?? []).some((a) => a.name === 'monitor');
  check(`${fam}: T-UI-29: the monitor action, which only returns the Status, is not a button (control: the schema has it)`, monitorInSchema && (await ew.locator('[data-testid="action"][data-action="monitor"]').count()) === 0 && (await ew.locator('[data-testid="action"]').count()) > 0);
  check(`${fam}: T-UI-29: the Capture and Traffic graph links are in the links group, apart from Save`, (await ew.getByTestId('foot-links').getByTestId('object-traffic').count()) === 1 && (await ew.getByTestId('foot-form').getByTestId('object-traffic').count()) === 0);
  const ethTitle = await ew.getByTestId('win-title').innerText();
  check(`${fam}: T-UI-29: the port's window is the menu's name and the port's name, with its CLI path as the subtitle`, ethTitle.includes(': ether3') && !ethTitle.trim().startsWith('/') && (await ew.getByTestId('win-subtitle').innerText()) === '/interface/ethernet', ethTitle);
  await shot(page, `${fam}-uxh2-ethernet`);
  await closeAll();

  // ------------------------------------------------------------------ a row with no name is not titled by its id
  await openAt({ kind: 'list', path: '/firewall/policy' }, { x: 20, y: 10, w: 900, h: 400 });
  const pol = page.locator('[data-testid="list-window"][data-path="/firewall/policy"]');
  await pol.locator('[data-row]').first().waitFor({ timeout: 10000 });
  check(`${fam}: T-UI-29: (setup) the box has a zone policy row`, (await pol.locator('[data-row]').count()) > 0);
  await pol.locator('[data-row]').first().dblclick();
  const pw = page.locator('[data-testid="window"][data-path="/firewall/policy"]').last();
  await pw.getByTestId('form').waitFor();
  await wait(500);
  const polTitle = await pw.getByTestId('win-title').innerText();
  check(`${fam}: T-UI-29: a zone policy row is titled by its two zones ("from > to"), not by its id`, / > /.test(polTitle) && !/[0-9A-Z]{26}/.test(polTitle), polTitle);
  check(`${fam}: T-UI-29: control: its CLI path is the subtitle, and the title does not start with it`, (await pw.getByTestId('win-subtitle').innerText()) === '/firewall/policy' && !polTitle.trim().startsWith('/firewall'));
  await shot(page, `${fam}-uxh2-policy`);
  await closeAll();

  // The special windows are titled by the menu's name too.
  const mid = await openAt({ kind: 'matrix', path: '/firewall/policy' }, { x: 20, y: 10, w: 900, h: 520 });
  await wait(500);
  const mt = await win(mid).getByTestId('win-title').innerText();
  check(`${fam}: T-UI-29: the zone matrix is titled Zone matrix, with /firewall/policy matrix as its subtitle`, mt.includes('Zone matrix') && (await win(mid).getByTestId('win-subtitle').innerText()) === '/firewall/policy matrix', mt);
  await closeAll();

  // Put back what this part saved.
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '0', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: T-UI-29: (cleanup) nothing is left pending`, (await page.getByTestId('pending').getAttribute('data-count')) === '0');
}

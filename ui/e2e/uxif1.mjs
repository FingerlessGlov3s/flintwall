// T-UI-45, the browser part: a row of the Interfaces window opens where its settings are, and never a window with nothing
// to edit (owner report). A port no settings row names (ether1 here, as eth0 on a fresh box) opens its type's add form
// filled in, and adding it stages a row with the MTU typed; a port with a row (ether3) opens its own window; the kernel's
// loopback opens its status, which says why it has no settings. The right-click menu has Edit or Create settings first,
// Enable or Disable where the type's row has one, Status and Copy name, and the interface's own items; the status window
// has an Edit or Create settings button. Each check reads the page, and has a control that fails when what it looks for
// is not there. The candidate it stages is discarded at the end, so the rest of the tour sees the box as it was.
//
//   FLINTWALL_UI_TOUR_ONLY=uxif1 runs only this part, for working on it; it never prints TOUR PASSED.
import { pickTheme } from './theme.mjs';

export async function uxif1Step(t) {
  const { fam, page, check, shot } = t;
  const open = (spec) => page.evaluate((s) => window.__fw.wm.open(s), spec);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const wait = (ms) => page.waitForTimeout(ms);
  const winOf = (path, row) => page.locator(`[data-testid="object-window"][data-path="${path}"][data-row="${row}"]`).last();
  const seen = (loc, ms = 6000) => loc.waitFor({ timeout: ms }).then(() => true, () => false);
  const list = page.locator('[data-testid="list-window"][data-path="/interface"]').last();
  const freshList = async () => {
    await closeAll();
    await open({ kind: 'list', path: '/interface' });
    await list.locator('[data-row="ether1"]').waitFor({ timeout: 10000 });
  };
  const menuKeys = async (name) => {
    await list.locator(`[data-row="${name}"]`).click({ button: 'right' });
    await page.getByTestId('context-menu').waitFor({ timeout: 3000 });
    const out = await page.locator('[data-testid="context-menu"] [role="menuitem"]').evaluateAll((els) => els.map((e) => ({ key: e.getAttribute('data-key'), label: e.textContent.trim() })));
    return out;
  };
  const shut = () => page.keyboard.press('Escape');
  await page.evaluate(() => window.__fw.push.off(true));
  await closeAll();
  await pickTheme(page, 'Light');
  await page.setViewportSize({ width: 1600, height: 1000 });
  await wait(300);
  // The policy: what the box has, read from the box, apart from the page.
  const read = await page.evaluate(() => fetch('/rest/interface?limit=1000', { headers: { 'X-Flintwall-Background': '1' } }).then((r) => r.json()));
  const byName = Object.fromEntries((read.rows ?? []).map((r) => [String(r.name ?? r.status?.name), r.status ?? r]));
  check(`${fam}: T-UI-45: the box has a port no settings row names (ether1, owner kernel) and one that has a row (ether3, owner static)`, byName.ether1?.owner === 'kernel' && byName.ether3?.owner === 'static', JSON.stringify([byName.ether1?.owner, byName.ether3?.owner]));

  // ------------------------------------------------------------------ double click, Enter
  // Opening a port with no settings row asks first whether a row of that key is there (A-5482: a create whose key a row
  // already has opens that row), and the answer for a port with none is a 404. That probe is this part's own, said here;
  // the later reads of the added, uncommitted row are the same 404.
  page.__fwAllow404 = [...(page.__fwAllow404 ?? []), '/rest/interface/ethernet/ether1'];
  await freshList();
  await list.locator('[data-row="ether1"]').dblclick();
  const add = page.locator('[data-testid="object-window"][data-path="/interface/ethernet"][data-row=""]').last();
  const addOk = await seen(add);
  const dn = addOk ? await add.locator('[data-field="default-name"] input').first().inputValue().catch(() => '') : '';
  check(`${fam}: T-UI-45: a double click on ether1, which has no settings row, opens the Ethernet add form with default-name ether1`, addOk && dn === 'ether1', JSON.stringify({ addOk, dn }));
  check(`${fam}: T-UI-45: the add form says ether1 has no settings row yet`, addOk && (await add.getByTestId('iface-create-note').innerText().catch(() => '')).includes('ether1 has no settings row yet'));
  check(`${fam}: T-UI-45: control: it is not the status window of /interface`, (await winOf('/interface', 'ether1').count()) === 0);
  await shot(page, `${fam}-uxif1-create-light`);
  // Set the MTU and add: the row is staged with what was typed, and the port's own window opens.
  const mtu = add.locator('[data-field="mtu"] input').first();
  await mtu.fill('1400');
  // The new row is only in the candidate: the port's window reads the running config too, to show what is pending, and
  // that read is a 404 until a commit, as for every row added and not yet committed.
  await add.getByTestId('form-save').click();
  const eth1 = winOf('/interface/ethernet', 'ether1');
  check(`${fam}: T-UI-45: Add opens ether1's own Ethernet window`, await seen(eth1));
  await page.waitForFunction(() => Number(document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') ?? 0) > 0, null, { timeout: 8000 }).catch(() => {});
  const staged = await page.evaluate(async () => {
    const cands = await fetch('/rest/candidate').then((r) => r.json());
    const c = (cands.candidates ?? []).find((x) => x.owner === 'alice' && x.pending > 0);
    return c ? fetch('/rest/interface/ethernet/ether1', { headers: { 'X-Flintwall-Candidate': c.id } }).then((r) => r.json()) : null;
  });
  check(`${fam}: T-UI-45: the row is staged in the candidate with default-name ether1 and mtu 1400 (read: ${JSON.stringify(staged)})`, staged?.['default-name'] === 'ether1' && staged?.mtu === 1400);
  // Its window is closed first: a window on a row the discard takes away reads a 404, as it should, which is not this check's.
  await closeAll();
  await wait(300);
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await wait(500);

  await freshList();
  await list.locator('[data-row="ether3"]').focus();
  await page.keyboard.press('Enter');
  check(`${fam}: T-UI-45: control: Enter on ether3, which has a row, opens its own Ethernet window`, await seen(winOf('/interface/ethernet', 'ether3')));

  // ------------------------------------------------------------------ the right-click menu
  await freshList();
  const m1 = await menuKeys('ether1');
  const k1 = m1.map((x) => x.key);
  check(`${fam}: T-UI-45: ether1's menu starts with Create settings, and has Status, Copy name, traffic and capture (${k1.join(',')})`, m1[0]?.key === 'iface-edit' && m1[0]?.label === 'Create settings' && ['iface-status', 'iface-copy', 'traffic', 'capture-if'].every((k) => k1.includes(k)), JSON.stringify(m1));
  check(`${fam}: T-UI-45: no Enable or Disable for a port with no row to hold it`, !k1.includes('iface-toggle'));
  await page.locator('[data-testid="context-menu"] [data-key="iface-status"]').click();
  const st1 = winOf('/interface', 'ether1');
  check(`${fam}: T-UI-45: Status opens ether1's status window`, await seen(st1));
  const note1 = st1.getByTestId('iface-settings');
  check(`${fam}: T-UI-45: the status window says ether1 has no settings row yet`, (await seen(note1)) && (await note1.getAttribute('data-kind')) === 'create' && (await note1.innerText()).includes('no settings row yet'));
  const btn1 = st1.locator('xpath=ancestor::*[@data-testid="window"][1]').getByTestId('iface-edit');
  check(`${fam}: T-UI-45: and its primary button is Create settings`, (await seen(btn1, 3000)) && (await btn1.innerText()).includes('Create settings'));
  await shot(page, `${fam}-uxif1-status-light`);
  await pickTheme(page, 'Dark');
  await shot(page, `${fam}-uxif1-status-dark`);
  await pickTheme(page, 'Light');
  await btn1.click();
  check(`${fam}: T-UI-45: Create settings opens the add form filled in`, (await seen(add)) && (await add.locator('[data-field="default-name"] input').first().inputValue()) === 'ether1');

  await freshList();
  const m2 = await menuKeys('vlan60');
  const k2 = m2.map((x) => x.key);
  check(`${fam}: T-UI-45: control: a VLAN with a row has Edit first, and Disable (${k2.join(',')})`, m2[0]?.key === 'iface-edit' && m2[0]?.label === 'Edit' && m2.some((x) => x.key === 'iface-toggle' && x.label === 'Disable'), JSON.stringify(m2));
  await page.locator('[data-testid="context-menu"] [data-key="iface-edit"]').click();
  check(`${fam}: T-UI-45: Edit opens the VLAN's own window`, await seen(winOf('/interface/vlan', 'vlan60')));

  await freshList();
  const m3 = await menuKeys('lo');
  const k3 = m3.map((x) => x.key);
  check(`${fam}: T-UI-45: the kernel's loopback has no Edit, and Status (${k3.join(',')})`, !k3.includes('iface-edit') && k3[0] === 'iface-status', k3.join(','));
  await shut();
  await list.locator('[data-row="lo"]').dblclick();
  const lo = winOf('/interface', 'lo');
  check(`${fam}: T-UI-45: a double click on lo opens its status window, saying why it has no settings`, (await seen(lo)) && (await lo.getByTestId('iface-settings').getAttribute('data-kind')) === 'none' && (await lo.getByTestId('iface-settings').innerText()).includes("kernel's own loopback"));
  check(`${fam}: T-UI-45: control: and no Edit button there`, (await lo.locator('xpath=ancestor::*[@data-testid="window"][1]').getByTestId('iface-edit').count()) === 0);
  await pickTheme(page, 'Dark');
  await shot(page, `${fam}-uxif1-lo-dark`);
  await pickTheme(page, 'Light');
  // A phone: the status window's note and button fit, and the page does not scroll sideways.
  await closeAll();
  await page.setViewportSize({ width: 420, height: 900 });
  await open({ kind: 'object', path: '/interface', row: 'ether1' });
  const narrow = winOf('/interface', 'ether1');
  await seen(narrow.getByTestId('iface-settings'));
  const fits = await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
  const btnN = page.getByTestId('iface-edit').last();
  const inView = await btnN.evaluate((b) => { const r = b.getBoundingClientRect(); return r.width > 0 && r.left >= 0 && r.right <= innerWidth; }).catch(() => false);
  check(`${fam}: T-UI-45: at 420 wide the page does not scroll sideways, and Create settings is in view`, fits && inView, JSON.stringify({ fits, inView }));
  await shot(page, `${fam}-uxif1-status-narrow`);
  await page.setViewportSize({ width: 1600, height: 1000 });
  await closeAll();
}

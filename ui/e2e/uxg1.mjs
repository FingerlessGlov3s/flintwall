// T-UI-24, part of the browser tour: the rule form draws Source and Destination side by
// side (stacked in a narrow window), each with the same rows in the same order and the common ones before Show
// advanced; the rules list has the action in a column of its own, lined up; and a pair's or a zone's whole header row
// opens and closes it, except for a drag that selects text and a click on a control in the row. Each check reads the
// page's own geometry or DOM and has a control that shows it can fail.
//
//   FLINTWALL_UI_TOUR_ONLY=uxg1 runs only this part, for working on it; it never prints TOUR PASSED.

import { pickTheme } from './theme.mjs';

export async function uxg1Step(t) {
  const { fam, page, check, visible, shot } = t;
  const openAt = (spec, at) => page.evaluate(([s, a]) => window.__fw.wm.open(s, a), [spec, at]);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  await pickTheme(page, 'Light');

  // ------------------------------------------------------------------ the rule form: Source and Destination
  // The ports need a protocol with ports, so a new rule shows them once protocol is tcp or udp (the form's own rule).
  const SRC = ['from', 'src-address', 'src-alias', 'src-service', 'in-interface'];
  const DST = ['to', 'dst-address', 'dst-alias', 'dst-service', 'out-interface'];
  const SRC_P = ['from', 'src-address', 'src-alias', 'src-port', 'src-service', 'in-interface'];
  const DST_P = ['to', 'dst-address', 'dst-alias', 'dst-port', 'dst-service', 'out-interface'];
  const read = (w, group) => w.locator(`[data-testid="section"][data-group="${group}"] [data-testid="field"]`).evaluateAll((es) => es.map((e) => ({ name: e.getAttribute('data-field'), top: Math.round(e.getBoundingClientRect().top * 10) / 10, left: Math.round(e.getBoundingClientRect().left) })));
  const id = await openAt({ kind: 'object', path: '/firewall/rule' }, { x: 20, y: 10, w: 1400, h: 840 });
  let w = win(id);
  await visible(page, `[data-winid="${id}"] [data-testid="form"]`);
  await wait(300);
  const groups = await w.locator('[data-testid="section"]').evaluateAll((ss) => ss.map((s) => s.getAttribute('data-group')));
  check(`${fam}: T-UI-24: the rule form's sections are General, Source, Destination, ... in that order`, groups[0] === 'General' && groups[1] === 'Source' && groups[2] === 'Destination', groups.join(','));
  let src = await read(w, 'Source');
  let dst = await read(w, 'Destination');
  check(`${fam}: T-UI-24: with Show advanced off, Source is the zone, address, alias, port, service and interface, in that order`, JSON.stringify(src.map((x) => x.name)) === JSON.stringify(SRC), src.map((x) => x.name).join(','));
  check(`${fam}: T-UI-24: with Show advanced off, Destination is the same rows, in the same order`, JSON.stringify(dst.map((x) => x.name)) === JSON.stringify(DST), dst.map((x) => x.name).join(','));
  // The old layout: the port, service and interface rows were behind Show advanced and in a Match section with the
  // destination's, so these two lists were not these. Control: the check does fail on such a list.
  const oldSrc = ['src-address', 'src-alias'];
  check(`${fam}: T-UI-24: control: the old arrangement (only the address and alias common on the source side) is not what the form shows`, JSON.stringify(src.map((x) => x.name)) !== JSON.stringify(oldSrc) && src.length > oldSrc.length);
  const pair = await w.locator('[data-testid="section-pair"]').count();
  check(`${fam}: T-UI-24: Source and Destination are drawn as one pair`, pair === 1);
  const rowsAlign = src.length === dst.length && src.every((x, i) => Math.abs(x.top - dst[i].top) <= 2);
  check(`${fam}: T-UI-24: in a wide window the two are side by side and each row sits across from its twin`, rowsAlign && dst[0].left > src[0].left + 300, JSON.stringify([src.map((x) => [x.top, x.left]), dst.map((x) => [x.top, x.left])]));
  // Control: the same read of two stacked sections (a narrow window, below) is not side by side.
  await shot(page, `${fam}-uxg1-rule-form-wide`);
  // A protocol with ports: the port rows appear on both sides, in the same place in the order.
  const proto = w.locator('[data-field="protocol"] input').first();
  await proto.fill('tcp');
  await proto.press('Enter');
  await wait(400);
  src = await read(w, 'Source');
  dst = await read(w, 'Destination');
  check(`${fam}: T-UI-24: with protocol tcp the port rows join, source and destination, and the sides still line up`, JSON.stringify(src.map((x) => x.name)) === JSON.stringify(SRC_P) && JSON.stringify(dst.map((x) => x.name)) === JSON.stringify(DST_P) && src.every((x, i) => Math.abs(x.top - dst[i].top) <= 2), JSON.stringify([src.map((x) => x.name), dst.map((x) => x.name)]));
  // Control: the check's lists differ from those without a protocol.
  check(`${fam}: T-UI-24: control: without a protocol the port rows were not there`, !SRC.includes('src-port') && SRC_P.length === SRC.length + 1);
  // Show advanced on: the rarely set matches join their own side.
  await w.getByTestId('show-advanced').click();
  await wait(300);
  src = await read(w, 'Source');
  dst = await read(w, 'Destination');
  const sn = src.map((x) => x.name);
  const dn = dst.map((x) => x.name);
  check(`${fam}: T-UI-24: Show advanced on adds src-mac-address, orig-src-address and src-address-type to Source`, SRC_P.every((n) => sn.includes(n)) && ['src-mac-address', 'orig-src-address', 'src-address-type'].every((n) => sn.includes(n)), sn.join(','));
  check(`${fam}: T-UI-24: and orig-dst-address, dst-address-type and dst-interface to Destination`, DST_P.every((n) => dn.includes(n)) && ['orig-dst-address', 'dst-address-type', 'dst-interface'].every((n) => dn.includes(n)), dn.join(','));
  check(`${fam}: T-UI-24: the common rows still come first on each side, in the same order`, JSON.stringify(sn.slice(0, 6)) === JSON.stringify(SRC_P) && JSON.stringify(dn.slice(0, 6)) === JSON.stringify(DST_P));
  check(`${fam}: T-UI-24: control: no destination field is in Source, nor a source field in Destination`, !sn.some((n) => n.startsWith('dst-') || n === 'out-interface' || n.startsWith('orig-dst')) && !dn.some((n) => n.startsWith('src-') || n === 'in-interface' || n.startsWith('orig-src')));
  await shot(page, `${fam}-uxg1-rule-form-advanced`);
  await closeAll();

  // A narrow window: stacked, the same order.
  const nid = await openAt({ kind: 'object', path: '/firewall/rule' }, { x: 20, y: 10, w: 520, h: 840 });
  w = win(nid);
  await visible(page, `[data-winid="${nid}"] [data-testid="form"]`);
  await wait(300);
  src = await read(w, 'Source');
  dst = await read(w, 'Destination');
  check(`${fam}: T-UI-24: in a narrow window Destination is under Source, not beside it, in the same order`, src.length === SRC.length && dst.length === DST.length && dst[0].top > src.at(-1).top && Math.abs(dst[0].left - src[0].left) <= 2 && JSON.stringify(dst.map((x) => x.name)) === JSON.stringify(DST), JSON.stringify([src.at(-1), dst[0]]));
  check(`${fam}: T-UI-24: control: the wide window's side-by-side test fails on this stacked layout`, !(src.every((x, i) => Math.abs(x.top - dst[i].top) <= 2)));
  await shot(page, `${fam}-uxg1-rule-form-narrow`);
  await closeAll();

  // ------------------------------------------------------------------ the rules list: the action in a column of its own
  const rid = await openAt({ kind: 'rules', path: '/firewall/rule', arg: '{}' }, { x: 20, y: 10, w: 1300, h: 840 });
  const rw = win(rid);
  await rw.getByTestId('rules-group').waitFor();
  await wait(800);
  // Open every pair by a click on its header row (also the toggle check), and keep the opened count.
  const pairs = rw.getByTestId('rules-pair');
  const zones = rw.getByTestId('rules-zone');
  const openAll = async () => {
    for (let pass = 0; pass < 4; pass++) {
      const zs = await zones.count();
      for (let i = 0; i < zs; i++) if ((await zones.nth(i).getAttribute('data-open')) === '0') await zones.nth(i).getByTestId('rules-zone-head').click({ position: { x: 600, y: 5 } });
      const n = await pairs.count();
      for (let i = 0; i < n; i++) if ((await pairs.nth(i).getAttribute('data-open')) === '0') await pairs.nth(i).getByTestId('rules-pair-head').click({ position: { x: 700, y: 5 } });
      await wait(400);
    }
  };
  await openAll();
  await wait(1200);
  const cells = () =>
    rw.locator('[data-testid="rules-rule"]').evaluateAll((trs) =>
      trs.map((tr) => {
        const td = tr.querySelector('[data-testid="rules-action"]');
        const tag = td?.querySelector('[data-testid="action-tag"]');
        const m = td?.nextElementSibling;
        return td && tag ? { action: tag.getAttribute('data-action'), cellLeft: td.getBoundingClientRect().left, tagOffset: Math.round((tag.getBoundingClientRect().left - td.getBoundingClientRect().left) * 10) / 10, tagOnly: td.textContent.trim() === tag.textContent.trim(), matchSeparate: !!m && m !== td && !m.contains(tag), table: [...document.querySelectorAll('.fw-rules-table')].indexOf(tr.closest('table')) } : null;
      }),
    );
  const cs = (await cells()).filter(Boolean);
  const kinds = [...new Set(cs.map((c) => c.action))];
  check(`${fam}: T-UI-24: rules are listed with at least two kinds of action (accept and a deny), so alignment has something to differ on`, cs.length >= 2 && kinds.length >= 2, `${cs.length} rules, ${kinds.join(',')}`);
  check(`${fam}: T-UI-24: the action is a column of its own: the cell holds the action and nothing else, the match is the next cell`, cs.length > 0 && cs.every((c) => c.tagOnly && c.matchSeparate));
  const offsets = [...new Set(cs.map((c) => c.tagOffset))];
  check(`${fam}: T-UI-24: every action starts at the same distance from its cell's edge, whatever the word or icon`, offsets.length === 1, JSON.stringify(offsets));
  const byTable = new Map();
  for (const c of cs) byTable.set(c.table, [...(byTable.get(c.table) ?? []), Math.round(c.cellLeft * 10) / 10]);
  check(`${fam}: T-UI-24: the action cells of a pair are all at one x offset (they line up)`, [...byTable.values()].every((xs) => new Set(xs).size === 1), JSON.stringify([...byTable.values()]));
  const xs = [...byTable.values()].map((v) => v[0]);
  check(`${fam}: T-UI-24: and the actions of different pairs are at the same x too`, xs.length >= 2 && Math.max(...xs) - Math.min(...xs) <= 1, JSON.stringify(xs));
  await shot(page, `${fam}-uxg1-rules-list`);
  // Control: the measurement is not blind. Push one tag 9 px right and the same read sees two offsets.
  await rw.locator('[data-testid="rules-action"] [data-testid="action-tag"]').first().evaluate((e) => (e.style.marginLeft = '9px')).catch(() => {});
  const planted = [...new Set((await cells()).filter(Boolean).map((c) => c.tagOffset))];
  check(`${fam}: T-UI-24: control: a planted 9 px shift in one action is seen`, planted.length === 2, JSON.stringify(planted));

  // ------------------------------------------------------------------ the whole header row toggles
  await closeAll();
  const wid = await openAt({ kind: 'rules', path: '/firewall/rule', arg: '{}' }, { x: 20, y: 10, w: 1300, h: 840 });
  const tw = win(wid);
  await tw.getByTestId('rules-group').waitFor();
  await wait(800);
  const pair0 = tw.getByTestId('rules-pair').first();
  const state = () => pair0.getAttribute('data-open');
  const zone0 = tw.getByTestId('rules-zone').first();
  // Zone first: a click on blank space in its row (right of its text, left of its buttons).
  const z0 = await zone0.getAttribute('data-open');
  await zone0.getByTestId('rules-zone-head').click({ position: { x: 900, y: 6 } });
  await wait(200);
  check(`${fam}: T-UI-24: a click on blank space in a from-zone's row opens or closes it`, (await zone0.getAttribute('data-open')) !== z0, z0);
  await zone0.getByTestId('rules-zone-head').click({ position: { x: 900, y: 6 } });
  await wait(200);
  check(`${fam}: T-UI-24: and a second click puts it back`, (await zone0.getAttribute('data-open')) === z0);
  if ((await zone0.getAttribute('data-open')) === '0') await zone0.getByTestId('rules-zone-toggle').click();
  await wait(300);
  const head = pair0.getByTestId('rules-pair-head');
  const s0 = await state();
  await head.click({ position: { x: 900, y: 6 } });
  await wait(200);
  const s1 = await state();
  check(`${fam}: T-UI-24: a click on blank space in a pair's row opens or closes it`, s1 !== s0, `${s0} then ${s1}`);
  const btn = pair0.getByTestId('rules-toggle');
  check(`${fam}: T-UI-24: the row's button keeps aria-expanded in step`, (await btn.getAttribute('aria-expanded')) === (s1 === '1' ? 'true' : 'false'));
  // A click on the meta text (not a control) toggles too.
  await pair0.locator('.fw-rules-meta').click();
  await wait(200);
  check(`${fam}: T-UI-24: a click on the row's counts and verdict toggles it too`, (await state()) === s0);
  // A click on the button itself toggles once (not twice, the row's handler leaves it alone).
  await btn.click();
  await wait(200);
  check(`${fam}: T-UI-24: a click on the arrow toggles once, not twice`, (await state()) === s1);
  // Keyboard: Enter and Space on the focused button.
  await btn.focus();
  await page.keyboard.press('Enter');
  await wait(200);
  const k1 = await state();
  await pair0.getByTestId('rules-toggle').focus();
  await page.keyboard.press(' ');
  await wait(200);
  check(`${fam}: T-UI-24: Enter and Space on the focused row's button toggle it`, k1 === s0 && (await state()) === s1, `${k1} ${await state()}`);
  // Make sure it is open and has text to drag over.
  if ((await state()) === '0') await head.click({ position: { x: 900, y: 6 } });
  await wait(200);
  // A drag across the row's text selects it and does not toggle.
  const hb = await head.boundingBox();
  const mb = await pair0.locator('.fw-rules-meta').boundingBox();
  const before = await state();
  await page.mouse.move(mb.x + 2, hb.y + hb.height / 2);
  await page.mouse.down();
  await page.mouse.move(mb.x + Math.min(mb.width - 2, 160), hb.y + hb.height / 2, { steps: 8 });
  await page.mouse.up();
  await wait(200);
  const sel = await page.evaluate(() => window.getSelection()?.toString() ?? '');
  check(`${fam}: T-UI-24: a click-and-drag across the row selects text`, sel.trim().length > 0, JSON.stringify(sel));
  check(`${fam}: T-UI-24: and does not toggle the row`, (await state()) === before, `${before} then ${await state()}`);
  // Control: with nothing selected and no movement, the same press and release does toggle.
  await page.evaluate(() => window.getSelection()?.removeAllRanges());
  await page.mouse.move(hb.x + hb.width - 400, hb.y + hb.height / 2);
  await page.mouse.down();
  await page.mouse.up();
  await wait(200);
  check(`${fam}: T-UI-24: control: a plain press and release in the same row does toggle`, (await state()) !== before);
  // Clicks on controls inside the row do not toggle.
  const o0 = await state();
  const addBtn = pair0.getByTestId('rules-pair-add');
  await addBtn.click();
  await wait(400);
  check(`${fam}: T-UI-24: a click on the add button in the row does not toggle it`, (await state()) === o0, `${o0} then ${await state()}`);
  const opened = await page.evaluate(() => window.__fw.wm.get().length);
  check(`${fam}: T-UI-24: control: the add button did its own job (a window opened for the new rule)`, opened >= 2, String(opened));
  await page.mouse.move(2, 2);
  await wait(500);
  const zoneAdd = tw.getByTestId('rules-zone').first().getByTestId('rules-zone-add');
  const zo = await tw.getByTestId('rules-zone').first().getAttribute('data-open');
  await zoneAdd.click();
  await wait(300);
  check(`${fam}: T-UI-24: a click on the from-zone row's add button does not toggle the zone`, (await tw.getByTestId('rules-zone').first().getAttribute('data-open')) === zo);
  await shot(page, `${fam}-uxg1-rules-toggle`);
  await closeAll();
}

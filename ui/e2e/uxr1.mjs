// T-UI-33, part of the browser tour: the rule form's General section holds the name, the
// comment, the action, the family and the protocol; the card that held the protocol alone is gone, and the card of the
// matches a rule rarely sets (More matches) is drawn only with Show advanced, never empty; the either-port field `port`
// is nowhere; the protocol picker says what `ipv6` is (IPv6 inside another packet, not the family) and offers tcp,
// udp, icmp and ipv6-icmp first; and the family chosen is what is saved, read back from the candidate. Each check reads
// the page and has a control that fails when what it looks for is not there.
//
//   FLINTWALL_UI_TOUR_ONLY=uxr1 runs only this part, for working on it; it never prints TOUR PASSED.

const rest = (page, method, path, candidate) =>
  page.evaluate(
    async ({ method, path, candidate }) => {
      const headers = { Accept: 'application/json', 'X-Flintwall-Background': '1' };
      if (candidate) headers['X-Flintwall-Candidate'] = candidate;
      const r = await fetch(path, { method, headers });
      let j = null;
      try {
        j = await r.json();
      } catch {
        /* no body */
      }
      return { status: r.status, body: j };
    },
    { method, path, candidate },
  );

/** The group of the section that holds a field, '' when no section does: the card a field is drawn in. */
export const homeOf = (w, name) =>
  w.locator(`[data-testid="section"] [data-field="${name}"]`).first().evaluate((e) => e.closest('[data-testid="section"]')?.getAttribute('data-group') ?? '').catch(() => '');

/** The sections a form draws, with the number of fields each holds. */
export const sectionsOf = (w) =>
  w.locator('[data-testid="section"]').evaluateAll((ss) => ss.map((s) => ({ group: s.getAttribute('data-group'), open: s.getAttribute('data-open'), fields: [...s.querySelectorAll('[data-testid="field"]')].map((f) => f.getAttribute('data-field')) })));

export async function uxr1Step(t) {
  const { fam, page, check, visible, shot } = t;
  const openAt = (spec, at) => page.evaluate(([s, a]) => window.__fw.wm.open(s, a), [spec, at]);
  const closeAll = () => page.evaluate(() => window.__fw.wm.closeAll());
  const win = (id) => page.locator(`[data-testid="window"][data-winid="${id}"]`);
  const wait = (ms) => page.waitForTimeout(ms);
  await closeAll();
  await page.setViewportSize({ width: 1600, height: 900 });
  const zones = (await rest(page, 'GET', '/rest/firewall/zone')).body?.rows ?? [];
  const zid = (n) => zones.find((z) => z.name === n)?.id;
  check(`${fam}: T-UI-33: (setup) the box has the zones the part uses`, !!zid('TRUST') && !!zid('INTERNET'), zones.map((z) => z.name).join(','));
  page.__fwAllow404 = [...(page.__fwAllow404 ?? []), '/rest/firewall/rule/'];

  // ------------------------------------------------------------------ the schema: no `port` field anywhere
  const schema = await page.evaluate(() => fetch('/rest/schema').then((r) => r.json()));
  const byPath = new Map(schema.objects.map((o) => [o.path, o]));
  for (const p of ['/firewall/rule', '/firewall/nat', '/firewall/mangle']) {
    if (!byPath.has(p)) continue; // not an object of the tour's box
    const names = (byPath.get(p)?.fields ?? []).map((f) => f.name);
    check(`${fam}: T-UI-33: ${p} has no port field, and still has src-port and dst-port (the control)`, !names.includes('port') && names.includes('src-port') && names.includes('dst-port'), names.filter((n) => /port/.test(n)).join(','));
  }
  const ruleFields = byPath.get('/firewall/rule').fields;
  const famF = ruleFields.find((f) => f.name === 'family');
  check(`${fam}: T-UI-33: the family's three values say what each is, in plain words`, ['both', 'ipv4', 'ipv6'].every((v) => (famF.type['value-help']?.[v] ?? '').length > 10) && /IPv4-only|IPv4 only/.test(famF.type['value-help'].ipv4) && /IPv6-only|IPv6 only/.test(famF.type['value-help'].ipv6), JSON.stringify(famF.type['value-help']));
  check(`${fam}: T-UI-33: and its help says how to make an IPv4-only or an IPv6-only rule`, /ipv4 for a rule that matches IPv4 only/.test(famF.help) && /ipv6 for IPv6 only/.test(famF.help), famF.help);

  // ------------------------------------------------------------------ the form's cards
  const id = await openAt({ kind: 'object', path: '/firewall/rule', arg: JSON.stringify({ from: zid('TRUST'), to: zid('INTERNET') }) }, { x: 20, y: 10, w: 1400, h: 840 });
  let w = win(id);
  await visible(page, `[data-winid="${id}"] [data-testid="form"]`);
  await wait(400);
  let secs = await sectionsOf(w);
  const general = secs.find((s) => s.group === 'General')?.fields ?? [];
  const at = (n) => general.indexOf(n);
  check(`${fam}: T-UI-33: the General card holds the name, the action, the family and the protocol in that order, and the comment last, as every form's does`, ['name', 'comment', 'action', 'family', 'protocol'].every((n) => at(n) >= 0) && at('name') < at('action') && at('action') < at('family') && at('family') < at('protocol') && at('comment') === general.length - 1, general.join(','));
  check(`${fam}: T-UI-33: the protocol and the family are drawn in General, not in another card`, (await homeOf(w, 'protocol')) === 'General' && (await homeOf(w, 'family')) === 'General');
  // Control: the old arrangement, a card of its own for the protocol, is what the same read finds in a planted one.
  const planted = await w.evaluate((root) => {
    const s = document.createElement('div');
    s.setAttribute('data-testid', 'section');
    s.setAttribute('data-group', 'Match');
    s.innerHTML = '<div data-testid="field" data-field="plantedprotocol"></div>';
    root.appendChild(s);
    return s;
  }).catch(() => null);
  const plantedHome = await homeOf(w, 'plantedprotocol');
  check(`${fam}: T-UI-33: control: a protocol drawn in a card of its own (the old Match card) is found by the same read`, plantedHome === 'Match' && plantedHome !== 'General', plantedHome);
  void planted;
  await w.evaluate((root) => root.querySelectorAll('[data-group="Match"]').forEach((e) => e.remove()));

  // With Show advanced off: no empty card, and no More matches or Match card.
  secs = await sectionsOf(w);
  const names = secs.map((s) => s.group);
  check(`${fam}: T-UI-33: without Show advanced the cards are General, Source, Destination and Logging: no Match or More matches card`, !names.includes('More matches') && !names.includes('Match') && names.includes('General') && names.includes('Source') && names.includes('Destination'), names.join(','));
  check(`${fam}: T-UI-33: and no card is empty (a folded card says so in its summary)`, secs.every((s) => s.fields.length > 0 || s.open === 'no'), secs.map((s) => `${s.group}:${s.fields.length}`).join(' '));
  // Control: an empty card is what the same read finds in a planted one.
  await w.evaluate((root) => {
    const s = document.createElement('div');
    s.setAttribute('data-testid', 'section');
    s.setAttribute('data-group', 'Planted empty');
    root.appendChild(s);
  });
  const withEmpty = await sectionsOf(w);
  check(`${fam}: T-UI-33: control: a planted empty card is found by the same read`, withEmpty.some((s) => s.fields.length === 0 && s.group === 'Planted empty'));
  await w.evaluate((root) => root.querySelectorAll('[data-group="Planted empty"]').forEach((e) => e.remove()));
  await shot(page, `${fam}-uxr1-rule-form`);

  // The protocol's picker: the common words first, and ipv6 says what it is.
  await w.locator('[data-field="protocol"] .ant-select').first().click();
  await page.locator('[data-testid="pick-option"]').first().waitFor({ timeout: 5000 }).catch(() => {});
  const opts = await page.locator('[data-testid="pick-option"]').evaluateAll((es) => es.map((e) => ({ v: e.getAttribute('data-value'), help: e.querySelector('[data-testid="pick-help"]')?.textContent?.trim() ?? '', title: e.getAttribute('title') ?? '' })));
  check(`${fam}: T-UI-33: the protocol picker offers tcp, udp, icmp and ipv6-icmp first`, JSON.stringify(opts.slice(0, 4).map((o) => o.v)) === JSON.stringify(['tcp', 'udp', 'icmp', 'ipv6-icmp']), opts.map((o) => o.v).join(','));
  const v6 = opts.find((o) => o.v === 'ipv6');
  check(`${fam}: T-UI-33: the ipv6 option says it is IPv6 inside another IP packet and not the IP family`, !!v6 && /inside another IP packet/.test(v6.help) && /Not the IP family/.test(v6.help) && v6.title === v6.help, JSON.stringify(v6));
  check(`${fam}: T-UI-33: control: tcp has no such note, so the note is ipv6's own`, (opts.find((o) => o.v === 'tcp')?.help ?? 'x') === '');
  await shot(page, `${fam}-uxr1-protocol-picker`);
  await page.keyboard.press('Escape');

  // The family's picker says what each value is.
  await w.locator('[data-field="family"] .ant-select').first().click();
  await page.locator('[data-testid="enum-option"]').first().waitFor({ timeout: 5000 }).catch(() => {});
  const fo = await page.locator('[data-testid="enum-option"]').evaluateAll((es) => es.map((e) => ({ v: e.getAttribute('data-value'), help: e.querySelector('.fw-opt-help')?.textContent ?? '' })));
  check(`${fam}: T-UI-33: the family offers both, ipv4 and ipv6, each with its sentence`, JSON.stringify(fo.map((o) => o.v)) === JSON.stringify(['both', 'ipv4', 'ipv6']) && fo.every((o) => o.help.length > 10) && /IPv4 packets only/.test(fo[1].help) && /IPv6 packets only/.test(fo[2].help), JSON.stringify(fo));
  await page.keyboard.press('Escape');

  // Show advanced on: More matches appears, with the rest of the matches, and neither the protocol nor a port field of the old kind.
  await w.getByTestId('show-advanced').click();
  await wait(400);
  secs = await sectionsOf(w);
  const more = secs.find((s) => s.group === 'More matches');
  const all = secs.flatMap((s) => s.fields);
  check(`${fam}: T-UI-33: with Show advanced on the More matches card is drawn, with the matches a rule rarely sets`, !!more && more.fields.length >= 5 && ['connection-state', 'tcp-flags', 'icmp-type'].every((n) => more.fields.includes(n)), JSON.stringify(more));
  check(`${fam}: T-UI-33: it holds neither the protocol nor the family`, !!more && !more.fields.includes('protocol') && !more.fields.includes('family'));
  check(`${fam}: T-UI-33: the advanced fields are no field named port (control: dst-port is a field of the schema, and shows once a protocol with ports is chosen)`, !all.includes('port') && byPath.get('/firewall/rule').fields.some((f) => f.name === 'dst-port'), all.join(','));
  await shot(page, `${fam}-uxr1-rule-form-advanced`);
  await closeAll();

  // ------------------------------------------------------------------ the family chosen is the family saved
  const cliOf = async (name, family) => {
    const sid = await openAt({ kind: 'object', path: '/firewall/rule', arg: JSON.stringify({ name, from: zid('TRUST'), to: zid('INTERNET'), protocol: ['tcp'], 'dst-port': ['8080'] }) }, { x: 20, y: 10, w: 1100, h: 800 });
    const f = win(sid);
    await visible(page, `[data-winid="${sid}"] [data-testid="form"]`);
    await wait(300);
    if (family) {
      await f.locator('[data-field="family"] .ant-select').first().click();
      await page.locator(`[data-testid="enum-option"][data-value="${family}"]`).click();
      await wait(200);
    }
    await f.getByTestId('form-save').click();
    await page.waitForFunction((i) => !document.querySelector(`[data-winid="${i}"]`), sid, { timeout: 8000 }).catch(() => {});
    await wait(500);
    const cands = (await rest(page, 'GET', '/rest/candidate')).body?.candidates ?? [];
    const mine = cands.find((c) => c.user === 'alice') ?? cands[0];
    const rows = (await rest(page, 'GET', '/rest/firewall/rule', mine?.id)).body?.rows ?? [];
    await closeAll();
    return { row: rows.find((r) => r.name === name), count: rows.length, cand: mine?.id ?? '' };
  };
  const rDefault = await cliOf('r1-default', '');
  const r4 = await cliOf('r1-v4', 'ipv4');
  const r6 = await cliOf('r1-v6', 'ipv6');
  const d = (x) => JSON.stringify(x.row);
  check(`${fam}: T-UI-33: (setup) the three rules are in the candidate`, !!rDefault.row && !!r4.row && !!r6.row, `${rDefault.count} rows in ${rDefault.cand}`);
  check(`${fam}: T-UI-33: a rule left at both is saved as both, the default`, !!rDefault.row && (rDefault.row.family ?? 'both') === 'both', d(rDefault));
  check(`${fam}: T-UI-33: choosing ipv4 saves family ipv4`, !!r4.row && r4.row.family === 'ipv4', d(r4));
  check(`${fam}: T-UI-33: choosing ipv6 saves family ipv6 (the control for the one before: the two differ)`, !!r6.row && r6.row.family === 'ipv6' && r6.row.family !== r4.row?.family, d(r6));
  check(`${fam}: T-UI-33: and the rest of each saved row is as typed (tcp, destination port 8080)`, [rDefault, r4, r6].every((x) => JSON.stringify(x.row?.protocol) === '["tcp"]' && JSON.stringify(x.row?.['dst-port']) === '["8080"]'), d(r4));

  // Put back what this part saved.
  await page.getByTestId('discard').click();
  await page.locator('.ant-popconfirm .ant-btn-primary').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="pending"]')?.getAttribute('data-count') === '0', null, { timeout: 8000 }).catch(() => {});
  check(`${fam}: T-UI-33: (cleanup) nothing is left pending`, (await page.getByTestId('pending').getAttribute('data-count')) === '0');
}

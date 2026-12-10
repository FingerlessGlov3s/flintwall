import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { changes } from '../schema/form';
import type { FieldMeta, ObjectMeta, Row, SchemaDoc, TypeMeta } from '../schema/types';
import { checkActions, checkDrawn, checkStatus, conditionValues, expected, fieldBlock, fieldControl, kindName, renderForm, throughControl } from './check';

// T-UI-REACH, "every field reachable" (A-4260). The first part runs with every `npx vitest run`: the checks
// themselves, each shown to fail on a field planted to fail it. The second runs against a real core with the
// whole product schema, which internal/web/uireach_test.go starts (FLINTWALL_UI_REACH=1): every object and field
// of /rest/schema is drawn by the interface's own form with the control the policy says, and a value goes through
// that control and the real API into a candidate and back, IPv6 as well as IPv4 where the type takes both.

const alias: ObjectMeta = {
  path: '/firewall/alias-list',
  title: 'Aliases',
  help: '',
  kind: 'collection',
  key: 'name',
  groups: ['General', 'Feed'],
  fields: [
    { name: 'name', type: { kind: 'string', 'max-len': 32 }, required: true, impact: 'live', group: 'General', help: 'h' },
    { name: 'type', type: { kind: 'enum', values: ['host', 'url-import'] }, required: true, immutable: true, impact: 'live', group: 'General', help: 'h' },
    { name: 'entries', type: { kind: 'list', elem: { kind: 'ip' } }, impact: 'live', group: 'General', help: 'h', when: [{ field: 'type', is: ['host'] }] },
    { name: 'up', type: { kind: 'bool' }, impact: 'live', group: 'General', help: 'h' },
    { name: 'mtu', type: { kind: 'or', values: ['auto'], elem: { kind: 'int', min: 68, max: 9000 } }, impact: 'live', group: 'General', help: 'h' },
    { name: 'parent', type: { kind: 'ref', ref: '/interface' }, impact: 'live', group: 'General', help: 'h' },
    { name: 'url-auth', type: { kind: 'secret' }, secret: true, impact: 'live', group: 'Feed', help: 'h', when: [{ field: 'type', is: ['url-import'] }] },
    { name: 'refresh', type: { kind: 'duration' }, impact: 'live', group: 'Feed', help: 'h', advanced: true },
    { name: 'trusted', type: { kind: 'list', elem: { kind: 'string' } }, impact: 'live', group: 'Feed', help: 'h', guard: 'login' },
  ],
  status: [
    { name: 'count', type: { kind: 'counter', unit: 'count' } },
    { name: 'state', type: { kind: 'state', states: [{ value: 'ok', tone: 'ok' }] } },
  ],
  actions: [
    { name: 'refresh', scope: 'row', args: [{ name: 'force', type: { kind: 'bool' }, impact: 'live', help: 'h' }] },
    { name: 'reload', scope: 'object' },
    { name: 'test', scope: 'either' },
  ],
};
const fieldOf = (o: ObjectMeta, n: string) => (o.fields ?? []).find((f) => f.name === n)!;

function drawProblems(o: ObjectMeta, f: FieldMeta): string[] {
  const cond = conditionValues(o, f);
  if (typeof cond === 'string') return [cond];
  return checkDrawn(f, fieldBlock(renderForm(o, cond), f.name));
}

describe('every field reachable: the checks can fail', () => {
  it('passes every field of a sample object, conditions and advanced included', () => {
    for (const f of alias.fields!) expect(drawProblems(alias, f), f.name).toEqual([]);
  });
  it('fails a planted field of a kind the policy has no control for (the control)', () => {
    const o = { ...alias, fields: [...alias.fields!, { name: 'planted', type: { kind: 'mystery' }, impact: 'live', help: 'h' }] };
    expect(drawProblems(o, fieldOf(o, 'planted'))).toEqual(['the policy has no control for a mystery field']);
  });
  it('fails a planted field the form never shows, as its condition cannot hold (the control)', () => {
    const o = { ...alias, fields: [...alias.fields!, { name: 'hidden', type: { kind: 'bool' }, impact: 'live', help: 'h', when: [{ field: 'type', is: [] }] }] };
    expect(drawProblems(o, fieldOf(o, 'hidden'))[0]).toMatch(/no value of type meets its condition/);
  });
  it('fails a field whose condition the chosen values do not in fact meet (the control)', () => {
    // "is unset" written as null: an unset field reads as its default, so the form would not show it.
    const o = { ...alias, fields: [...alias.fields!, { name: 'family', type: { kind: 'enum', values: ['both', 'ipv4'] }, default: 'both', impact: 'live', help: 'h' }, { name: 'odd', type: { kind: 'bool' }, impact: 'live', help: 'h', when: [{ field: 'family', is: [null] }] }] };
    expect(drawProblems(o, fieldOf(o, 'odd'))).toEqual(['its condition on family does not hold with null']);
  });
  it('reaches an advanced field only through the one Show advanced switch, and a held value whatever it says (the control)', () => {
    // refresh is advanced: off, it is not drawn; on, it is; set, it is drawn with the switch off, as nothing stored is hidden.
    expect(fieldBlock(renderForm(alias, {}, true, false), 'refresh')).toBeNull();
    expect(fieldBlock(renderForm(alias, {}, true, true), 'refresh')).not.toBeNull();
    expect(fieldBlock(renderForm(alias, { refresh: '1h' }, true, false), 'refresh')).not.toBeNull();
    // The control: a common field is drawn with the switch off.
    expect(fieldBlock(renderForm(alias, {}, true, false), 'up')).not.toBeNull();
    // One switch for the form, never one a section.
    const html = renderForm(alias, {}, true, false);
    expect(html.match(/data-testid="show-advanced"/g)?.length).toBe(1);
  });
  it('fails a guarded field drawn with no mark (the control)', () => {
    const html = renderForm(alias, {});
    const block = fieldBlock(html, 'trusted')!.replace(/data-guard="login"/g, '');
    expect(checkDrawn(fieldOf(alias, 'trusted'), block)).toEqual(['its guard (login) is not marked']);
  });
  it('draws a computed field read-only and marked, on a new row too, and fails one drawn open (the control)', () => {
    const o = { ...alias, fields: [...alias.fields!, { name: 'made', type: { kind: 'string', 'max-len': 8 }, computed: true, impact: 'live', group: 'General', help: 'h' }] };
    const made = fieldOf(o, 'made');
    expect(drawProblems(o, made)).toEqual([]);
    const block = fieldBlock(renderForm(o, {}), 'made')!;
    expect(block).toContain('data-testid="computed-mark"');
    expect(block).toContain('disabled=""');
    // The same field not flagged is drawn open, and the check then says a flagged one drawn open is wrong.
    const open = fieldBlock(renderForm({ ...o, fields: o.fields.map((f) => (f.name === 'made' ? { ...f, computed: false } : f)) }, {}), 'made');
    expect(checkDrawn({ ...made, computed: false }, open)).toEqual([]);
    expect(checkDrawn(made, open)).toEqual(['it is set by the box (computed) but is drawn as a box to fill in', 'it is set by the box (computed) but is not marked']);
    // A field that is not flagged is not marked.
    expect(fieldBlock(renderForm(alias, {}), 'up')).not.toContain('computed-mark');
  });
  it('never sends a computed field, new row or not (the control: the field beside it is sent)', () => {
    const o = { ...alias, fields: [...alias.fields!, { name: 'made', type: { kind: 'string' }, computed: true, impact: 'live', group: 'General', help: 'h' }] };
    expect(changes(o, {}, { made: 'x', name: 'n' }, true)).toEqual({ name: 'n' });
    expect(changes(o, { made: 'a' }, { made: 'x', name: 'n' }, false)).toEqual({ name: 'n' });
  });
  it('fails a field drawn as another control than the policy says (the control)', () => {
    const html = renderForm(alias, {});
    // The block of "up" (a switch) checked as if it were a field of text.
    expect(checkDrawn({ ...fieldOf(alias, 'up'), type: { kind: 'string' } }, fieldBlock(html, 'up'))).toEqual(['it is drawn as switch, the policy says text', 'its id is on <button>, the policy says input']);
    expect(checkDrawn(fieldOf(alias, 'up'), null)).toEqual(['the form does not show it']);
  });
  it('passes status of every declared kind, and fails a kind the policy cannot show (the control)', () => {
    expect(checkStatus(alias)).toEqual([]);
    expect(checkStatus({ ...alias, status: [{ name: 'odd', type: { kind: 'mystery' } }] })[0]).toMatch(/no way to show a mystery/);
  });
  it('offers each action where its scope says, and fails one on a singleton row (the control)', () => {
    expect(checkActions(alias)).toEqual([]);
    expect(checkActions({ ...alias, kind: 'singleton' })).toEqual(['action refresh: a row action on a singleton, which has no row window to offer it']);
  });
});

// The live part.

interface Session {
  base: string;
  cookie: string;
  csrf: string;
}
const cfgFile = process.env.FW_REACH;
const cfg = cfgFile ? (JSON.parse(readFileSync(cfgFile, 'utf8')) as { sessions: Record<string, Session>; csrfHeader: string; candidateHeader: string; out?: string }) : null;

interface Answer {
  status: number;
  body: unknown;
}

function client(s: Session) {
  return async (method: string, path: string, body?: unknown, candidate?: string): Promise<Answer> => {
    const headers: Record<string, string> = { Accept: 'application/json', Cookie: s.cookie, 'Sec-Fetch-Site': 'same-origin', Origin: s.base };
    if (method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      headers[cfg!.csrfHeader] = s.csrf;
    }
    if (candidate) headers[cfg!.candidateHeader] = candidate;
    const r = await fetch(s.base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await r.text();
    let parsed: unknown = text;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      /* text */
    }
    return { status: r.status, body: parsed };
  };
}

const rowURL = (path: string, id: string) => `/rest${path}/${encodeURIComponent(id)}`;
const problemText = (b: unknown) => {
  const p = (b as { problems?: { code?: string; message?: string; field?: string }[] })?.problems;
  return p?.length ? p.map((x) => [x.code, x.field, x.message].filter(Boolean).join(' ')).join('; ') : JSON.stringify(b).slice(0, 300);
};

/** A PEM private key, for a secret that checks it holds one. */
async function pemKey(): Promise<string> {
  const k = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  const der = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', k.privateKey));
  return `-----BEGIN PRIVATE KEY-----\n${der.toString('base64').replace(/.{64}/g, '$&\n')}\n-----END PRIVATE KEY-----\n`;
}

/** One way to fill a field: a label for the report, and values to try in order, the first the core takes counting. */
interface Case {
  label: string;
  values: unknown[];
  /** Must the core take one of them? An IPv6 form of a kind whose family the schema does not say is asked, not owed. */
  owed: boolean;
  /** The only values there are equal the default, which a write leaves unset (R-04): it must read back unset. */
  unset?: boolean;
}

/**
 * Values a type's own rule sentence gives ("must be a port or a range, such as 443 or 1000-2000"), for the text
 * types whose example the type itself refuses (the plain "example" of a pattern string, M8-2-EXAMPLES).
 */
export function ruleSamples(rule?: string): string[] {
  if (!rule) return [];
  const out: string[] = [];
  const add = (s: string) => {
    const v = s.trim().replace(/[.;:]+$/, '');
    if (v && !out.includes(v)) out.push(v);
  };
  for (const m of rule.matchAll(/such as (.+?)(?=$| for | optionally|, optionally|; |, with |, or a |, or an |\))/g)) for (const p of m[1].split(/ or |, /)) add(p);
  for (const m of rule.matchAll(/,? as ([^\s,]+)/g)) add(m[1]);
  const one = /one of ([a-z0-9-]+)/.exec(rule);
  if (one) add(one[1]);
  const first = /^must be ([a-z0-9][a-z0-9-]*)(,| or )/.exec(rule);
  if (first) add(first[1]);
  return out;
}

// A second value for the text fields whose example is also their default. A write of the default leaves the field
// unset, so the example cannot show the field reads back as written: the test needs one more value the type takes,
// by path and field, which the schema cannot say (it serves one example). Every other field's own example, which its
// type takes (the registry test in internal/schema/all holds each one to it), is the value tried (M8-2-EXAMPLES).
// Documentation values only.
const SAMPLES: Record<string, string[]> = {
  '/container/settings pool-dataset': ['zroot/data/other'],
  '/ip/dns doh-endpoint': ['/dns'],
  '/ipv6/nd ra-interval': ['200-600'],
  '/routing/bgp/peer error-wait-time': ['30,200'],
  '/routing/check http-expect-status': ['200-299'],
  '/system/service/ssh max-startups': ['20:30:100'],
  '/system/service/ssh per-source-netblock-size': ['24:56'],
  '/system/user/api-token expires': ['2027-01-31', '2027-01-31T00:00:00Z'],
};

const V4 = { ip: '192.0.2.7', prefix: '198.51.100.0/24', host: '192.0.2.8' };
const V6 = { ip: '2001:db8::7', prefix: '2001:db8:7::/48', host: '2001:db8::8' };
// Address-like kinds with no family in the schema: the IPv6 forms asked of each.
const V6_ASKED: Record<string, string[]> = {
  gateway: ['2001:db8::1'],
  'addr-match': ['2001:db8::/32', '2001:db8::7'],
  'nat-target': ['2001:db8::7'],
  endpoint: ['[2001:db8::7]:51820'],
  range: ['2001:db8::7-2001:db8::9'],
};

const num = (t: TypeMeta, def: unknown): number[] => {
  const ex = Number(t.example);
  const lo = t.min ?? 0;
  const hi = t.max ?? lo + 10;
  return [ex, lo + 1, lo, hi].filter((n, i, a) => Number.isInteger(n) && n >= lo && n <= hi && n !== def && a.indexOf(n) === i);
};

/** The test's own values for a type (independent of the form): non-default, both families where the type allows. */
function cases(t: TypeMeta, def: unknown, refId: (target: string) => Promise<string | null>, secrets: unknown[], samples: string[] = []): Promise<Case[]> | Case[] {
  switch (t.kind) {
    case 'bool':
      return [{ label: '', values: [def === true ? false : true], owed: true }];
    case 'enum': {
      const vs = (t.values ?? []).filter((v) => v !== def);
      return vs.length ? [{ label: '', values: vs, owed: true }] : [{ label: 'the default, its only value', values: t.values ?? [], owed: true, unset: true }];
    }
    case 'int':
    case 'size':
    case 'rate':
      return [{ label: '', values: num(t, def), owed: true }];
    case 'duration':
      return [{ label: '', values: [t.example, t['max-text'], t['min-text'], '45s', '2m', '1h', '1d'].filter((v, i, a) => v && v !== def && a.indexOf(v) === i), owed: true }];
    case 'ip':
    case 'prefix':
    case 'host': {
      const k = t.kind as 'ip' | 'prefix' | 'host';
      const extra = t.kind === 'host' ? ['host.example.org'] : [];
      if (t.family === 'ipv4') return [{ label: 'IPv4', values: [V4[k], t.example, ...extra], owed: true }];
      if (t.family === 'ipv6') return [{ label: 'IPv6', values: [V6[k], t.example, ...extra], owed: true }];
      return [
        { label: 'IPv4', values: [V4[k], t.example, ...extra], owed: true },
        { label: 'IPv6', values: [V6[k]], owed: true },
      ];
    }
    case 'secret':
      return [{ label: '', values: secrets, owed: true }];
    case 'ref':
      return (async () => {
        const id = await refId(t.ref ?? '');
        return [{ label: '', values: id ? [id] : [], owed: true }];
      })();
    case 'or': {
      // A word that is the default is stored as unset, so the word asked of the core is another one.
      const others = (t.values ?? []).filter((w) => w !== def);
      const words: Case[] = others.length ? [{ label: `word ${others[0]}`, values: others, owed: true }] : (t.values ?? []).slice(0, 1).map((w) => ({ label: `word ${w}, the default`, values: [w], owed: true, unset: true }));
      const inner = cases(t.elem ?? { kind: 'string' }, def, refId, secrets, samples);
      return Promise.resolve(inner).then((cs) => [...words, ...cs.map((c) => ({ ...c, label: c.label || 'value' }))]);
    }
    case 'list': {
      const e = t.elem ?? { kind: 'string' };
      return Promise.resolve(cases(e, undefined, refId, secrets, samples)).then((cs) => {
        const need = Math.max(1, t['min-len'] ?? 1);
        // A list of at least n items: n of the element's values, rising, as a range of ports is low to high.
        const wrap = (vs: unknown[]): unknown[][] => {
          if (need === 1) return vs.map((v) => [v]);
          const sorted = [...new Set(vs)].sort((a, b) => (typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b))));
          return sorted.length >= need ? [sorted.slice(0, need)] : [];
        };
        const isDef = (v: unknown) => def !== undefined && JSON.stringify(v) === JSON.stringify(def);
        const owedCs = cs.filter((c) => c.owed && c.values.length);
        const out: Case[] = [];
        if (owedCs.length > 1 && need === 1) out.push({ label: owedCs.map((c) => c.label).join(' and '), values: [owedCs.map((c) => c.values[0])], owed: true });
        for (const c of cs) {
          const vs = wrap(c.values);
          const other = vs.filter((v) => !isDef(v));
          // A list whose only value is the default is stored as unset, as a word is.
          out.push(other.length ? { ...c, values: other, unset: false } : { ...c, values: vs, unset: vs.length > 0 || c.unset });
        }
        return out;
      });
    }
  }
  const asked = V6_ASKED[t.kind];
  const base: Case = { label: asked ? 'IPv4' : '', values: [t.example, ...ruleSamples(t.rule), ...samples, 'reach-text', 'reach'].filter((v, i, a) => v !== undefined && v !== '' && v !== def && a.indexOf(v) === i), owed: true };
  return asked ? [base, { label: 'IPv6', values: asked, owed: false }] : [base];
}

/** Two values are the same as the core keeps them: a set's items in any order. */
function same(t: TypeMeta, a: unknown, b: unknown): boolean {
  if (t.kind === 'list' && Array.isArray(a) && Array.isArray(b) && t.unique) return JSON.stringify([...a].map(String).sort()) === JSON.stringify([...b].map(String).sort());
  return JSON.stringify(a) === JSON.stringify(b);
}

describe.runIf(!!cfg)('every field reachable, on a real core with the whole schema', () => {
  it(
    'draws every field with its control and round-trips a value through the API, every status field and action too',
    async () => {
      const fams = Object.keys(cfg!.sessions).sort();
      const calls = Object.fromEntries(fams.map((f) => [f, client(cfg!.sessions[f])]));
      const schema = (await calls[fams[0]]('GET', '/rest/schema')).body as SchemaDoc;
      expect(schema.objects.length).toBeGreaterThan(100);
      // The live control: a planted field the real schema does not have, of a kind the policy has no control for, on
      // a real object. It must be reported, and it must be the only report of its kind the run makes.
      const planted: FieldMeta = { name: 'reach-planted', type: { kind: 'mystery' }, impact: 'live', help: 'Planted by the reach test.' };
      const host = schema.objects.find((o) => !o.view && o.kind === 'collection' && (o.fields ?? []).length > 0)!;
      host.fields = [...(host.fields ?? []), planted];

      const failures: string[] = [];
      const notes: string[] = [];
      const refusedExamples = new Set<string>();
      let boxSet = 0;
      let viewFields = 0;
      let fields = 0;
      let trips = 0;
      let v6trips = 0;
      let statusN = 0;
      let actionN = 0;
      const pem = await pemKey();
      const secrets: unknown[] = ['Reach-secret-0123456789abcdefXYZ', Buffer.alloc(32, 7).toString('base64'), '2001:db8::5a5a:7f3a', pem, 'auto'];

      let ix = 0;
      for (const o of schema.objects) {
        const fam = fams[ix++ % fams.length];
        const call = calls[fam];
        statusN += (o.status ?? []).length;
        if (o.view) viewFields += (o.fields ?? []).length;
        actionN += (o.actions ?? []).length;
        for (const p of checkStatus(o)) failures.push(`${o.path} ${p}`);
        for (const p of checkActions(o)) failures.push(`${o.path} ${p}`);
        if (o.view || !(o.fields ?? []).length) continue;

        const cand = o.personal ? '' : (((await call('POST', '/rest/candidate', {})).body as { id: string }).id ?? '');
        const made = new Map<string, string | null>();
        const refId = async (target: string): Promise<string | null> => {
          if (made.has(target)) return made.get(target)!;
          const tgt = schema.objects.find((x) => x.path === target);
          let id: string | null = null;
          if (tgt && !tgt.view && tgt.kind !== 'singleton') {
            const keyF = tgt.key ? tgt.fields?.find((f) => f.name === tgt.key) : undefined;
            // The key, of its own type: a name for a name, a prefix for a network.
            const keyCases = keyF ? await cases(keyF.type, keyF.default, async () => null, secrets) : [];
            const keyV = keyF && ['string', 'label'].includes(keyF.type.kind) ? `reach${made.size + 1}` : keyCases[0]?.values[0];
            const body = keyF && keyV !== undefined ? { [keyF.name]: keyV } : {};
            const a = await call('POST', `/rest${target}`, body, cand);
            id = a.status === 201 ? ((a.body as { id: string }).id ?? null) : null;
            if (!id) notes.push(`${o.path}: a ${target} row to refer to was refused: ${problemText(a.body)}`);
          }
          made.set(target, id);
          return id;
        };

        for (const f of o.fields ?? []) {
          fields++;
          const where = `${o.path} ${f.name} (${kindName(f.type)})`;
          // Drawn: the form shows it, with the control the policy says.
          const cond = conditionValues(o, f);
          if (typeof cond === 'string') {
            failures.push(`${where}: ${cond}`);
            continue;
          }
          const drawn = checkDrawn(f, fieldBlock(renderForm(o, cond), f.name));
          for (const p of drawn) failures.push(`${where}: ${p}`);
          // Reached through the form's one Show advanced switch (A-4853): an advanced field with no value is not drawn while it is off.
          if (f.advanced && !(f.name in cond) && fieldBlock(renderForm(o, cond, true, false), f.name) !== null) failures.push(`${where}: advanced, and drawn with Show advanced off`);
          if (drawn.length || !expected(f)) continue;

          // Round trip: each case through the control, the form's own mapping and the real API.
          const c = fieldControl(f);
          const exText = f.type.kind === 'list' ? f.type.elem?.example : f.type.example;
          const key = `${o.path} ${f.name}`;
          if (f.computed) {
            // The schema says the box makes it: the form drew it read-only and marked (checked above), and the core
            // refuses it from a client, which the test checks it still does.
            const a = await call('POST', `/rest${o.path}`, { ...cond, [f.name]: exText || 'x' }, cand);
            if (a.status === 400 && problemText(a.body).includes('E-COMPUTED')) boxSet++;
            else failures.push(`${where}: flagged computed, but the core answered ${a.status} ${problemText(a.body)}`);
            continue;
          }
          for (const cs of await cases(f.type, f.default, refId, secrets, [...(SAMPLES[key] ?? []), ...ruleSamples(f.help)])) {
            let ok = false;
            const why: string[] = [];
            for (const v of cs.values) {
              const ui = throughControl(c, v);
              if (!same(f.type, ui, v)) {
                why.push(`the control turns ${JSON.stringify(v)} into ${JSON.stringify(ui)}`);
                continue;
              }
              const isNew = o.kind !== 'singleton';
              // Only the field under test, and the values its conditions need, as a person filling it in would send.
              const body = changes(o, {}, { ...cond, [f.name]: ui }, isNew);
              if (!(f.name in body)) {
                why.push('the form would not send it');
                continue;
              }
              const sendCond = Object.fromEntries(Object.entries(body).filter(([k]) => k !== f.name));
              let read: Answer;
              let id = '';
              if (isNew) {
                const a = await call('POST', `/rest${o.path}`, body, cand);
                if (a.status !== 201) {
                  why.push(`${JSON.stringify(v)}: ${a.status} ${problemText(a.body)}`);
                  if (exText && (v === exText || (Array.isArray(v) && v[0] === exText))) refusedExamples.add(`${o.path} ${f.name}`);
                  continue;
                }
                id = (a.body as { id: string }).id;
                read = await call('GET', rowURL(o.path, id), undefined, cand);
              } else {
                const before = o.personal ? (((await call('GET', `/rest${o.path}`)).body as Row) ?? {}) : {};
                const a = await call('PATCH', `/rest${o.path}`, body, cand || undefined);
                if (a.status !== 200) {
                  why.push(`${JSON.stringify(v)}: ${a.status} ${problemText(a.body)}`);
                  continue;
                }
                read = await call('GET', `/rest${o.path}`, undefined, cand || undefined);
                // Put back what the test changed: the candidate is discarded, and a personal object is the user's own.
                const back = Object.fromEntries(Object.keys(body).map((k) => [k, o.personal ? (before[k] ?? null) : null]));
                await call('PATCH', `/rest${o.path}`, back, cand || undefined);
              }
              const got = (read.body as Row)?.[f.name];
              if (isNew) await call('DELETE', rowURL(o.path, id), undefined, cand);
              const secret = f.secret || f.type.kind === 'secret';
              // A personal object keeps what it is given, default or not; a config row stores only what differs.
              const want = cs.unset && !o.personal ? undefined : secret ? { 'is-set': v !== 'none' } : v;
              const gotCmp = secret && got && typeof got === 'object' ? { 'is-set': (got as { 'is-set'?: boolean })['is-set'] } : got;
              if (read.status !== 200 || !same(f.type, gotCmp, want)) {
                why.push(`${JSON.stringify(v)} came back as ${JSON.stringify(got)} (${read.status})`);
                continue;
              }
              void sendCond;
              ok = true;
              trips++;
              if (cs.label.includes('IPv6') || fam === 'IPv6') v6trips++;
              break;
            }
            if (!ok) {
              const msg = `${where}${cs.label ? ` ${cs.label}` : ''}: no value made the round trip: ${why.slice(0, 3).join(' | ') || 'the test has no value for it'}`;
              if (cs.owed) failures.push(msg);
              else notes.push(msg);
            }
          }
        }
        if (cand) await call('POST', '/rest/discard', {}, cand);
      }

      const plantedReports = failures.filter((x) => x.includes('reach-planted'));
      const real = failures.filter((x) => !x.includes('reach-planted'));
      // The registry test (internal/schema/all) holds every example to its own type, with no list of exceptions: a
      // placeholder the core refuses is a failure here too, as the form shows it (M8-2-EXAMPLES).
      for (const k of refusedExamples) real.push(`${k}: its example is refused by its own type`);
      // The report goes to a file the Go test prints, as Vitest keeps a passing test's output to itself.
      const report: string[] = [];
      const say = (s: string) => {
        report.push(s);
        console.log(s);
      };
      say(`objects ${schema.objects.length}, fields ${fields}, round trips ${trips} (${v6trips} IPv6 or over IPv6), set by the box (computed) ${boxSet}, view fields shown read-only ${viewFields}, status fields ${statusN}, actions ${actionN}, families ${fams.join(' and ')}`);
      for (const n of notes) say(`note: ${n}`);
      say(`examples their own type refuses: ${refusedExamples.size}`);
      for (const p of plantedReports) say(`control: ${p}`);
      for (const f of real) say(`FAIL ${f}`);
      const want = `${host.path} reach-planted (mystery): the policy has no control for a mystery field`;
      if (plantedReports.length === 1 && plantedReports[0] === want && real.length === 0) say('REACH PASSED');
      if (cfg!.out) writeFileSync(cfg!.out, report.join('\n') + '\n');
      expect(plantedReports, 'the planted field (the control)').toEqual([want]);
      expect(real).toEqual([]);
    },
    20 * 60_000,
  );
});

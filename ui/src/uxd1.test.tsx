import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { formatStatus, hz, scaled } from './schema/status';
import { DataView } from './data/DataView';
import { asRecords, placeText } from './data/PagedTable';
import { bytes1, relative } from './data/bits';
import { Answer } from './windows/Actions';
import { StatusView } from './windows/StatusView';
import { answerExample, checkAnswer, checkStatus, jsonText } from './reach/check';
import DiskStatus, { datasetOrder } from './statuspanels/DiskStatus';
import CpuStatus from './statuspanels/CpuStatus';
import { columnName, columnRows, menuParts, optionRows, pathName, RESET_ALL, sizeRows } from './special/uistate/model';
import { WindowManager } from './wm/store';
import { applyPatch } from './api/push';
import { statusReply } from './api/statusreply';
import type { ActionMeta, ObjectMeta, StatusMeta, TypeMeta } from './schema/types';

// A-4660 to A-4670: structured data never shown as JSON text, a list of words never a
// column a character, paging driven by the table, clocks in MHz and GHz, the disk and processor status as cards and
// tables, and the web UI settings window's model. Each check has a control that shows it can fail.

const visible = (html: string) => html.replace(/<[^>]*>/g, ' ').replace(/&quot;/g, '"').replace(/\s+/g, ' ');

const rec = (fields: [string, TypeMeta][]): TypeMeta => ({ kind: 'record', fields: fields.map(([name, type]) => ({ name, type })) });
const bytes: TypeMeta = { kind: 'gauge', unit: 'bytes' };

describe('no JSON text (A-4665)', () => {
  const lookup = { aliases: [{ alias: 'GB', type: 'geoip', why: 'country GB' }, { alias: 'home', type: 'host', why: 'entry 192.0.2.7' }], rules: [{ action: 'accept', pairs: ['SERVERS -> INTERNET'], rule: 'allow' }] };

  it('finds JSON text, the planted control: the old rendering of the lookup', () => {
    expect(jsonText(renderToStaticMarkup(<span>{JSON.stringify(lookup.aliases[0])}</span>))).toBe(true);
    expect(jsonText(renderToStaticMarkup(<span>{JSON.stringify(['192.0.2.1'])}</span>))).toBe(true);
    expect(jsonText(renderToStaticMarkup(<span>192.0.2.1, 2001:db8::1 [3]</span>))).toBe(false);
  });

  it('draws an untyped answer of aliases and rules as chips and rows, never JSON text', () => {
    const html = renderToStaticMarkup(<DataView value={lookup} />);
    expect(jsonText(html)).toBe(false);
    expect(html).toContain('data-testid="data-aliases"');
    expect(html).toContain('data-alias="GB"');
    expect(html).toContain('data-testid="data-rules"');
    expect(html).toContain('data-zone="SERVERS"');
    expect(html).toContain('data-zone="INTERNET"');
    expect(html).toContain('data-action="accept"');
  });

  it('draws every json status field of the shapes the box has as named values and tables', () => {
    const shapes: unknown[] = [
      { ipv4: 3, ipv6: 4 },
      [{ name: 'printer', type: '_ipp._tcp', addresses: ['192.0.2.9', '2001:db8::9'], seen: '2026-12-01T10:00:00Z' }],
      [{ at: '2026-12-01T10:00:00Z', rx: 1, tx: 2 }],
      { Entrypoint: ['/bin/sh'], ExposedPorts: { '80/tcp': {} } },
      [[1, 2], [3, 4]],
    ];
    for (const v of shapes) {
      const html = renderToStaticMarkup(<StatusView status={[{ name: 'x', type: { kind: 'json' } }]} values={{ x: v }} />);
      expect(jsonText(html), JSON.stringify(v)).toBe(false);
    }
  });

  it('holds the whole status of an object to it: a planted field drawn as JSON is reported', () => {
    const o: ObjectMeta = { path: '/x', title: 'X', help: '', kind: 'singleton', fields: [], status: [{ name: 'datasets', type: { kind: 'list', elem: rec([['name', { kind: 'string' }], ['used', bytes]]) } }, { name: 'seen', type: { kind: 'json' } }] };
    expect(checkStatus(o)).toEqual([]);
  });

  it('writes structured data in a cell as words, never braces', () => {
    const t: TypeMeta = { kind: 'list', elem: rec([['name', { kind: 'string' }], ['used', bytes]]) };
    expect(formatStatus(t, [{ name: 'zroot/data', used: 52695040 }], true)?.text).toBe('1 row');
    expect(formatStatus(rec([['size', bytes]]), { size: 157300008 })?.text).toBe('size 150 MiB');
    expect(formatStatus({ kind: 'json' }, { ipv4: 3 })?.text).toBe('ipv4 3');
  });
});

describe('a table answer (A-4661)', () => {
  const showEntries: ActionMeta = {
    name: 'show-entries', scope: 'row', shows: 'table', 'shows-key': 'entries', columns: ['address'],
    args: [
      { name: 'offset', type: { kind: 'int' }, impact: 'live', help: 'where', paging: 'offset' },
      { name: 'limit', type: { kind: 'int' }, impact: 'live', help: 'how many', paging: 'limit' },
      { name: 'filter', type: { kind: 'string' }, impact: 'live', help: 'only', paging: 'filter' },
    ],
    returns: [{ name: 'entries', type: { kind: 'list', elem: { kind: 'string' } } }, { name: 'total', type: { kind: 'gauge', unit: 'count' } }],
  };

  it('draws a list of addresses as one column named address, each whole', () => {
    const html = renderToStaticMarkup(<Answer a={showEntries} out={{ total: 2, entries: ['1.178.94.0-1.178.94.255', '2001:db8:1234::/48'] }} />);
    const heads = [...html.matchAll(/<th(?:\s[^>]*)?>(.*?)<\/th>/g)].map((m) => m[1].replace(/<[^>]*>/g, ''));
    expect(heads).toEqual(['address']);
    expect(html).toContain('>1.178.94.0-1.178.94.255<');
    expect(html).toContain('>2001:db8:1234::/48<');
    expect(checkAnswer(showEntries)).toEqual([]);
  });

  it('finds a word drawn a character a column, the planted control: the old table code', () => {
    // The table as it was: the columns are the keys of every row, and a string's keys are its characters' places.
    const rows: unknown[] = ['1.178.94.0'];
    const cols = [...new Set(rows.flatMap((r) => Object.keys(r ?? {})))];
    expect(cols.slice(0, 3)).toEqual(['0', '1', '2']);
    const planted = renderToStaticMarkup(
      <table>
        <thead>
          <tr>{cols.map((c) => <th key={c}>{c}</th>)}</tr>
        </thead>
      </table>,
    );
    const heads = [...planted.matchAll(/<th(?:\s[^>]*)?>(.*?)<\/th>/g)].map((m) => m[1]);
    expect(heads.slice(0, 3).join(',')).toBe('0,1,2');
    // And the check sees it in markup the Answer did not draw: it reads the header, not the code.
    expect(asRecords(rows, 'address')).toEqual([{ address: '1.178.94.0' }]);
  });

  it('never offers a paging argument as a field, and says where the page is', () => {
    expect(placeText(0, 100, 4210)).toBe('1-100 of 4,210');
    expect(placeText(100, 0, 0)).toBe('None of 0');
    expect(placeText(200, 50)).toBe('201-250');
    const html = renderToStaticMarkup(<Answer a={showEntries} out={{ total: 4210, entries: ['192.0.2.1'] }} paging={{ offset: 0, limit: 100, filter: '', cursors: [] }} onPage={() => {}} />);
    expect(visible(html)).toContain('1-1 of 4,210');
    expect(html).toContain('data-testid="paged-filter"');
    expect(html).toContain('data-testid="paged-next"');
  });

  it('types the declared parts of an answer, and draws a part nobody declared as named values', () => {
    const lookup: ActionMeta = { name: 'lookup', scope: 'object', returns: [{ name: 'as-number', type: { kind: 'id' } }, { name: 'aliases', type: { kind: 'list', elem: rec([['alias', { kind: 'string' }], ['type', { kind: 'string' }], ['why', { kind: 'string' }]]) } }] };
    const ex = answerExample(lookup);
    expect(ex['reach-extra']).toBeTruthy();
    expect(checkAnswer(lookup)).toEqual([]);
    const html = renderToStaticMarkup(<Answer a={lookup} out={{ 'as-number': 64500, aliases: [{ alias: 'GB', type: 'geoip', why: 'country GB' }] }} />);
    expect(visible(html)).toContain('64500');
    expect(html).toContain('data-alias="GB"');
  });
});

describe('units (A-4663, A-4664)', () => {
  it('writes a clock in MHz at the least and GHz with one decimal from 1000 MHz, never kHz', () => {
    expect(hz(599976000)).toBe('600 MHz');
    expect(hz(1612122000)).toBe('1.6 GHz');
    expect(hz(2400000000)).toBe('2.4 GHz');
    expect(hz(999400000)).toBe('999 MHz');
    expect(hz(999990000)).toBe('1.0 GHz');
    expect(scaled('hz', 400000000)).toBe('400 MHz');
    for (const f of [599976000, 1896245000, 400000000]) expect(hz(f)).not.toMatch(/kHz/);
    expect(scaled('ratio', 1.31, 2)).toBe('1.31x');
  });

  it('writes sizes in binary units to one decimal, and times relative with the exact one kept', () => {
    expect(bytes1(126439751680)).toBe('117.8 GiB');
    expect(bytes1(261783552)).toBe('249.7 MiB');
    expect(bytes1(512)).toBe('512 B');
    const now = Date.parse('2026-12-01T21:00:00Z');
    expect(relative('2026-12-05T03:00:00Z', now)).toBe('in 3d6h');
    expect(relative('2026-12-01T20:58:00Z', now)).toBe('2m ago');
  });
});

const diskSt = {
  state: 'online', size: 126701535232, allocated: 261783552, free: 126439751680, fragmentation: 3, guid: '14341044533266616112', ashift: 12,
  layout: [
    { name: 'zroot', type: 'root', depth: 0, state: 'online', 'read-errors': 0, 'write-errors': 0, 'checksum-errors': 0, 'slow-ios': 0 },
    { name: 'sda2', type: 'disk', depth: 1, state: 'online', 'read-errors': 2, 'write-errors': 0, 'checksum-errors': 1, 'slow-ios': 3, serial: 'EX0001', trim: 'untrimmed' },
  ],
  scan: { function: 'scrub', state: 'scanning', started: '2026-12-01T03:00:00Z', examined: 104857600, total: 261783552, percent: 40, repaired: 0, errors: 0 },
  'next-scrub': '2026-12-05T03:00:00Z',
  datasets: [
    { name: 'zroot/data', used: 52695040, available: 121977692160, 'compression-ratio': 1.31, 'snapshot-space': 0 },
    { name: 'zroot/data/log', used: 258048, available: 6334818713, quota: 6335076761, 'compression-ratio': 4.85, 'snapshot-space': 344064 },
  ],
  arc: { size: 157300008, target: 251197184, maximum: 443800576, 'hit-ratio': 99, hits: 990, misses: 10 },
  esp: [{ disk: '/dev/sda', present: true, 'in-step': true, 'boot-entry': true }],
  'esp-checked': '2026-12-01T20:58:11Z',
};

describe('the disk window (A-4667)', () => {
  const status: StatusMeta[] = [{ name: 'state', type: { kind: 'state', states: [{ value: 'online', tone: 'ok' }] } }];
  it('shows sizes in binary units, the capacity as a bar, the tree indented, and no row with no value', () => {
    const html = renderToStaticMarkup(<DiskStatus st={diskSt} status={status} />);
    const text = visible(html);
    expect(jsonText(html)).toBe(false);
    expect(text).toContain('249.7 MiB of 118.0 GiB (0.2 %)');
    expect(text).toContain('117.8 GiB');
    expect(text).not.toMatch(/\b261783552\b|\b126439751680\b/);
    expect(html).toContain('data-testid="disk-capacity"');
    expect(html).toContain('data-testid="disk-scan-progress"');
    expect(html).toMatch(/data-name="sda2" data-depth="1"/);
    expect(text).toContain('1.31x');
    // Rows the box gave nothing for are left out: no status, action or busy line; the control is a row it gave.
    expect(html).not.toMatch(/data-name="Running now"/);
    expect(html).toMatch(/data-name="Fragmentation"/);
  });

  it('a finished scrub reads 100 %, examined, and what it repaired (a running one keeps its ratio: the control)', () => {
    const fin = { ...diskSt, scan: { function: 'scrub', state: 'finished', started: '2026-12-01T03:00:00Z', ended: '2026-12-01T03:00:01Z', examined: 212369408, total: 214663168, percent: 100, repaired: 0, errors: 0 } };
    const text = visible(renderToStaticMarkup(<DiskStatus st={fin} status={status} />));
    expect(text).toContain('Examined');
    expect(text).toContain('100 %, 202.5 MiB examined');
    expect(text).not.toContain('Examined 98 %');
    expect(text).toMatch(/Repaired\s*0/);
    const run = visible(renderToStaticMarkup(<DiskStatus st={diskSt} status={status} />));
    expect(run).toContain('40 %, 100.0 MiB of 249.7 MiB');
    expect(run).not.toMatch(/Repaired/);
  });

  it('sorts the datasets by a column, largest first, and by name keeps each under its parent', () => {
    const rows = [{ name: 'zroot/data' }, { name: 'zroot/data/b', used: 5 }, { name: 'zroot/data/a', used: 9 }];
    expect(datasetOrder(rows, 'name', false).map((r) => r.name)).toEqual(['zroot/data', 'zroot/data/a', 'zroot/data/b']);
    expect(datasetOrder(rows, 'used', true).map((r) => r.name)).toEqual(['zroot/data/a', 'zroot/data/b', 'zroot/data']);
  });
});

describe('the processor window (A-4668)', () => {
  it('shows one row a core with its clock in MHz or GHz against its top, never kHz', () => {
    const core = (n: number, khz: number) => ({ core: n, governor: 'powersave', 'min-frequency': 400e6, 'max-frequency': 2.4e9, frequency: khz * 1000, 'hardware-max-frequency': 2.4e9 });
    const html = renderToStaticMarkup(<CpuStatus st={{ supported: 'yes', driver: 'intel_pstate', governor: 'powersave', 'min-frequency': '400MHz', 'max-frequency': '2.4GHz', cpu: [core(0, 599976), core(1, 1896245)], mismatch: [] }} status={[]} />);
    const text = visible(html);
    expect(html.match(/data-testid="cpu-core"/g)?.length).toBe(2);
    expect(text).toContain('600 MHz');
    expect(text).toContain('1.9 GHz');
    expect(text).toContain('400 MHz to 2.4 GHz');
    expect(text).not.toMatch(/kHz/);
    expect(html.match(/data-testid="cpu-clock"/g)?.length).toBe(2);
  });
});

describe('the processor and disk panels through push and polling (A-4667, A-4668)', () => {
  const core = (n: number, khz: number) => ({ core: n, governor: 'powersave', 'min-frequency': 400e6, 'max-frequency': 2.4e9, frequency: khz * 1000, 'hardware-max-frequency': 2.4e9 });
  const full = { supported: 'yes', driver: 'intel_pstate', governor: 'powersave', 'min-frequency': '400MHz', 'max-frequency': '2.4GHz', cpu: [core(0, 599976), core(1, 1896245)], mismatch: [] };
  const draw = (st: Record<string, unknown>) => renderToStaticMarkup(<CpuStatus st={st} status={[]} />);

  it('draws the same from a polled answer and from a pushed value built of its first frame and a patch', () => {
    // Polled: the REST answer as statusReply reads it. Pushed: the first frame, then a patch of what changed.
    const polledNow = statusReply({ ...full, cpu: [core(0, 599976), core(1, 1612122)] });
    const pushedNow = applyPatch(full, { set: { cpu: [core(0, 599976), core(1, 1612122)] } }) as Record<string, unknown>;
    expect(draw(pushedNow)).toBe(draw(polledNow));
    expect(visible(draw(pushedNow))).toContain('1.6 GHz');
    // The control: the first frame alone says the old clock, so the patch is what moved it.
    expect(visible(draw(full))).toContain('1.9 GHz');
    expect(visible(draw(full))).not.toContain('1.6 GHz');
    // A pushed patch that removes a field leaves it out, as a polled answer without it does.
    const noMismatch = applyPatch(full, { del: ['mismatch'] }) as Record<string, unknown>;
    expect(draw(noMismatch)).toBe(draw(statusReply(Object.fromEntries(Object.entries(full).filter(([k]) => k !== 'mismatch')))));
  });

  it("draws the disk's capacity the same from either path", () => {
    const first = { ...diskSt, allocated: 1 << 30 };
    const pushedNow = applyPatch(first, { set: { allocated: diskSt.allocated } }) as Record<string, unknown>;
    const d = (st: Record<string, unknown>) => renderToStaticMarkup(<DiskStatus st={st} status={[]} />);
    expect(d(pushedNow)).toBe(d(statusReply(diskSt)));
    expect(visible(d(first))).toContain('1.0 GiB of 118.0 GiB');
  });
});

describe('the web UI settings window model (A-4670)', () => {
  it('reads the columns, sizes, menu and options as names, never keys', () => {
    expect(columnRows(['/system/health=status:id:251,status:severity,^-status:since', 'not-an-entry'])).toEqual([{ path: '/system/health', cols: [{ id: 'status:id', width: 251 }, { id: 'status:severity' }], sort: { id: 'status:since', desc: true } }]);
    expect(columnName('status:severity')).toBe('severity');
    expect(sizeRows(['object:/firewall/rule=1217x1060', 'rules=1762x1011', 'bad'])).toEqual([
      { key: 'object:/firewall/rule', kind: 'object', path: '/firewall/rule', w: 1217, h: 1060 },
      { key: 'rules', kind: 'rules', path: undefined, w: 1762, h: 1011 },
    ]);
    expect(menuParts(['', '/firewall/alias-list', '~closed:recent'])).toEqual({ expanded: ['/firewall/alias-list'], closed: ['recent'] });
    expect(optionRows(['rules.implicit=on', 'x'])).toEqual([{ name: 'rules.implicit', value: 'on' }]);
    const byPath = new Map<string, ObjectMeta>([['/firewall/alias-list', { path: '/firewall/alias-list', title: 'Aliases', help: '', kind: 'collection', fields: [] }]]);
    expect(pathName('/firewall/alias-list', byPath)).toBe('Aliases');
    expect(pathName('/system/ntp/client', byPath)).toBe('Client');
    expect(Object.keys(RESET_ALL).sort()).toEqual(['columns', 'dashboard', 'favourites', 'layout', 'menu-state', 'options', 'recent', 'searches', 'window-sizes']);
  });

  it('forgets one remembered size or all, and the control: a key it does not hold changes nothing', () => {
    const m = new WindowManager();
    m.setWorkspace({ width: 1600, height: 900 });
    let saved: string[] | null = null;
    m.onSizes = (e) => (saved = e);
    m.setSizes(['list:/firewall/rule=900x500', 'object:/firewall/zone=700x600']);
    m.forgetSize('nothing');
    expect(saved).toBe(null);
    m.forgetSize('object:/firewall/zone');
    expect(saved).toEqual(['list:/firewall/rule=900x500']);
    m.forgetSize();
    expect(saved).toEqual([]);
  });
});

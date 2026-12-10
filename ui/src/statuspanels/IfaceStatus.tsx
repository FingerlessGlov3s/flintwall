import { useState, type ReactNode } from 'react';
import { scaled } from '../schema/status';
import type { FieldMeta, StatusMeta } from '../schema/types';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { When } from '../data/bits';
import { StatusView } from '../windows/StatusView';
import { Card, Facts } from './cards';
import { cleanVersion, flagOf, inUse, linkState, listOf, matching, mbpsOf, modeOf, pairOfSizes, queueRows, speedWords, sumOf, type QueueRow } from './ifacefacts';

// An interface's Status tab below the live rates, as cards in plain words (A-5200): the link in one line, the speeds
// and what was negotiated, flow control, the driver, the offloads, the queues one row each, the ring and channel
// sizes, and the counters with the zero ones folded away. It reads the fields an interface of any type may give and
// draws a card only for what the box gave: a tunnel or a VLAN gets the link and the counters, a port gets them all.
// What no card shows stays in the generated list, under the cards for a port and in place for the other types.

const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '');
const yes = (v: unknown): boolean | undefined => (v === true || v === 'yes' ? true : v === false || v === 'no' ? false : undefined);
const grouped = (n: number) => n.toLocaleString('en-US');

const LINK_NAMES = ['running', 'status', 'rate', 'full-duplex', 'auto-negotiation', 'orig-mac-address', 'mac-address', 'default-name', 'last-link-up-time', 'last-link-down-time', 'link-downs'];
const SPEED_NAMES = ['supported', 'advertising', 'link-partner-advertising', 'eee-active', 'fec-active', 'mdix'];
const FLOW_NAMES = ['rx-flow-control', 'tx-flow-control'];
const DRIVER_NAMES = ['driver', 'driver-version', 'firmware-version', 'bus-id', 'priv-flags', 'driver-unreported', 'driver-refuses'];
const RING_NAMES = ['ring-current', 'ring-max', 'channels-current', 'channels-max', 'rss-table-source'];
const COUNT_NAMES = ['rx-byte', 'tx-byte', 'rx-packet', 'tx-packet', 'rx-error', 'tx-error', 'rx-drop', 'tx-drop', 'rx-fcs-error', 'rx-length-error', 'rx-overflow', 'rx-missed'];
const PROBLEMS = ['rx-error', 'tx-error', 'rx-drop', 'tx-drop', 'rx-fcs-error', 'rx-length-error', 'rx-overflow', 'rx-missed'] as const;
const ETHERNET = ['supported', 'driver', 'active-offloads', 'rx-queue-stats', 'ring-current'];

/** The fields the cards show, so the generated list under them does not show them twice. */
export function shownByCards(st: Record<string, unknown>): Set<string> {
  const out = new Set<string>();
  const take = (names: string[]) => names.forEach((n) => st[n] !== undefined && out.add(n));
  take(LINK_NAMES);
  take(SPEED_NAMES);
  take(FLOW_NAMES);
  take(DRIVER_NAMES);
  take(RING_NAMES);
  take(['active-offloads', 'rx-queue-stats', 'tx-queue-stats']);
  if (st['rx-byte'] !== undefined) take(COUNT_NAMES);
  return out;
}

export default function IfaceStatus({ st, status, config, fields }: { st: Record<string, unknown>; status: StatusMeta[]; config?: Record<string, unknown>; fields?: FieldMeta[] }) {
  const port = ETHERNET.some((n) => st[n] !== undefined);
  const taken = shownByCards(st);
  // The list under the cards holds what the box gave and no card shows; a field it gave nothing for is not listed.
  // A byte total declared beside its short twin (rx-bytes beside rx-byte) is the card's too (A-5234).
  const left = status.filter((s) => !taken.has(s.name) && !(s.name.endsWith('-bytes') && taken.has(s.name.slice(0, -1))) && st[s.name] !== undefined);
  return (
    <>
      <div className="fw-stat fw-cards fw-ifs" data-testid="if-status">
        <LinkCard st={st} />
        <SpeedsCard st={st} />
        <FlowCard st={st} config={config} fields={fields} />
        <CountersCard st={st} status={status} />
        <DriverCard st={st} />
        <RingCard st={st} />
        <OffloadsCard names={listOf(st['active-offloads'])} />
        <QueuesCard rx={st['rx-queue-stats']} tx={st['tx-queue-stats']} />
      </div>
      {port ? (
        <details className="fw-status-all" data-testid="status-all">
          <summary>{t('ifs.all')}</summary>
          <StatusView status={status} values={st} config={config} fields={fields} />
        </details>
      ) : (
        left.length > 0 && <StatusView status={left} values={st} config={config} fields={fields} grouped />
      )}
    </>
  );
}

function LinkCard({ st }: { st: Record<string, unknown> }) {
  const state = linkState(st.status, st.running);
  const known = st.status !== undefined || st.running !== undefined;
  const mbps = mbpsOf(st.rate);
  const full = yes(st['full-duplex']);
  const auto = yes(st['auto-negotiation']);
  const up = state.tone === 'ok';
  const word = state.word === 'Up' ? t('ifs.link.up') : state.word === 'No link' ? t('ifs.link.down') : t('ifs.link.unknown');
  const parts = [word];
  if (up && mbps !== undefined) parts.push(speedWords(mbps));
  if (up && mbps !== undefined && full !== undefined) parts.push(t(full ? 'ifs.link.full' : 'ifs.link.half'));
  if (up && mbps !== undefined && auto !== undefined) parts.push(t(auto ? 'ifs.link.auto' : 'ifs.link.fixed'));
  const mac = str(st['mac-address']);
  const perm = str(st['orig-mac-address']);
  const first = str(st['default-name']);
  const upAt = str(st['last-link-up-time']);
  const downAt = str(st['last-link-down-time']);
  const downs = num(st['link-downs']);
  const rows: [string, ReactNode, unknown][] = [
    [t('ifs.mac'), <Text value={mac || perm} mono />, mac || perm],
    [t('ifs.mac.permanent'), <span title={t('ifs.mac.permanent.help')}><Text value={perm} mono /></span>, mac && perm && mac.toLowerCase() !== perm.toLowerCase() ? perm : ''],
    [t('ifs.first-name'), <Text value={first} />, first],
    [t('ifs.last-up'), <When iso={upAt} />, upAt],
    [t('ifs.last-down'), <When iso={downAt} />, downAt],
    [t('ifs.link-downs'), downs === undefined ? '' : grouped(downs), downs],
  ];
  if (!known && !rows.some(([, , v]) => v !== '' && v !== undefined)) return null;
  return (
    <Card title={t('ifs.link')} testid="if-link">
      {known && (
        <p className="fw-ifs-summary">
          <span className={`fw-chip fw-ifs-state fw-tone fw-tone-${state.tone}`} data-testid="if-link-summary" data-tone={state.tone}>
            <span className="fw-tone-dot" aria-hidden="true" />
            <span>{parts.join(', ')}</span>
          </span>
        </p>
      )}
      {known && state.tone === 'ok' && st.running === 'no' && <p className="fw-note" data-testid="if-not-running">{t('ifs.link.not-running')}</p>}
      <Facts rows={rows} />
    </Card>
  );
}

function Chips({ names, use, testid, label }: { names: string[]; use?: string; testid: string; label: string }) {
  return (
    <ul className="fw-ifs-chips" data-testid={testid} aria-label={label}>
      {names.map((n) => {
        const m = modeOf(n);
        const on = use !== undefined && n === use;
        return (
          <li key={n} className={on ? 'fw-chip fw-ifs-chip fw-ifs-use' : 'fw-chip fw-ifs-chip'} title={n === m.text ? undefined : n} data-testid="if-mode" data-mode={n} data-use={on ? '1' : undefined}>
            <span>{m.text}</span>
            {on && <span className="fw-ifs-use-word">{'✓ ' + t('ifs.in-use')}</span>}
          </li>
        );
      })}
    </ul>
  );
}

function SpeedsCard({ st }: { st: Record<string, unknown> }) {
  const sup = listOf(st.supported);
  const adv = listOf(st.advertising);
  const par = listOf(st['link-partner-advertising']);
  const present = st.supported !== undefined || st.advertising !== undefined || st['link-partner-advertising'] !== undefined;
  const mbps = mbpsOf(st.rate);
  const full = yes(st['full-duplex']);
  // The mode in use is looked for where both ends agree, then at what this end offers, then at what the port can do.
  const both = adv.filter((m) => par.includes(m));
  const link = st.status === 'link-ok' || st.status === undefined;
  const pick = (l: string[]) => inUse(l, mbps, full);
  const from = [both, adv, sup].map((l) => ({ l, i: pick(l) })).find((x) => x.i >= 0);
  const use = link && from ? from.l[from.i] : undefined;
  const auto = yes(st['auto-negotiation']);
  const eee = yes(st['eee-active']);
  const fec = str(st['fec-active']);
  const mdix = str(st.mdix);
  const rows: [string, ReactNode, unknown][] = [
    [t('ifs.autoneg'), auto === undefined ? '' : t(auto ? 'ifs.autoneg.on' : 'ifs.autoneg.off'), auto],
    [t('ifs.eee'), eee === undefined ? '' : t(eee ? 'ifs.eee.on' : 'ifs.eee.off'), eee],
    [t('ifs.fec'), <Text value={fec} />, fec && fec.toLowerCase() !== 'not set' ? fec : ''],
    [t('ifs.mdix'), <Text value={mdix} />, mdix && mdix.toLowerCase() !== 'not set' ? mdix : ''],
  ];
  if (!present && !rows.some(([, , v]) => v !== '' && v !== undefined)) return null;
  return (
    <Card title={t('ifs.speeds')} testid="if-speeds">
      <Facts rows={rows} />
      {st.supported !== undefined && (
        <div className="fw-ifs-list">
          <h4>{t('ifs.supported')}</h4>
          {sup.length ? <Chips names={sup} use={use} testid="if-supported" label={t('ifs.supported')} /> : <p className="fw-note">{t('ifs.none-listed')}</p>}
        </div>
      )}
      {st.advertising !== undefined && (
        <div className="fw-ifs-list">
          <h4>{t('ifs.advertised')}</h4>
          {adv.length ? <Chips names={adv} use={use} testid="if-advertised" label={t('ifs.advertised')} /> : <p className="fw-note">{t('ifs.none-listed')}</p>}
        </div>
      )}
      {st['link-partner-advertising'] !== undefined && (
        <div className="fw-ifs-list">
          {par.length ? (
            <>
              <h4>{t('ifs.partner')}</h4>
              <Chips names={par} use={use} testid="if-partner" label={t('ifs.partner')} />
            </>
          ) : (
            <p className="fw-note" data-testid="if-partner-none" title={t('ifs.partner.none.help')}>
              {t('ifs.partner.none')}
            </p>
          )}
        </div>
      )}
    </Card>
  );
}

function FlowCard({ st, config, fields }: { st: Record<string, unknown>; config?: Record<string, unknown>; fields?: FieldMeta[] }) {
  const row = (name: string, label: string): [string, ReactNode, unknown] => {
    const have = str(st[name]).toLowerCase();
    if (!have) return [label, '', ''];
    const f = fields?.find((x) => x.name === name);
    const want = f && config ? (config[name] ?? f.default) : undefined;
    const asked = want === true ? 'yes' : want === false ? 'no' : String(want ?? '').toLowerCase();
    // The setting says yes, no, auto or driver; the port says on or off. auto leaves it to the far end: nothing to compare.
    const w = asked === 'yes' ? 'on' : asked === 'no' ? 'off' : asked;
    if (w === 'auto') return [label, <span data-testid="if-flow-value" data-name={name}>{have === 'on' ? t('ifs.flow.on') : have === 'off' ? t('ifs.flow.off') : have}</span>, have];
    const driver = f !== undefined && (w === 'driver' || w === '');
    const differs = f !== undefined && !driver && w !== have;
    return [
      label,
      <>
        <span data-testid="if-flow-value" data-name={name}>
          {have === 'on' ? t('ifs.flow.on') : have === 'off' ? t('ifs.flow.off') : have}
        </span>
        {driver && (
          <span className="fw-chip" tabIndex={0} title={t('ifs.flow.driver.help')} data-testid="if-flow-driver">
            {t('ifs.flow.driver')}
          </span>
        )}
        {differs && (
          <span className="fw-chip fw-chip-warn" tabIndex={0} title={t('ifs.flow.configured.help')} data-testid="if-flow-differs">
            {t('ifs.flow.configured', { v: w })}
          </span>
        )}
      </>,
      have,
    ];
  };
  // A port that reports neither (the driver answers empty text) has nothing to show: no card, not a bare header.
  if (!str(st['rx-flow-control']) && !str(st['tx-flow-control'])) return null;
  return (
    <Card title={t('ifs.flow')} testid="if-flow">
      <Facts rows={[row('rx-flow-control', t('ifs.flow.rx')), row('tx-flow-control', t('ifs.flow.tx'))]} />
    </Card>
  );
}

function DriverCard({ st }: { st: Record<string, unknown> }) {
  const flags = listOf(st['priv-flags']).map(flagOf);
  const unreported = listOf(st['driver-unreported']);
  const refuses = listOf(st['driver-refuses']);
  const rows: [string, ReactNode, unknown][] = [
    [t('ifs.driver.name'), <Text value={str(st.driver)} />, str(st.driver)],
    [t('ifs.driver.version'), <Text value={cleanVersion(st['driver-version'])} />, cleanVersion(st['driver-version'])],
    [t('ifs.driver.firmware'), <Text value={cleanVersion(st['firmware-version'])} />, cleanVersion(st['firmware-version'])],
    [t('ifs.driver.bus'), <Text value={str(st['bus-id'])} mono />, str(st['bus-id'])],
  ];
  if (!rows.some(([, , v]) => v) && !flags.length && !unreported.length && !refuses.length) return null;
  return (
    <Card title={t('ifs.driver')} testid="if-driver">
      <Facts rows={rows} />
      {flags.length > 0 && (
        <div className="fw-ifs-list">
          <h4>{t('ifs.driver.flags')}</h4>
          <ul className="fw-ifs-chips" data-testid="if-flags">
            {flags.map((f) => (
              <li key={f.name} className="fw-chip fw-ifs-chip" data-flag={f.name} data-on={f.on === undefined ? undefined : f.on ? '1' : '0'}>
                <Text value={f.name} />
                {f.on !== undefined && <span>{f.on ? t('ifs.flow.on').toLowerCase() : t('ifs.flow.off').toLowerCase()}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {unreported.length > 0 && (
        <div className="fw-ifs-list" data-testid="if-unreported">
          <p className="fw-note">{t('ifs.driver.unreported')}</p>
          <ul className="fw-ifs-plain">
            {unreported.map((l) => (
              <li key={l}>
                <Text value={l} />
              </li>
            ))}
          </ul>
        </div>
      )}
      {refuses.length > 0 && (
        <div className="fw-ifs-list" data-testid="if-refuses">
          <p className="fw-note fw-tone-warning">{t('ifs.driver.refuses')}</p>
          <ul className="fw-ifs-plain">
            {refuses.map((l) => (
              <li key={l}>
                <Text value={l} />
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}

function RingCard({ st }: { st: Record<string, unknown> }) {
  const cur = pairOfSizes(st['ring-current']);
  const max = pairOfSizes(st['ring-max']);
  const ch = num(st['channels-current']);
  const chMax = num(st['channels-max']);
  const rss = str(st['rss-table-source']);
  const of = (n: number, m: number | undefined) => (m === undefined ? grouped(n) : t('ifs.ring.of', { n: grouped(n), max: grouped(m) }));
  const rows: [string, ReactNode, unknown][] = [
    [t('ifs.ring.rx'), cur ? of(cur.rx, max?.rx) : '', cur],
    [t('ifs.ring.tx'), cur ? of(cur.tx, max?.tx) : '', cur],
    [t('ifs.channels'), ch === undefined ? '' : chMax === undefined ? grouped(ch) : t('ifs.channels.of', { n: grouped(ch), max: grouped(chMax) }), ch],
    [t('ifs.rss'), rss === 'driver' ? t('ifs.rss.driver') : rss === 'written' ? t('ifs.rss.written') : rss, rss],
  ];
  if (!rows.some(([, , v]) => v !== '' && v !== undefined)) return null;
  return (
    <Card title={t('ifs.ring')} testid="if-ring">
      <Facts rows={rows} />
    </Card>
  );
}

function OffloadsCard({ names }: { names: string[] }) {
  const [q, setQ] = useState('');
  if (!names.length) return null;
  const shown = matching(names, q);
  return (
    <Card title={t('ifs.offloads')} testid="if-offloads" extra={<span className="fw-chip" data-testid="if-offloads-count">{t('ifs.offloads.count', { n: names.length })}</span>}>
      <details className="fw-ifs-offloads" data-testid="if-offloads-details">
        <summary>{t('ifs.offloads.show', { n: names.length })}</summary>
        <input type="search" className="fw-ifs-search" aria-label={t('ifs.offloads.search')} placeholder={t('ifs.offloads.search')} value={q} onChange={(e) => setQ(e.target.value)} data-testid="if-offload-search" />
        {shown.length ? (
          <ul className="fw-ifs-chips" data-testid="if-offload-chips">
            {shown.map((n) => (
              <li key={n} className="fw-chip fw-ifs-chip fw-mono" data-testid="if-offload">
                <Text value={n} />
              </li>
            ))}
          </ul>
        ) : (
          <p className="fw-note" data-testid="if-offload-none">{t('ifs.offloads.none')}</p>
        )}
      </details>
    </Card>
  );
}

function QueueTable({ dir, lines }: { dir: 'rx' | 'tx'; lines: unknown }) {
  const { rows, rest } = queueRows(lines);
  if (!rows.length && !rest.length) return null;
  const cols = (['packets', 'bytes', 'drops', 'errors'] as const).filter((k) => rows.some((r) => r[k] !== undefined));
  const cell = (r: QueueRow, k: (typeof cols)[number]) => {
    const v = r[k];
    if (v === undefined) return <td key={k} className="fw-stat-num">{'–'}</td>;
    const bad = (k === 'drops' || k === 'errors') && v > 0;
    const title = k === 'errors' && Object.keys(r.other).length ? Object.entries(r.other).map(([n, x]) => `${n} ${x}`).join(', ') : undefined;
    return (
      <td key={k} className="fw-stat-num" title={title}>
        <span className={bad ? 'fw-tone fw-tone-warning' : undefined} data-tone={bad ? 'warning' : undefined}>
          {bad && <span className="fw-tone-dot" aria-hidden="true" />}
          {k === 'bytes' ? scaled('bytes', v, 1) : grouped(v)}
        </span>
      </td>
    );
  };
  const total = (k: (typeof cols)[number]) => sumOf(rows, k);
  return (
    <div className="fw-ifs-queues" data-testid={`if-queues-${dir}`}>
      <h4>{t(dir === 'rx' ? 'ifs.queues.rx' : 'ifs.queues.tx')}</h4>
      {rows.length > 0 && (
        <div className="fw-data-table">
          <table>
            <thead>
              <tr>
                <th scope="col">{t('ifs.queues.queue')}</th>
                {cols.map((k) => (
                  <th key={k} scope="col" className="fw-stat-num">
                    {t(`ifs.queues.${k}` as 'ifs.queues.packets')}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.queue} data-testid="if-queue" data-queue={r.queue}>
                  <th scope="row">{r.queue}</th>
                  {cols.map((k) => cell(r, k))}
                </tr>
              ))}
              {rows.length > 1 && (
                <tr data-testid="if-queue-total" className="fw-ifs-total">
                  <th scope="row">{t('ifs.queues.all')}</th>
                  {cols.map((k) => {
                    const v = total(k);
                    return (
                      <td key={k} className="fw-stat-num">
                        {v === undefined ? '–' : k === 'bytes' ? scaled('bytes', v, 1) : grouped(v)}
                      </td>
                    );
                  })}
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
      {rest.length > 0 && (
        <ul className="fw-ifs-plain" data-testid="if-queue-rest" aria-label={t('ifs.queues.other')}>
          {rest.map((l) => (
            <li key={l}>
              <Text value={l} mono />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function QueuesCard({ rx, tx }: { rx: unknown; tx: unknown }) {
  if (!listOf(rx).length && !listOf(tx).length) return null;
  return (
    <Card title={t('ifs.queues')} testid="if-queues" wide>
      <div className="fw-ifs-queue-pair">
        <QueueTable dir="rx" lines={rx} />
        <QueueTable dir="tx" lines={tx} />
      </div>
    </Card>
  );
}

function CountersCard({ st, status }: { st: Record<string, unknown>; status: StatusMeta[] }) {
  if (st['rx-byte'] === undefined && st['tx-byte'] === undefined) return null;
  const helpOf = (n: string) => status.find((s) => s.name === n)?.help;
  const bytes = (n: unknown) => (num(n) === undefined ? '–' : scaled('bytes', num(n) as number, 1));
  const pkts = (n: unknown) => (num(n) === undefined ? '–' : grouped(num(n) as number));
  const problems = PROBLEMS.filter((n) => (num(st[n]) ?? 0) > 0);
  return (
    <Card title={t('ifs.counters')} testid="if-counters">
      <div className="fw-data-table">
        <table>
          <thead>
            <tr>
              <th scope="col">
                {t('ifs.counters.count')}
              </th>
              <th scope="col" className="fw-stat-num">{t('ifs.counters.received')}</th>
              <th scope="col" className="fw-stat-num">{t('ifs.counters.sent')}</th>
            </tr>
          </thead>
          <tbody>
            <tr data-testid="if-count-bytes">
              <th scope="row">{t('ifs.counters.bytes')}</th>
              <td className="fw-stat-num" title={num(st['rx-byte']) === undefined ? undefined : `${grouped(num(st['rx-byte']) as number)} B`}>{bytes(st['rx-byte'])}</td>
              <td className="fw-stat-num" title={num(st['tx-byte']) === undefined ? undefined : `${grouped(num(st['tx-byte']) as number)} B`}>{bytes(st['tx-byte'])}</td>
            </tr>
            <tr data-testid="if-count-packets">
              <th scope="row">{t('ifs.counters.packets')}</th>
              <td className="fw-stat-num">{pkts(st['rx-packet'])}</td>
              <td className="fw-stat-num">{pkts(st['tx-packet'])}</td>
            </tr>
          </tbody>
        </table>
      </div>
      {problems.length === 0 ? (
        <p className="fw-note" data-testid="if-no-problems">
          {t('ifs.counters.none')}
        </p>
      ) : (
        <div className="fw-ifs-list" data-testid="if-problems">
          <h4>{t('ifs.counters.problems')}</h4>
          <dl className="fw-dl">
            {problems.map((n) => (
              <div key={n} className="fw-dl-row" data-testid="if-problem" data-name={n} title={helpOf(n)}>
                <dt>{t(`ifs.problem.${n}` as 'ifs.problem.rx-error')}</dt>
                <dd>
                  <span className="fw-tone fw-tone-warning" data-tone="warning">
                    <span className="fw-tone-dot" aria-hidden="true" />
                    {grouped(num(st[n]) as number)}
                  </span>
                </dd>
              </div>
            ))}
          </dl>
        </div>
      )}
    </Card>
  );
}

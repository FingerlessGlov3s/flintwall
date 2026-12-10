import { useMemo, useState } from 'react';
import { Card, Facts, typeOf } from './cards';
import { Alert } from 'antd';
import { StatusValue } from '../windows/StatusView';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { bytes1, Meter, When } from '../data/bits';
import type { PanelProps } from './panels';

// The disk window's status (A-4667): the pool's health with its capacity as a bar, its tree of disks with their
// errors, its scrub and trim, its datasets as a sortable table with the hierarchy indented, its read cache and its
// boot partitions. Sizes in binary units to one decimal, times relative with the exact time on hover, and nothing
// shown for a value the box did not give.

type Rec = Record<string, unknown>;
const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const str = (v: unknown): string => (typeof v === 'string' ? v : '');
const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter((x): x is Rec => !!x && typeof x === 'object' && !Array.isArray(x)) : []);
const rec = (v: unknown): Rec | undefined => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Rec) : undefined);

const Bytes = ({ v }: { v: unknown }) => (num(v) === undefined ? null : <span title={`${num(v)!.toLocaleString('en-GB')} bytes`}>{bytes1(num(v)!)}</span>);

function PoolCard({ st, status }: PanelProps) {
  const size = num(st.size);
  const used = num(st.allocated);
  const free = num(st.free);
  const frag = num(st.fragmentation);
  const pct = size && used !== undefined ? (used / size) * 100 : undefined;
  return (
    <Card title={t('disk.pool')} testid="disk-pool">
      {(str(st.status) || str(st.action) || str(st['data-errors'])) && (
        <Alert
          type={str(st['data-errors']) ? 'error' : 'warning'}
          showIcon
          title={
            <span>
              {[st.status, st.action, st['data-errors']].filter((x) => str(x)).map((x, i) => (
                <span key={i} className="fw-block">
                  <Text value={x} untrusted />
                </span>
              ))}
            </span>
          }
        />
      )}
      <Facts
        rows={[
          [t('disk.state'), <StatusValue type={typeOf(status, 'state')} value={st.state} />, st.state],
          [t('disk.used'), pct !== undefined ? <Meter part={used!} whole={size!} warn={80} bad={95} testid="disk-capacity" text={t('disk.used.text', { used: bytes1(used!), size: bytes1(size!), pct: pct.toFixed(1) })} /> : null, pct],
          [t('disk.free'), <Bytes v={free} />, free],
          [t('disk.size'), <Bytes v={size} />, size],
          [t('disk.fragmentation'), frag !== undefined ? `${frag} %` : null, frag],
          [t('disk.busy'), <Text value={st.busy} />, st.busy],
          [t('disk.compatibility'), <Text value={st.compatibility} />, st.compatibility],
          [t('disk.ashift'), num(st.ashift) !== undefined ? t('disk.ashift.text', { n: String(st.ashift), bytes: String(2 ** num(st.ashift)!) }) : null, st.ashift],
          [t('disk.guid'), <Text value={st.guid} mono />, st.guid],
        ]}
      />
    </Card>
  );
}

const COUNTS = ['read-errors', 'write-errors', 'checksum-errors', 'slow-ios'];

function DevicesCard({ st, status }: PanelProps) {
  const rows = recs(st.layout);
  if (!rows.length) return null;
  const has = (k: string) => rows.some((r) => r[k] !== undefined && r[k] !== '');
  const cols = ['state', ...COUNTS, 'serial', 'trim', 'trimmed'].filter(has);
  return (
    <Card title={t('disk.devices')} testid="disk-devices" wide>
      <div className="fw-data-table">
        <table className="fw-stat-tree">
          <thead>
            <tr>
              <th scope="col">{t('disk.device')}</th>
              {cols.map((c) => (
                <th key={c} scope="col" className={COUNTS.includes(c) ? 'fw-stat-num' : undefined}>
                  {t(`disk.col.${c}` as 'disk.col.state')}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i} data-testid="disk-device" data-name={str(r.name)} data-depth={String(r.depth ?? 0)}>
                <td data-col="name">
                  <span className="fw-stat-indent" style={{ width: `${(num(r.depth) ?? 0) * 1.25}em` }} aria-hidden="true" />
                  <Text value={r.name} mono />
                  {str(r.type) && str(r.type) !== 'disk' && <span className="fw-note"> {str(r.type)}</span>}
                </td>
                {cols.map((c) => (
                  <td key={c} data-col={c} className={COUNTS.includes(c) ? 'fw-stat-num' : undefined}>
                    {c === 'trimmed' ? <Bytes v={r[c]} /> : r[c] === undefined ? '' : <StatusValue type={typeOf(status, 'layout', c)} value={r[c]} cell />}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function ScanCard({ st, status }: PanelProps) {
  const sc = rec(st.scan);
  const pct = num(sc?.percent);
  const running = sc?.state === 'scanning';
  return (
    <Card title={t('disk.scan')} testid="disk-scan">
      <Facts
        rows={[
          [t('disk.scan.last'), sc ? <span className="fw-stat-scan">{[sc.function, sc.state].filter(Boolean).map((x, i) => <StatusValue key={i} type={typeOf(status, 'scan', i ? 'state' : 'function')} value={x} />)}</span> : null, sc],
          [running ? t('disk.scan.progress') : t('disk.scan.examined'), pct !== undefined ? <Meter part={pct} whole={100} testid="disk-scan-progress" text={sc!.state === 'finished' ? t('disk.scan.done.text', { pct: String(pct), done: bytes1(num(sc!.examined) ?? 0) }) : t('disk.scan.progress.text', { pct: String(pct), done: bytes1(num(sc!.examined) ?? 0), total: bytes1(num(sc!.total) ?? 0) })} /> : null, pct],
          [t('disk.scan.started'), <When iso={sc?.started} />, sc?.started],
          [t('disk.scan.ended'), <When iso={sc?.ended} />, sc?.ended],
          [t('disk.scan.repaired'), <Bytes v={sc?.repaired} />, sc && (num(sc.repaired) || sc.state === 'finished') ? sc.repaired : undefined],
          [t('disk.scan.errors'), <StatusValue type={typeOf(status, 'scan', 'errors')} value={sc?.errors} />, sc?.errors],
          [t('disk.next-scrub'), <When iso={st['next-scrub']} />, st['next-scrub']],
          [t('disk.last-trim'), <Text value={st['last-trim']} />, st['last-trim']],
          [t('disk.next-trim'), <When iso={st['next-trim']} />, st['next-trim']],
          [t('disk.resilver'), <Text value={st['resilver-progress']} />, st['resilver-progress']],
        ]}
      />
      {!sc && !st['next-scrub'] && <p className="fw-note">{t('disk.scan.never')}</p>}
    </Card>
  );
}

type SortKey = 'name' | 'used' | 'available' | 'quota' | 'compression-ratio' | 'snapshot-space';
const DS_COLS: SortKey[] = ['name', 'used', 'available', 'quota', 'compression-ratio', 'snapshot-space'];

/** The datasets in the order shown: by name, each under its parent, or by a column, largest first. */
export function datasetOrder(rows: Rec[], key: SortKey, desc: boolean): Rec[] {
  const out = [...rows];
  out.sort((a, b) => {
    if (key === 'name') return str(a.name).localeCompare(str(b.name));
    const x = num(a[key]) ?? -1;
    const y = num(b[key]) ?? -1;
    return x - y || str(a.name).localeCompare(str(b.name));
  });
  return desc ? out.reverse() : out;
}

function DatasetsCard({ st }: PanelProps) {
  const rows = recs(st.datasets);
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: 'name', desc: false });
  const shown = useMemo(() => datasetOrder(rows, sort.key, sort.desc), [rows, sort]);
  if (!rows.length) return null;
  const top = Math.min(...rows.map((r) => str(r.name).split('/').length));
  const has = (k: string) => rows.some((r) => r[k] !== undefined);
  const cols = DS_COLS.filter((c) => c === 'name' || has(c));
  const flat = sort.key !== 'name';
  return (
    <Card title={t('disk.datasets')} testid="disk-datasets" wide>
      <div className="fw-data-table">
        <table>
          <thead>
            <tr>
              {cols.map((c) => (
                <th key={c} scope="col" className={c === 'name' ? undefined : 'fw-stat-num'} aria-sort={sort.key === c ? (sort.desc ? 'descending' : 'ascending') : 'none'}>
                  <button type="button" className="fw-stat-sort" data-sort={sort.key === c ? (sort.desc ? 'descending' : 'ascending') : undefined} onClick={() => setSort((s) => ({ key: c, desc: s.key === c ? !s.desc : c !== 'name' }))} data-testid="ds-sort" data-col={c}>
                    {t(`disk.ds.${c}` as 'disk.ds.name')}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => {
              const parts = str(r.name).split('/');
              const depth = flat ? 0 : parts.length - top;
              return (
                <tr key={str(r.name)} data-testid="disk-dataset" data-name={str(r.name)}>
                  {cols.map((c) => (
                    <td key={c} data-col={c} className={c === 'name' ? undefined : 'fw-stat-num'}>
                      {c === 'name' ? (
                        <span title={str(r.name)}>
                          <span className="fw-stat-indent" style={{ width: `${depth * 1.25}em` }} aria-hidden="true" />
                          <Text value={flat || depth === 0 ? str(r.name) : parts[parts.length - 1]} mono />
                        </span>
                      ) : c === 'compression-ratio' ? (
                        num(r[c]) !== undefined ? `${num(r[c])!.toFixed(2)}x` : ''
                      ) : (
                        <Bytes v={r[c]} />
                      )}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function ArcCard({ st }: PanelProps) {
  const a = rec(st.arc);
  if (!a) return null;
  const size = num(a.size);
  const max = num(a.maximum);
  return (
    <Card title={t('disk.arc')} testid="disk-arc">
      <Facts
        rows={[
          [t('disk.arc.size'), size !== undefined && max ? <Meter part={size} whole={max} testid="disk-arc-size" text={t('disk.arc.size.text', { size: bytes1(size), max: bytes1(max) })} /> : <Bytes v={size} />, size],
          [t('disk.arc.target'), <Bytes v={a.target} />, a.target],
          [t('disk.arc.max'), <Bytes v={a.maximum} />, a.maximum],
          [t('disk.arc.hits'), num(a['hit-ratio']) !== undefined ? t('disk.arc.hits.text', { pct: String(a['hit-ratio']), hits: (num(a.hits) ?? 0).toLocaleString('en-GB'), misses: (num(a.misses) ?? 0).toLocaleString('en-GB') }) : t('disk.arc.no-reads'), true],
        ]}
      />
    </Card>
  );
}

function EspCard({ st }: PanelProps) {
  const rows = recs(st.esp);
  const err = str(st['esp-error']);
  if (!rows.length && !err) return null;
  const yes = (v: unknown, ok: string, bad: string) => (
    <span className={`fw-tone fw-tone-${v ? 'ok' : 'error'}`} data-tone={v ? 'ok' : 'error'}>
      <span className="fw-tone-dot" aria-hidden="true" />
      {v ? ok : bad}
    </span>
  );
  return (
    <Card title={t('disk.esp')} testid="disk-esp" extra={st['esp-checked'] ? <span className="fw-note">{t('disk.esp.checked')} <When iso={st['esp-checked']} /></span> : undefined}>
      {err && <Alert type="warning" showIcon title={<Text value={err} />} />}
      <ul className="fw-data-hits">
        {rows.map((r, i) => (
          <li key={i} className="fw-data-hit" data-testid="disk-esp-row" data-disk={str(r.disk)}>
            <Text value={r.disk} mono />
            {r.present === false ? (
              <span className="fw-tone fw-tone-warning" data-tone="warning">
                <span className="fw-tone-dot" aria-hidden="true" />
                {t('disk.esp.gone')}
              </span>
            ) : (
              <>
                {yes(r['in-step'], t('disk.esp.in-step'), t('disk.esp.not-in-step'))}
                {yes(r['boot-entry'], t('disk.esp.entry'), t('disk.esp.no-entry'))}
                {str(r.detail) && <span className="fw-note"><Text value={r.detail} /></span>}
              </>
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}

export default function DiskStatus(p: PanelProps) {
  return (
    <div className="fw-stat fw-cards" data-testid="disk-status">
      <PoolCard {...p} />
      <ScanCard {...p} />
      <DevicesCard {...p} />
      <DatasetsCard {...p} />
      <ArcCard {...p} />
      <EspCard {...p} />
    </div>
  );
}

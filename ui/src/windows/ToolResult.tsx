import { useLayoutEffect, useRef, type ReactNode } from 'react';
import { Alert } from 'antd';
import { t } from '../i18n';
import { Text } from '../text/Text';
import type { StatusMeta } from '../schema/types';
import { StatusView } from './StatusView';
import { pingAnswer, readIntervals, traceAnswer, type Hop, type PingRow, type PingSummary } from './toolparse';
import { MAX_ROWS, keptLines, liveOf, pingTotals, traceHops, withNames, type Live } from './runlive';

// A tool's result in its own window, readable as it runs (A-4855): ping's replies as a table under its totals,
// traceroute's hops, the bandwidth test's seconds and averages. Each tool the window knows has one; any other
// action's answer is drawn by its declared types (Answer), and the lines as they came are one click away.

/** Whether a tool's run has a result drawn for it here. */
export const typedTool = (path: string) => path === '/tool/ping' || path === '/tool/traceroute' || path === '/tool/bandwidth-test';

function Card({ label, value, unit, tone, testid }: { label: string; value?: string | number; unit?: string; tone?: string; testid: string }) {
  return (
    <div className={`fw-stat${tone ? ` fw-stat-${tone}` : ''}`} data-testid={testid} data-value={value ?? ''}>
      <span className="fw-stat-label">{label}</span>
      <span className="fw-stat-value">
        {value === undefined || value === '' ? '–' : value}
        {value !== undefined && value !== '' && unit ? <span className="fw-stat-unit"> {unit}</span> : null}
      </span>
    </div>
  );
}

const statusTone = (s: string) => (s === 'ok' || s === 'reached' || s === 'answered' ? 'ok' : s === 'duplicate' ? 'warn' : 'bad');

function StatusWord({ s }: { s: string }) {
  return (
    <span className={`fw-tool-word fw-tool-${statusTone(s)}`} data-testid="tool-status" data-status={s}>
      {s}
    </span>
  );
}

function PingSummaryCards({ sum }: { sum: PingSummary }) {
  const loss = sum.loss === undefined ? undefined : Number(sum.loss);
  return (
    <div className="fw-stats" data-testid="ping-summary">
      <Card label={t('tool.sent')} value={sum.sent} testid="ping-sent" />
      <Card label={t('tool.received')} value={sum.received} testid="ping-received" />
      <Card label={t('tool.loss')} value={sum.loss} unit="%" tone={loss === undefined ? undefined : loss === 0 ? 'ok' : loss >= 100 ? 'bad' : 'warn'} testid="ping-loss" />
      <Card label={t('tool.min')} value={sum.min} unit="ms" testid="ping-min" />
      <Card label={t('tool.avg')} value={sum.avg} unit="ms" testid="ping-avg" />
      <Card label={t('tool.max')} value={sum.max} unit="ms" testid="ping-max" />
    </div>
  );
}

/**
 * A table's box that keeps the newest rows in view as they come (A-4917): it follows the bottom while the reader is
 * there, and stays put once they scroll up to read, until they scroll back down. The one scroll area of the results.
 */
function Follow({ label, rows, children }: { label: string; rows: number; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const atEnd = useRef(true);
  useLayoutEffect(() => {
    const e = ref.current;
    if (e && atEnd.current) e.scrollTop = e.scrollHeight;
  }, [rows]);
  return (
    <div
      ref={ref}
      className="fw-tool-table-wrap"
      tabIndex={0}
      role="region"
      aria-label={label}
      data-testid="tool-table-wrap"
      onScroll={(ev) => {
        const e = ev.currentTarget;
        atEnd.current = e.scrollHeight - e.scrollTop - e.clientHeight < 24;
      }}
    >
      {children}
    </div>
  );
}

/** Says how many rows were let go, when some were. */
function Kept({ shown, all }: { shown: number; all: number }) {
  return all > shown ? (
    <p className="fw-note fw-tool-kept" data-testid="tool-rows-kept">
      {t('tool.rows.newest', { n: shown, all })}
    </p>
  ) : null;
}

function PingTable({ rows, all, dns }: { rows: PingRow[]; all: number; dns: boolean }) {
  const shown = rows.length > MAX_ROWS ? rows.slice(-MAX_ROWS) : rows;
  const hasTTL = shown.some((r) => r.ttl !== undefined);
  const hasSize = shown.some((r) => r.size !== undefined);
  return (
    <>
      <Kept shown={shown.length} all={Math.max(all, rows.length)} />
      <Follow label={t('tool.ping.table')} rows={all}>
        <table className="fw-tool-table" data-testid="ping-table">
          <thead>
            <tr>
              <th scope="col" className="fw-num">{t('tool.col.seq')}</th>
              <th scope="col">{t('tool.col.from')}</th>
              {hasSize && <th scope="col" className="fw-num">{t('tool.col.bytes')}</th>}
              {hasTTL && <th scope="col" className="fw-num">{t('tool.col.ttl')}</th>}
              <th scope="col" className="fw-num">{t('tool.col.time')}</th>
              <th scope="col">{t('tool.col.status')}</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((r, i) => (
              <tr key={i} data-testid="ping-row" data-seq={r.seq ?? ''} data-status={r.status}>
                <td className="fw-num">{r.seq ?? ''}</td>
                <td>
                  <Text value={r.host ?? ''} mono untrusted />
                  {r.name ? (
                    <span className="fw-note" data-testid="ping-name"> <Text value={r.name} untrusted /></span>
                  ) : dns && r.host ? (
                    <span className="fw-note fw-no-name" data-testid="ping-no-name"> {t('tool.no-name')}</span>
                  ) : null}
                </td>
                {hasSize && <td className="fw-num">{r.size ?? ''}</td>}
                {hasTTL && <td className="fw-num">{r.ttl ?? ''}</td>}
                <td className="fw-num">{r.time !== undefined ? r.time.toFixed(3) : ''}</td>
                <td>
                  <StatusWord s={r.status} />
                  {r.mtu ? <span className="fw-note"> {t('tool.mtu', { n: r.mtu })}</span> : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Follow>
    </>
  );
}

/** A probe that got no answer: a dash, and the word, so it reads as lost and not as missing (A-4918). */
function Lost() {
  return (
    <span className="fw-lost" data-testid="probe-lost" title={t('tool.lost.help')}>
      {'\u2013'} <span className="fw-lost-word">{t('tool.lost')}</span>
    </span>
  );
}

const avgOf = (xs: (number | null)[]) => {
  const got = xs.filter((x): x is number => x !== null);
  return got.length ? got.reduce((a, b) => a + b, 0) / got.length : undefined;
};

function HopAddress({ h }: { h: Hop }) {
  return h.addresses.length ? (
    <span className="fw-tool-addrs">
      {h.addresses.map((a, i) => (
        <Text key={i} value={a} mono untrusted />
      ))}
    </span>
  ) : (
    <span className="fw-note">*</span>
  );
}

function TraceTable({ hops, queries, dns, looking }: { hops: Hop[]; queries: number; dns: boolean; looking: boolean }) {
  const repeat = hops.some((h) => h.loss !== undefined);
  // As many probe columns as the run's queries, or as a hop had answers for, whichever is more.
  const probes = Math.max(1, queries, ...hops.map((h) => h.times.length));
  return (
    <Follow label={t('tool.trace.table')} rows={hops.length}>
      <table className="fw-tool-table" data-testid="trace-table" data-probes={repeat ? '' : probes}>
        <thead>
          <tr>
            <th scope="col" className="fw-num">{t('tool.col.hop')}</th>
            <th scope="col">{t('tool.col.address')}</th>
            <th scope="col">{t('tool.col.name')}</th>
            {repeat ? (
              <>
                <th scope="col" className="fw-num">{t('tool.col.loss.pct')}</th>
                <th scope="col" className="fw-num">{t('tool.col.sent')}</th>
                <th scope="col" className="fw-num">{t('tool.col.last.ms')}</th>
                <th scope="col" className="fw-num">{t('tool.col.avg.ms')}</th>
                <th scope="col" className="fw-num">{t('tool.col.best.ms')}</th>
                <th scope="col" className="fw-num">{t('tool.col.worst.ms')}</th>
              </>
            ) : (
              <>
                {Array.from({ length: probes }, (_, i) => (
                  <th key={i} scope="col" className="fw-num" data-testid="probe-col">
                    {t('tool.col.probe', { n: i + 1 })}
                  </th>
                ))}
                <th scope="col" className="fw-num">{t('tool.col.avg.ms')}</th>
                <th scope="col" className="fw-num">{t('tool.col.loss.pct')}</th>
              </>
            )}
            <th scope="col">{t('tool.col.status')}</th>
          </tr>
        </thead>
        <tbody>
          {hops.map((h) => {
            const avg = avgOf(h.times);
            const lost = h.times.filter((x) => x === null).length;
            return (
              <tr key={h.hop} data-testid="trace-hop" data-hop={h.hop} data-status={h.status}>
                <td className="fw-num">{h.hop}</td>
                <td>
                  <HopAddress h={h} />
                </td>
                <td data-testid="hop-name">
                  {h.names.length ? (
                    <Text value={h.names.join(', ')} untrusted />
                  ) : dns && !looking && h.addresses.length ? (
                    <span className="fw-note fw-no-name" data-testid="hop-no-name">{t('tool.no-name')}</span>
                  ) : null}
                </td>
                {repeat ? (
                  <>
                    <td className="fw-num">{h.loss ?? ''}</td>
                    <td className="fw-num">{h.sent ?? ''}</td>
                    <td className="fw-num">{h.last?.toFixed(3) ?? ''}</td>
                    <td className="fw-num">{h.avg?.toFixed(3) ?? ''}</td>
                    <td className="fw-num">{h.best?.toFixed(3) ?? ''}</td>
                    <td className="fw-num">{h.worst?.toFixed(3) ?? ''}</td>
                  </>
                ) : (
                  <>
                    {Array.from({ length: probes }, (_, i) => (
                      <td key={i} className="fw-num" data-testid="probe">
                        {i < h.times.length ? h.times[i] === null ? <Lost /> : h.times[i]!.toFixed(3) : ''}
                      </td>
                    ))}
                    <td className="fw-num">{avg !== undefined ? avg.toFixed(3) : ''}</td>
                    <td className="fw-num">{h.times.length ? String(Math.round((lost * 1000) / h.times.length) / 10) : ''}</td>
                  </>
                )}
                <td>
                  <StatusWord s={h.status} />
                  {h.error ? <span className="fw-note"> {h.error}</span> : null}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </Follow>
  );
}

const bits = (v: unknown) => {
  const n = typeof v === 'number' ? v : Number(v);
  if (!Number.isFinite(n)) return undefined;
  for (const [u, d] of [
    ['Gbit/s', 1e9],
    ['Mbit/s', 1e6],
    ['kbit/s', 1e3],
  ] as const)
    if (n >= d) return `${(n / d).toFixed(n / d >= 100 ? 0 : n / d >= 10 ? 1 : 2)} ${u}`;
  return `${n} bit/s`;
};

function Bandwidth({ lines, out, running }: { lines: string[]; out: Record<string, unknown> | null; running: boolean }) {
  const ivs = readIntervals(lines);
  const last = ivs[ivs.length - 1];
  return (
    <>
      <div className="fw-stats" data-testid="bw-summary">
        {out ? (
          <>
            <Card label={t('tool.bw.tx')} value={bits(out['tx-total-average'])} testid="bw-tx" />
            <Card label={t('tool.bw.rx')} value={bits(out['rx-total-average'])} testid="bw-rx" />
            {out.retransmits !== undefined && <Card label={t('tool.bw.retr')} value={String(out.retransmits)} testid="bw-retr" />}
            {out['lost-packets'] !== undefined && <Card label={t('tool.bw.lost')} value={String(out['lost-packets'])} testid="bw-lost" />}
            <Card label={t('tool.bw.cpu')} value={out['local-cpu-load'] !== undefined ? `${out['local-cpu-load']} % / ${out['remote-cpu-load'] ?? '–'} %` : undefined} testid="bw-cpu" />
          </>
        ) : (
          <Card label={running ? t('tool.bw.now') : t('tool.bw.last')} value={last?.rate} testid="bw-now" />
        )}
      </div>
      {ivs.length > 0 && (
        <div className="fw-tool-table-wrap" tabIndex={0} role="region" aria-label={t('tool.bw.table')}>
          <table className="fw-tool-table" data-testid="bw-table">
            <thead>
              <tr>
                <th scope="col">{t('tool.col.seconds')}</th>
                <th scope="col">{t('tool.col.moved')}</th>
                <th scope="col">{t('tool.col.rate')}</th>
                <th scope="col">{t('tool.col.extra')}</th>
              </tr>
            </thead>
            <tbody>
              {ivs.slice(-MAX_ROWS).map((r, i) => (
                <tr key={i} data-testid="bw-row">
                  <td className="fw-num">{`${r.start.toFixed(2)}-${r.end.toFixed(2)}`}</td>
                  <td className="fw-num">{r.bytes}</td>
                  <td className="fw-num">{r.rate}</td>
                  <td>{[r.dir, r.retr !== undefined ? t('tool.bw.retr.n', { n: r.retr }) : '', r.lost ? t('tool.bw.lost.n', { n: r.lost }) : ''].filter(Boolean).join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

/** What the run said beside its rows: notes, warnings, and the command it ran, copyable. */
function Notes({ out, other }: { out: Record<string, unknown> | null; other: string[] }) {
  const list = (v: unknown) => (Array.isArray(v) ? v.map(String) : typeof v === 'string' && v ? [v] : []);
  const warn = list(out?.warnings);
  const msgs = [...new Set([...list(out?.messages), ...other])];
  return (
    <>
      {warn.length > 0 && <Alert type="warning" showIcon title={warn.join('\n')} data-testid="tool-warnings" />}
      {msgs.length > 0 && <Alert type="info" showIcon title={<Text value={msgs.join('\n')} untrusted />} data-testid="tool-messages" />}
      {typeof out?.command === 'string' && (
        <p className="fw-tool-command" data-testid="tool-command">
          <span className="fw-note">{t('tool.command')} </span>
          <Text value={out.command} mono />
        </p>
      )}
    </>
  );
}

/** The raw lines, as the tool printed them, at the end of the results: nothing is hidden, only folded. */
function RawLines({ lines, dropped }: { lines: string[]; dropped: number }) {
  if (!lines.length) return null;
  return (
    <details className="fw-tool-raw" data-testid="tool-raw">
      <summary>{t('tool.raw', { n: lines.length + dropped })}</summary>
      {dropped > 0 && <p className="fw-note">{t('tool.raw.dropped', { n: lines.length, dropped })}</p>}
      <pre className="fw-lines">
        <Text value={lines.join('\n')} untrusted />
      </pre>
    </details>
  );
}

/**
 * A known tool's run: its typed result, live from what came and final from the answer, in one results section
 * (A-4917): the totals, the table and the lines as they came. live is the run's reading of its stream; a result
 * drawn from lines alone (a test) reads them here.
 */
export function ToolResult({ path, lines, live, out, running, queries, dns }: { path: string; lines?: string[]; live?: Live; out: Record<string, unknown> | null; running: boolean; queries?: number; dns?: boolean }): ReactNode {
  const l = live ?? liveOf(path, lines ?? []);
  const kept = keptLines(l);
  const state = running ? 'running' : out ? 'done' : 'idle';
  if (path === '/tool/ping') {
    const fin = out ? pingAnswer(out) : null;
    const finRows = fin?.rows.length ? fin.rows : null;
    const rows = finRows ?? l.rows;
    const all = finRows ? finRows.length : l.rows.length + l.rowsDropped;
    const sum = fin && fin.sum.sent !== undefined ? fin.sum : pingTotals(l);
    return (
      <div className="fw-tool-result" data-testid="tool-result" data-tool="ping" data-state={state}>
        <PingSummaryCards sum={sum} />
        {rows.length > 0 ? <PingTable rows={rows} all={all} dns={!!dns} /> : running ? <p className="fw-note">{t('tool.waiting')}</p> : null}
        <Notes out={out} other={fin ? [] : l.other} />
        <RawLines lines={kept} dropped={l.linesDropped} />
      </div>
    );
  }
  if (path === '/tool/traceroute') {
    const fin = out && Array.isArray(out.lines) ? traceAnswer(out).map((h) => withNames(h, l.names)) : [];
    const hops = fin.length ? fin : traceHops(l);
    return (
      <div className="fw-tool-result" data-testid="tool-result" data-tool="traceroute" data-state={state}>
        {out && typeof out.reached === 'boolean' && (
          <div className="fw-stats">
            <Card label={t('tool.trace.reached')} value={out.reached ? t('tool.yes') : t('tool.no')} tone={out.reached ? 'ok' : 'warn'} testid="trace-reached" />
            <Card label={t('tool.trace.hops')} value={hops.length} testid="trace-hops" />
          </div>
        )}
        {hops.length > 0 ? <TraceTable hops={hops} queries={queries ?? 3} dns={!!dns} looking={running} /> : running ? <p className="fw-note">{t('tool.waiting')}</p> : null}
        <Notes out={out} other={[]} />
        <RawLines lines={kept} dropped={l.linesDropped} />
      </div>
    );
  }
  return (
    <div className="fw-tool-result" data-testid="tool-result" data-tool="bandwidth" data-state={state}>
      <Bandwidth lines={kept} out={out} running={running} />
      <Notes out={out} other={[]} />
      <RawLines lines={kept} dropped={l.linesDropped} />
    </div>
  );
}

/** Whether a status value was given: not missing, not empty. */
export function hasValue(v: unknown): boolean {
  return v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && v.length === 0);
}

/**
 * A tool's Status tab (A-4855): its last run, readable. Ping's totals are cards; every other value the run gave is a
 * row, and a value it did not give (an error that did not happen, a path MTU with no discover-mtu) is left out.
 */
export function ToolStatus({ path, st, status }: { path: string; st: Record<string, unknown> | null; status: StatusMeta[] }) {
  if (!st) return null;
  // Cards only for a run that gave its totals: none drawn as dashes for a run that never was.
  const cards = path === '/tool/ping' && hasValue(st.sent) ? ['sent', 'received', 'packet-loss', 'min-rtt', 'avg-rtt', 'max-rtt'] : [];
  const rest = status.filter((s) => !cards.includes(s.name) && hasValue(st[s.name]));
  const str = (v: unknown) => (hasValue(v) ? String(v) : undefined);
  return (
    <div className="fw-tool-status" data-testid="tool-status-tab">
      {cards.length > 0 && <PingSummaryCards sum={{ sent: hasValue(st.sent) ? Number(st.sent) : undefined, received: hasValue(st.received) ? Number(st.received) : undefined, loss: str(st['packet-loss']), min: str(st['min-rtt']), avg: str(st['avg-rtt']), max: str(st['max-rtt']) }} />}
      <StatusView status={rest} values={st} />
    </div>
  );
}

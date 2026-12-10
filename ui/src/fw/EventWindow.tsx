import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Alert, App, Button, Space, Tabs, Tooltip } from 'antd';
import { CopyOutlined, DownOutlined, RightOutlined, UpOutlined } from '@ant-design/icons';
import { ApiError, get, post } from '../api/client';
import { useSchema } from '../api/stores';
import { withPort } from '../ip/ip';
import { localTime } from '../schema/status';
import { t, type Key } from '../i18n';
import { Text } from '../text/Text';
import { wm } from '../wm/store';
import { ActionPanel } from '../windows/Actions';
import { useSeen } from '../windows/live';
import { openAddress } from '../windows/open';
import { openSimulator } from '../special/open-a';
import { evaluateBody, simPacket } from '../special/sim/packet';
import { Spark } from '../windows/Traffic';
import { captureFlow } from '../special/hooks';
import { ActionTag, AddrText, PairChips, ZoneChip } from './bits';
import { flagWords, statusType } from './columns';
import { RuleButtons, RuleLink, useRuleNav } from './RuleNav';
import { findRule, type RuleHit } from '../special/rules/locate';
import { actionWord, asText, commitAt, headline, headlineRest, ipv4OnlyNatRows, neighbour, revive, ruleFrom, subline, type NatRow } from './details';
import { fromConn, fromHistory, fromLog, withService, type FwEvent } from './model';
import { formatStatus } from '../schema/status';
import { loadServices, useGeo, wantGeo, zoneByName } from './stores';

// Event details: everything about one event, the same window for a log line, a tracked connection and a connection
// log record, opposite ends of one connection's life (06-webui.md, Event details). Its actions fill a change in for
// review and never commit anything.

interface Arg {
  source: string;
  raw: Record<string, unknown>;
  /** The window it was opened from, whose list ▲ and ▼ step through. */
  list?: number;
  /** For a collapsed run of repeats: the keys of the events it stands for. */
  related?: string[];
}

function readArg(arg?: string): Arg | null {
  try {
    const a = arg ? (JSON.parse(arg) as Arg) : null;
    return a && typeof a === 'object' && a.raw ? a : null;
  } catch {
    return null;
  }
}

/** A labelled row of a section; a row with no value is left out, and a section with none collapses. */
type Item = [Key, ReactNode | undefined | null | false];
function Section({ title, items, testid }: { title: Key; items: Item[]; testid: string }) {
  const kept = items.filter(([, v]) => v !== undefined && v !== null && v !== false && v !== '');
  if (!kept.length) return null;
  return (
    <section className="fw-ev-section fw-card" data-testid={testid}>
      <h4>{t(title)}</h4>
      <dl className="fw-dl">
        {kept.map(([k, v]) => (
          <div key={k} className="fw-dl-row">
            <dt>{t(k)}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

const typed = (path: string, name: string, v: unknown) => (v === undefined ? undefined : formatStatus(statusType(path, name), v)?.text);

/** Which aliases an address is in, from the box's own alias lookup. */
function useAliasesOf(addr: string, on: boolean) {
  const [out, setOut] = useState<{ aliases?: string[]; err?: string }>({});
  const { byPath } = useSchema();
  useEffect(() => {
    if (!on || !addr || !byPath.get('/firewall/alias-list')?.actions?.some((a) => a.name === 'lookup')) return;
    let stop = false;
    post<{ aliases?: { alias: string }[] }>('/rest/firewall/alias-list/action/lookup', { address: addr }, { background: true })
      .then((r) => !stop && setOut({ aliases: (r.aliases ?? []).map((a) => a.alias) }))
      .catch((e) => !stop && setOut({ err: e instanceof Error ? e.message : String(e) }));
    return () => {
      stop = true;
    };
  }, [addr, on, byPath]);
  return out;
}

/** The box's NAT rows, read when an IPv6 connection went through untranslated, to say whether an IPv4-only row is why. */
function useNatRows(on: boolean): NatRow[] {
  const [rows, setRows] = useState<NatRow[]>([]);
  const { byPath } = useSchema();
  useEffect(() => {
    if (!on || !byPath.has('/firewall/nat')) return;
    let stop = false;
    get<{ rows: NatRow[] }>('/rest/firewall/nat', { background: true })
      .then((r) => !stop && setRows(r.rows ?? []))
      .catch(() => undefined);
    return () => {
      stop = true;
    };
  }, [on, byPath]);
  return rows;
}

function DetailsTab({ e }: { e: FwEvent }) {
  const nav = useRuleNav();
  const geo = useGeo();
  const v4only = ipv4OnlyNatRows(e, useNatRows(e.nat === 'none' && e.src.includes(':')));
  useEffect(() => wantGeo([e.src, e.dst, e.xsrc ?? '', e.xdst ?? '']), [e]);
  const sa = useAliasesOf(e.src, true);
  const da = useAliasesOf(e.dst, true);
  const g = (a: string) => geo.map.get(a) ?? undefined;
  const addr = (a: string, country?: string) =>
    a ? (
      <span className="fw-link" role="button" tabIndex={0} onDoubleClick={() => openAddress(a)} onKeyDown={(k) => k.key === 'Enter' && openAddress(a)} title={t('fw.ev.open-address')}>
        <AddrText addr={a} country={country ?? g(a)?.country} countryName={g(a)?.countryName} />
      </span>
    ) : undefined;
  const zone = (z: string) => (z ? <ZoneChip name={z} /> : undefined);
  const net = (a: string, as?: string) => {
    const x = g(a);
    const n = as ?? (x?.as ? `AS${x.as}` : undefined);
    return n ? `${n}${x?.org ? ` ${x.org}` : ''}` : undefined;
  };
  const aliases = (x: { aliases?: string[]; err?: string }) => (x.aliases ? (x.aliases.length ? x.aliases.join(', ') : t('fw.none')) : x.err ? t('fw.ev.aliases-failed') : undefined);
  const fromDB = [e.src, e.dst].some((a) => g(a)?.country || g(a)?.as) || !!(e.srcCountry || e.dstCountry || e.srcAS || e.dstAS);
  const port = (p: number | undefined, svc?: string) => (p === undefined ? undefined : `${p}${svc ? ` (${svc}${e.proto ? `, ${e.proto.toUpperCase()}` : ''})` : ''}`);
  return (
    <div className="fw-evd-grid" data-testid="ev-details">
      <Section
        title="fw.ev.source"
        testid="ev-source"
        items={[
          ['fw.ev.address', addr(e.src, e.srcCountry)],
          ['fw.ev.port', port(e.sport)],
          ['fw.ev.host', e.srcHost],
          ['fw.ev.zone', zone(e.from)],
          ['fw.ev.interface', e.inIf],
          ['fw.ev.network', net(e.src, e.srcAS)],
          ['fw.ev.aliases', aliases(sa)],
        ]}
      />
      <Section
        title="fw.ev.destination"
        testid="ev-destination"
        items={[
          ['fw.ev.address', addr(e.dst, e.dstCountry)],
          ['fw.ev.port', port(e.dport, e.service)],
          ['fw.ev.host', e.dstHost],
          ['fw.ev.zone', zone(e.to)],
          ['fw.ev.interface', e.outIf],
          ['fw.ev.network', net(e.dst, e.dstAS)],
          ['fw.ev.aliases', aliases(da)],
        ]}
      />
      <Section
        title="fw.ev.decision"
        testid="ev-decision"
        items={[
          ['fw.ev.action', <ActionTag key="a" action={e.action} />],
          ['fw.ev.rule', e.rule ? <RuleLink key="r" rule={e.rule} from={e.from} to={e.to} nav={nav} testid="ev-rule-link" /> : t('fw.rule.unknown')],
          ['fw.ev.pair', e.from || e.to ? <PairChips from={e.from} to={e.to} /> : undefined],
          ['fw.ev.commit', e.commit !== undefined ? `#${e.commit}` : undefined],
          ['fw.ev.kind', e.source === 'history' && e.kind && e.kind !== 'end' ? t(`fw.ev.kind.${e.kind}` as Key) : undefined],
          ['fw.ev.state', e.state === 'open' ? t('fw.ev.state.open') : e.state === 'ended' ? t('fw.ev.state.ended') : undefined],
          ['fw.ev.event', e.source === 'history' ? undefined : e.event],
        ]}
      />
      <Section
        title="fw.ev.nat"
        testid="ev-nat"
        items={[
          ['fw.ev.nat-kind', e.nat ?? (e.source === 'log' ? t('fw.ev.nat-not-recorded') : undefined)],
          ['fw.ev.snat', e.srcNatRule],
          ['fw.ev.dnat', e.dstNatRule],
          ['fw.ev.xsrc', e.xsrc ? <Text value={withPort(e.xsrc, e.xsport)} mono /> : undefined],
          ['fw.ev.xdst', e.xdst ? <Text value={withPort(e.xdst, e.xdport)} mono /> : undefined],
          ['fw.ev.nat-v4only', v4only.length ? <span data-testid="ev-nat-v4only">{t('fw.ev.nat-v4only.text', { rows: v4only.join(', ') })}</span> : undefined],
        ]}
      />
      <Section
        title="fw.ev.packet"
        testid="ev-packet"
        items={[
          ['fw.ev.protocol', e.proto ? `${e.proto.toUpperCase()}${e.tcpFlags ? `, ${e.tcpFlags}` : ''}` : undefined],
          ['fw.ev.length', e.len !== undefined ? `${e.len}${e.ttl !== undefined ? `, TTL ${e.ttl}` : ''}` : undefined],
          ['fw.ev.icmp', e.icmpType ? `${e.icmpType}${e.icmpCode ? `/${e.icmpCode}` : ''}` : undefined],
          ['fw.ev.flags', e.flags ? `${e.flags} (${flagWords(e.flags)})` : undefined],
          ['fw.ev.count', e.count !== undefined && e.count > 1 ? String(e.count) : undefined],
        ]}
      />
      {/* What the kernel's packet log wrote, in the details only (A-4721): the prefix, the line, and for a History row
          whose rule or pair also logged it, that it did. */}
      <Section
        title="fw.ev.kernel-log"
        testid="ev-kernel-log"
        items={[
          ['fw.ev.logged', e.source === 'history' && e.kind !== 'packet' && e.logged ? <span data-testid="ev-logged">{e.logLines && e.logLines > 1 ? t('fw.ev.logged.yes', { n: e.logLines }) : t('fw.ev.logged.one')}</span> : undefined],
          ['fw.ev.log-prefix', e.logPrefix ? <Text value={e.logPrefix} mono /> : undefined],
          ['fw.ev.log-text', e.logText ? <Text value={e.logText} mono /> : undefined],
          ['fw.ev.log-severity', e.logText ? e.severity : undefined],
        ]}
      />
      {fromDB && geo.attribution && (
        <p className="fw-attribution" data-testid="ev-attribution">
          <Text value={geo.attribution} />
        </p>
      )}
    </div>
  );
}

interface SimAnswer {
  route?: string;
  gateway?: string;
  'from-zone'?: string;
  'to-zone'?: string;
  pair?: string;
  'rows-checked'?: string[];
  rule?: string;
  verdict?: string;
  'dst-nat-rule'?: string;
  'translated-dst'?: string;
  'src-nat-rule'?: string;
  'translated-src'?: string;
  note?: string;
  'may-match'?: string[];
  path?: string[];
}

interface WhyResult {
  sim?: SimAnswer;
  err?: string;
  then?: { rev: number; time: string } | null;
  now?: { rev: number; time: string } | null;
  gone?: boolean;
}

/**
 * Why: the simulator's walk through the rules for this event's packet, in order, to the row that decided it. The
 * simulator works on the running configuration; the commit in force at the time is found in the history, and when
 * it is not the one running the answer says so, as it is then what the rules now would do (A-4285).
 */
function WhyTab({ e, on }: { e: FwEvent; on: boolean }) {
  const { byPath } = useSchema();
  const nav = useRuleNav();
  const [res, setRes] = useState<WhyResult | null>(null);
  // Whether the rule that decided it is still in the rules: one renamed or deleted since cannot be shown.
  const [now, setNow] = useState<RuleHit | null>(null);
  const decided = res?.sim?.rule || e.rule;
  useEffect(() => {
    setNow(null);
    if (!decided || !res) return;
    let stop = false;
    void findRule(decided).then((h) => !stop && setNow(h));
    return () => {
      stop = true;
    };
  }, [decided, res]);
  const can = !!byPath.get('/firewall/simulate')?.actions?.some((a) => a.name === 'evaluate');
  useEffect(() => {
    if (!on || !can || res) return;
    void (async () => {
      const out: WhyResult = {};
      try {
        const h = await get<{ commits?: { rev: number; time: string; status: string }[]; more?: boolean }>('/rest/history?limit=200', { background: true });
        const list = h.commits ?? [];
        out.now = commitAt(list, Date.now());
        out.then = e.time !== undefined ? commitAt(list, e.time) : null;
        // The commit the record names, where it names one, is what the time is checked against.
        if (e.commit !== undefined && out.now && e.commit !== out.now.rev) out.then = list.find((x) => x.rev === e.commit) ?? null;
        out.gone = e.time !== undefined && !out.then && !!h.more;
      } catch {
        /* the history is not readable here: said below */
      }
      try {
        out.sim = await post<SimAnswer>('/rest/firewall/simulate/action/evaluate', evaluateBody(e));
      } catch (err) {
        out.err = err instanceof ApiError ? err.message : String(err);
      }
      setRes(out);
    })();
  }, [on, can, e, res]);
  if (!can) return <Alert type="info" showIcon title={t('fw.why.none')} />;
  if (!res) return <div className="fw-empty">{t('list.loading')}</div>;
  const same = res.then && res.now && res.then.rev === res.now.rev;
  const verdict = res.sim?.verdict ? (res.sim.verdict.startsWith('acc') ? 'accept' : res.sim.verdict.startsWith('rej') ? 'reject' : res.sim.verdict.startsWith('drop') || res.sim.verdict.startsWith('deny') ? 'drop' : res.sim.verdict) : '';
  return (
    <div className="fw-why" data-testid="ev-why" data-verdict={verdict} data-same-commit={same ? '1' : '0'}>
      {same ? (
        <Alert type="success" showIcon title={t('fw.why.same-commit', { rev: res.now!.rev })} data-testid="why-commit" />
      ) : res.then && res.now ? (
        <Alert type="warning" showIcon title={t('fw.why.other-commit', { then: res.then.rev, now: res.now.rev })} data-testid="why-commit" />
      ) : res.gone ? (
        <Alert type="warning" showIcon title={t('fw.why.gone')} data-testid="why-commit" />
      ) : (
        <Alert type="info" showIcon title={t('fw.why.unknown-commit')} data-testid="why-commit" />
      )}
      {res.err && <Alert type="error" showIcon title={res.err} />}
      {res.sim && (
        <section className="fw-card" data-testid="why-checked">
          <header className="fw-card-head">
            <h3>{t('fw.why.checked')}</h3>
            <Button size="small" onClick={() => openSimulator(simPacket(e))} data-testid="why-simulator">
              {t('sim.open')}
            </Button>
          </header>
          <ol className="fw-why-rows" data-testid="why-rows">
            {(res.sim['rows-checked'] ?? []).map((r, i) => (
              <li key={i}>
                <Text value={r} mono />
              </li>
            ))}
          </ol>
        </section>
      )}
      {!res.sim && (
        <Button size="small" onClick={() => openSimulator(simPacket(e))} data-testid="why-simulator">
          {t('sim.open')}
        </Button>
      )}
      {res.sim && (
        <>
          <section className="fw-card" data-testid="why-verdict">
          <header className="fw-card-head">
            <h3>{t('fw.why.verdict')}</h3>
          </header>
          <div className="fw-card-body">
          <dl className="fw-dl">
            <div className="fw-dl-row">
              <dt>{t('fw.why.decided')}</dt>
              <dd>
                <ActionTag action={verdict} /> <RuleLink rule={res.sim.rule ?? ''} from={res.sim['from-zone'] || e.from} to={res.sim['to-zone'] || e.to} nav={nav} testid="why-rule-link" />
                {now?.kind === 'gone' && (
                  <span className="fw-note" data-testid="why-rule-gone" title={t('rule.gone', { rule: res.sim.rule ?? '' })}>
                    {' '}
                    ({t('rule.gone.short')})
                  </span>
                )}
              </dd>
            </div>
            {now && now.kind !== 'gone' && res.sim.rule && nav.can && (
              <div className="fw-dl-row">
                <dt />
                <dd>
                  <RuleButtons rule={res.sim.rule} from={res.sim['from-zone'] || e.from} to={res.sim['to-zone'] || e.to} nav={nav} testid="why-rule" />
                </dd>
              </div>
            )}
            {now?.kind === 'gone' && (
              <div className="fw-dl-row">
                <dt />
                <dd>
                  <Alert type="warning" showIcon title={t('rule.gone', { rule: res.sim.rule ?? '' })} data-testid="why-rule-gone-note" />
                </dd>
              </div>
            )}
            {e.action && verdict && (
              <div className="fw-dl-row" data-testid="why-match" data-agrees={verdict === e.action ? '1' : '0'}>
                <dt>{t('fw.why.event')}</dt>
                <dd>{verdict === e.action ? t('fw.why.agrees') : t('fw.why.differs', { was: e.action, now: verdict })}</dd>
              </div>
            )}
            {res.sim.pair && (
              <div className="fw-dl-row">
                <dt>{t('fw.ev.pair')}</dt>
                <dd>
                  <PairChips from={res.sim['from-zone'] ?? ''} to={res.sim['to-zone'] ?? ''} />
                </dd>
              </div>
            )}
            {(res.sim.route || res.sim.gateway) && (
              <div className="fw-dl-row">
                <dt>{t('fw.why.route')}</dt>
                <dd>
                  <Text value={[res.sim.route, res.sim.gateway].filter(Boolean).join(', ')} mono />
                </dd>
              </div>
            )}
            {(res.sim['src-nat-rule'] || res.sim['dst-nat-rule']) && (
              <div className="fw-dl-row">
                <dt>{t('fw.ev.nat')}</dt>
                <dd>
                  <Text value={[res.sim['dst-nat-rule'] && `${res.sim['dst-nat-rule']} → ${res.sim['translated-dst']}`, res.sim['src-nat-rule'] && `${res.sim['src-nat-rule']} → ${res.sim['translated-src']}`].filter(Boolean).join('; ')} mono />
                </dd>
              </div>
            )}
          </dl>
          </div>
          </section>
          {res.sim['may-match']?.length ? <Alert type="info" showIcon title={t('fw.why.may-match')} description={res.sim['may-match'].join('\n')} /> : null}
          {res.sim.note && <p className="fw-note">{res.sim.note}</p>}
        </>
      )}
    </div>
  );
}

/** The live connection behind an event, polled while seen; or what the history has of one that ended. */
function ConnectionTab({ e, on, onKill }: { e: FwEvent; on: boolean; onKill: (c: FwEvent) => void }) {
  const [live, setLive] = useState<FwEvent | null | undefined>(undefined);
  const [records, setRecords] = useState<FwEvent[] | null>(null);
  const [err, setErr] = useState('');
  const samples = useRef<{ at: number; values: Record<string, unknown> }[]>([]);
  const { byPath } = useSchema();
  useEffect(() => {
    if (!on || !byPath.has('/firewall/connection')) return;
    let stop = false;
    const tick = async () => {
      try {
        let row: Record<string, unknown> | null = null;
        if (e.source === 'conn' && e.connectionId) {
          row = await get<Record<string, unknown>>(`/rest/firewall/connection/${encodeURIComponent(e.connectionId)}`, { background: true, accept: [404] }).then((r) => (r && typeof r === 'object' && 'connection-id' in r ? r : null));
        } else if (e.src && e.dst) {
          const q = new URLSearchParams({ 'src-address': e.src, 'dst-address': e.dst, limit: '5' });
          if (e.sport !== undefined) q.set('src-port', String(e.sport));
          if (e.dport !== undefined) q.set('dst-port', String(e.dport));
          const out = await get<{ rows?: Record<string, unknown>[] }>(`/rest/firewall/connection?${q}`, { background: true });
          row = out.rows?.[0] ?? null;
        }
        if (stop) return;
        const c = row ? fromConn(row) : null;
        setLive(c);
        if (c) samples.current = [...samples.current.slice(-119), { at: Date.now(), values: { 'orig-rate': c.origRate, 'repl-rate': c.replRate } }];
        setErr('');
      } catch (x) {
        if (!stop) setErr(x instanceof Error ? x.message : String(x));
      }
    };
    void tick();
    const id = setInterval(() => void tick(), 1000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [on, e, byPath]);
  useEffect(() => {
    if (!on || !byPath.has('/firewall/connection-log') || !e.src) return;
    const q = new URLSearchParams({ src: e.sport !== undefined ? withPort(e.src, e.sport) : e.src, limit: '50', sort: '-sequence' });
    if (e.dst) q.set('dst', e.dport !== undefined ? withPort(e.dst, e.dport) : e.dst);
    void get<{ rows?: Record<string, unknown>[] }>(`/rest/firewall/connection-log?${q}`, { background: true })
      .then((o) => setRecords((o.rows ?? []).map(fromHistory)))
      .catch(() => setRecords([]));
  }, [on, e, byPath]);
  const C = '/firewall/connection';
  const start = records?.find((r) => r.event === 'connection-start');
  const end = records?.find((r) => r.event === 'connection-end');
  return (
    <div className="fw-ev-conn" data-testid="ev-connection" data-live={live ? '1' : live === null ? '0' : ''}>
      {err && <Alert type="warning" showIcon title={err} />}
      {live ? (
        <>
          <Section
            title="fw.ev.conn.live"
            testid="ev-conn-live"
            items={[
              ['fw.ev.flags', live.flags ? `${live.flags} (${flagWords(live.flags)})` : undefined],
              ['fw.ev.tcp-state', live.tcpState],
              ['fw.ev.age', typed(C, 'age', live.age)],
              ['fw.ev.timeout', typed(C, 'timeout', live.timeout)],
              ['fw.ev.orig', live.origBytes !== undefined ? `${typed(C, 'orig-bytes', live.origBytes)}, ${typed(C, 'orig-packets', live.origPackets)}` : t('fw.ev.no-acct')],
              ['fw.ev.repl', live.replBytes !== undefined ? `${typed(C, 'repl-bytes', live.replBytes)}, ${typed(C, 'repl-packets', live.replPackets)}` : undefined],
              ['fw.ev.rate', live.origRate !== undefined ? `${typed(C, 'orig-rate', live.origRate)} / ${typed(C, 'repl-rate', live.replRate)}` : undefined],
              ['fw.ev.mark', live.mark],
              ['fw.ev.offload', live.offload ? t('fw.ev.offloaded') : undefined],
              ['fw.ev.conn-id', live.connectionId],
            ]}
          />
          {samples.current.length > 1 && <Spark points={samples.current.map((s) => Number(s.values['repl-rate'] ?? 0) + Number(s.values['orig-rate'] ?? 0))} unit="bit/s" />}
          <Button size="small" danger onClick={() => onKill(live)} data-testid="ev-kill">
            {t('fw.ev.kill')}
          </Button>
        </>
      ) : live === null ? (
        <p className="fw-note" data-testid="ev-conn-gone">{t('fw.ev.conn.gone')}</p>
      ) : null}
      {records && (
        <Section
          title="fw.ev.conn.history"
          testid="ev-conn-history"
          items={[
            ['fw.ev.started', start?.time !== undefined ? localTime(new Date(start.time).toISOString()) : undefined],
            ['fw.ev.ended', end?.ended ? localTime(end.ended) : undefined],
            ['fw.ev.duration', end ? typed('/firewall/connection-log', 'duration', end.duration) : undefined],
            ['fw.ev.totals', end && end.bytes !== undefined ? `${typed('/firewall/connection-log', 'orig-bytes', end.bytes)}, ${end.packets ?? ''} packets` : undefined],
            ['fw.ev.end-none', !end && start ? t('fw.ev.end-none.help') : undefined],
          ]}
        />
      )}
    </div>
  );
}

/** Other events of the same connection or the same source around that time, and the run a collapsed row stood for. */
function RelatedTab({ e, on, related, list }: { e: FwEvent; on: boolean; related?: string[]; list?: number }) {
  const [rows, setRows] = useState<FwEvent[] | null>(null);
  const { byPath } = useSchema();
  const nav = useRuleNav();
  useEffect(() => {
    if (!on || rows) return;
    void (async () => {
      const idx = await loadServices();
      const out: FwEvent[] = [];
      const at = e.time ?? Date.now();
      const around = { since: new Date(at - 5 * 60_000).toISOString(), until: new Date(at + 5 * 60_000).toISOString() };
      if (byPath.has('/log') && e.src) {
        const q = new URLSearchParams({ topic: 'firewall', ...around, limit: '200' });
        const o = await get<{ rows?: Record<string, unknown>[] }>(`/rest/log?${q}`, { background: true }).catch(() => ({ rows: [] }));
        out.push(...(o.rows ?? []).map((r) => withService(fromLog(r), idx)).filter((x) => x.src === e.src));
      }
      if (byPath.has('/firewall/connection-log') && e.src) {
        const q = new URLSearchParams({ src: e.src, limit: '200', sort: '-sequence' });
        const o = await get<{ rows?: Record<string, unknown>[] }>(`/rest/firewall/connection-log?${q}`, { background: true }).catch(() => ({ rows: [] }));
        out.push(...(o.rows ?? []).map((r) => withService(fromHistory(r), idx)).filter((x) => x.time === undefined || Math.abs(x.time - at) <= 5 * 60_000 || (e.connectionId && x.connectionId === e.connectionId)));
      }
      setRows(out.filter((x) => !(x.source === e.source && x.key === e.key)).sort((a, b) => (b.time ?? 0) - (a.time ?? 0)));
    })();
  }, [on, e, rows, byPath]);
  const open = (x: FwEvent) => wm.open({ kind: 'event', path: '/firewall/event', arg: JSON.stringify({ source: x.source, raw: x.raw, list }) });
  return (
    <div className="fw-related" data-testid="ev-related">
      {related && related.length > 1 && <p className="fw-note">{t('fw.ev.related.repeats', { n: related.length })}</p>}
      {!rows ? (
        <div className="fw-empty">{t('list.loading')}</div>
      ) : rows.length === 0 ? (
        <div className="fw-empty">{t('fw.ev.related.none')}</div>
      ) : (
        <>
          <p className="fw-note">{t('fw.ev.related.help')}</p>
          {/* Each row is a button: it opens that event in its own window, by click, Enter or Space (A-4484). */}
          <ul className="fw-rel-list" aria-label={t('fw.ev.tab.related')}>
            {rows.slice(0, 200).map((x) => (
              <li key={`${x.source}:${x.key}`} className="fw-rel-item">
                <button type="button" className={`fw-rel-row${x.connectionId && x.connectionId === e.connectionId ? ' fw-same-conn' : ''}`} onClick={() => open(x)} data-testid="ev-related-row" title={t('fw.ev.related.open', { what: headline(x) })}>
                  <span className="fw-mono">{x.time !== undefined ? localTime(new Date(x.time).toISOString()) : ''}</span>
                  <span className="fw-rel-src">{t(x.source === 'log' ? 'fw.tab.log' : x.source === 'conn' ? 'fw.tab.conn' : 'fw.tab.history')}</span>
                  <ActionTag action={x.action} />
                  <span className="fw-rel-what">
                    <Text value={x.event ?? x.rule} />
                  </span>
                  <span className="fw-rel-dst">
                    <Text value={withPort(x.dst, x.dport)} mono />
                  </span>
                  <RightOutlined className="fw-rel-go" aria-hidden="true" />
                </button>
                {x.rule && nav.can && (
                  <Button type="link" size="small" className="fw-rel-rule" onClick={() => void nav.show(x.rule, x.from, x.to)} title={t('rule.show.help')} data-testid="ev-related-rule">
                    {t('rule.show')}
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

export function EventWindow({ winId, arg }: { winId: number; arg?: string }) {
  const { message } = App.useApp();
  const { byPath } = useSchema();
  const seen = useSeen(winId);
  const a = useMemo(() => readArg(arg), [arg]);
  const [svc, setSvc] = useState<Map<string, string> | null>(null);
  useEffect(() => void loadServices().then(setSvc), []);
  const e = useMemo(() => {
    const x = a ? revive(a) : null;
    return x && svc ? withService(x, svc) : x;
  }, [a, svc]);
  const [tab, setTab] = useState('details');
  const [action, setAction] = useState<{ path: string; name: string; initial: Record<string, unknown> } | null>(null);
  const nav = useRuleNav();
  if (!a || !e) return <div className="fw-empty">{t('fw.ev.gone')}</div>;

  const step = (d: -1 | 1) => {
    const n = neighbour(a.list, e.key, e.source, d);
    if (n) wm.setArg(winId, JSON.stringify({ source: n.source, raw: n.raw, list: a.list }));
  };
  const prev = neighbour(a.list, e.key, e.source, -1);
  const next = neighbour(a.list, e.key, e.source, 1);
  const stepTitle = (n: FwEvent | null | undefined) => (n === undefined ? t('fw.ev.step.no-list') : n === null ? t('fw.ev.step.end') : headline(n));
  const fillRule = (kind: 'allow' | 'block') => wm.open({ kind: 'object', path: '/firewall/rule', arg: JSON.stringify(ruleFrom(e, kind, (n) => zoneByName(n)?.id)) });
  const killOne = (c: FwEvent) =>
    setAction({ path: '/firewall/connection', name: 'kill', initial: { protocol: c.proto, 'src-address': c.src, 'src-port': c.sport, 'dst-address': c.dst, 'dst-port': c.dport } });
  const captureObj = byPath.get('/tool/capture');
  const actionObj = action ? byPath.get(action.path) : undefined;
  const actionMeta = actionObj?.actions?.find((x) => x.name === action?.name);

  return (
    <div className="fw-event" data-testid="event-window" data-source={e.source} data-key={e.key}>
      <header className="fw-ev-head">
        <div className="fw-ev-headline" data-testid="ev-headline">
          <ActionTag action={e.action} badge={actionWord(e)} /> <Text value={headlineRest(e)} />
        </div>
        <div className="fw-note" data-testid="ev-subline">
          <Text value={subline(e)} />
        </div>
        <Space size={2} className="fw-ev-steps">
          <Tooltip title={stepTitle(prev)}>
            <Button size="small" icon={<UpOutlined />} aria-label={t('fw.ev.prev')} disabled={!prev} onClick={() => step(-1)} data-testid="ev-prev" />
          </Tooltip>
          <Tooltip title={stepTitle(next)}>
            <Button size="small" icon={<DownOutlined />} aria-label={t('fw.ev.next')} disabled={!next} onClick={() => step(1)} data-testid="ev-next" />
          </Tooltip>
          <Tooltip title={t('fw.ev.copy')}>
            <Button
              size="small"
              icon={<CopyOutlined />}
              aria-label={t('fw.ev.copy')}
              data-testid="ev-copy"
              onClick={() =>
                void navigator.clipboard
                  ?.writeText(asText(e))
                  .then(() => message.success(t('cli.copied')))
                  .catch(() => message.error(t('fw.ev.copy-failed')))
              }
            />
          </Tooltip>
        </Space>
      </header>
      <Tabs
        size="small"
        activeKey={tab}
        onChange={setTab}
        className="fw-object-tabs"
        items={[
          { key: 'details', label: t('fw.ev.tab.details'), children: <DetailsTab e={e} /> },
          { key: 'why', label: t('fw.ev.tab.why'), children: <WhyTab e={e} on={tab === 'why'} /> },
          { key: 'connection', label: t('fw.ev.tab.connection'), children: <ConnectionTab e={e} on={seen && tab === 'connection'} onKill={killOne} /> },
          { key: 'related', label: t('fw.ev.tab.related'), children: <RelatedTab e={e} on={tab === 'related'} related={a.related} list={a.list} /> },
        ]}
      />
      {action && actionObj && actionMeta && (
        // Kill this connection: its panel in this window, filled in for review, never a dialog (A-4854).
        <div className="fw-ev-action">
          <ActionPanel key={action.name} o={actionObj} a={actionMeta} initial={action.initial} winId={`ev-${winId}`} onClose={() => setAction(null)} />
        </div>
      )}
      <footer className="fw-object-foot" data-testid="ev-actions">
        <Space wrap size={4}>
          {e.rule && nav.can && (
            <RuleButtons rule={e.rule} from={e.from} to={e.to} nav={nav} testid="ev" />
          )}
          {byPath.has('/firewall/rule') && (
            <>
              <Button size="small" onClick={() => fillRule('allow')} data-testid="ev-allow">
                {t('fw.ev.allow')}
              </Button>
              <Button size="small" onClick={() => fillRule('block')} disabled={!e.src} data-testid="ev-block">
                {t('fw.ev.block')}
              </Button>
            </>
          )}
          {byPath.has('/firewall/alias-list/entry') && (
            <Button size="small" onClick={() => wm.open({ kind: 'object', path: '/firewall/alias-list/entry', arg: JSON.stringify({ address: e.src }) })} disabled={!e.src} data-testid="ev-add-alias">
              {t('fw.ev.add-alias')}
            </Button>
          )}
          {captureObj && (
            <Button size="small" onClick={() => captureFlow({ proto: e.proto, src: e.src, sport: e.sport, dst: e.dst, dport: e.dport, inIf: e.inIf })} data-testid="ev-capture">
              {t('fw.ev.capture')}
            </Button>
          )}
          {e.source === 'conn' && (
            <Button size="small" danger onClick={() => killOne(e)} data-testid="ev-kill-foot">
              {t('fw.ev.kill')}
            </Button>
          )}
        </Space>
        <span className="fw-note">{t('fw.ev.never-commits')}</span>
      </footer>
    </div>
  );
}

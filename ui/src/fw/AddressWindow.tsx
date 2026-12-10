import { useEffect, useState, type ReactNode } from 'react';
import { Alert, App, Button, Tooltip } from 'antd';
import { CopyOutlined } from '@ant-design/icons';
import { get, post } from '../api/client';
import { useSchema } from '../api/stores';
import { contains, localKind, parseAddr, parsePrefix } from '../ip/ip';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { wm } from '../wm/store';
import { openFirewall } from '../windows/open';
import { captureAddress } from '../special/hooks';
import { ActionTag, Flag, PairChips, ZoneChip } from './bits';
import { RuleLink, useRuleNav } from './RuleNav';
import { statusType } from './columns';
import { formatStatus } from '../schema/status';
import { useZones } from './stores';

// An address's details (06-webui.md, IP addresses): its country and network from the box's own database, the
// aliases it is in and the rules that use them, its connections now and in the history, and for a private address
// its zone, interface and lease. Everything comes from this box; the one query that leaves it is reverse DNS,
// through the box's resolver, and only when this window opens.

interface Lookup {
  country?: string;
  'country-name'?: string;
  'country-network'?: string;
  'as-number'?: number;
  organisation?: string;
  network?: string;
  aliases?: { alias: string; type: string; why: string }[];
  rules?: { rule: string; pairs?: string[]; action: string }[];
}

export function AddressWindow({ addr }: { winId: number; addr: string }) {
  const { byPath } = useSchema();
  const zones = useZones();
  const a = parseAddr(addr);
  const kind = a ? localKind(a) : 'bad';
  const [look, setLook] = useState<{ v?: Lookup; err?: string; nodb?: boolean }>({});
  const [ptr, setPtr] = useState<{ names?: string[]; err?: string } | null>(null);
  const [now, setNow] = useState<{ n?: number; rate?: number; err?: string }>({});
  const [hist, setHist] = useState<{ n?: number; more?: boolean; err?: string }>({});
  const [own, setOwn] = useState<{ iface?: string; prefix?: string; mine?: boolean } | null>(null);
  const [lease, setLease] = useState<Record<string, unknown> | null>(null);
  const [attribution, setAttribution] = useState('');
  const [nodbHidden, setNodbHidden] = useState(false);
  const { message } = App.useApp();
  const nav = useRuleNav();

  useEffect(() => {
    if (!a) return;
    // Aliases, rules, country and network: the alias lookup, which reads the local database too.
    if (byPath.get('/firewall/alias-list')?.actions?.some((x) => x.name === 'lookup'))
      void post<Lookup>('/rest/firewall/alias-list/action/lookup', { address: addr }).then((v) => setLook({ v }), (e) => setLook({ err: String(e?.message ?? e) }));
    if (byPath.has('/firewall/ip-database'))
      void get<{ status?: Record<string, unknown> }>('/rest/firewall/ip-database/status', { background: true })
        .then((s) => {
          const st = (s.status ?? s) as Record<string, unknown>;
          // The database's own state word: "country: ok, asn: ...", or off, or no-database.
          if (/country: (off|no-database)/.test(String(st.state ?? ''))) setLook((l) => ({ ...l, nodb: true }));
          if (typeof st.attribution === 'string') setAttribution(st.attribution);
        })
        .catch(() => undefined);
    // Reverse DNS, once, as this window opens: the box's resolver, never a list's worth.
    if (byPath.has('/tool/dns-lookup'))
      void post<{ answer?: string[] }>('/rest/tool/dns-lookup/action/run', { name: addr })
        .then((r) => setPtr({ names: (r.answer ?? []).map((l) => l.split(/\s+/).pop() ?? '').filter(Boolean) }))
        .catch((e) => setPtr({ err: String(e?.message ?? e) }));
    // Connections now, from and to it.
    if (byPath.has('/firewall/connection'))
      void (async () => {
        try {
          let n = 0;
          let rate = 0;
          for (const k of ['src-address', 'dst-address']) {
            const out = await get<{ rows?: Record<string, unknown>[]; total?: number }>(`/rest/firewall/connection?${k}=${encodeURIComponent(addr)}&limit=500`, { background: true });
            n += out.total ?? out.rows?.length ?? 0;
            for (const r of out.rows ?? []) rate += Number(r['orig-rate'] ?? 0) + Number(r['repl-rate'] ?? 0);
          }
          setNow({ n, rate });
        } catch (e) {
          setNow({ err: e instanceof Error ? e.message : String(e) });
        }
      })();
    // The history: the records of the last 7 days from or to it.
    if (byPath.has('/firewall/connection-log'))
      void (async () => {
        try {
          const since = Date.now() - 7 * 24 * 3_600_000;
          let n = 0;
          let more = false;
          for (const k of ['src', 'dst']) {
            const out = await get<{ rows?: Record<string, unknown>[]; more?: boolean }>(`/rest/firewall/connection-log?${k}=${encodeURIComponent(addr)}&sort=-sequence&limit=1000`, { background: true });
            n += (out.rows ?? []).filter((r) => r.event !== 'connection-end' && Date.parse(String(r.time)) >= since).length;
            more ||= !!out.more;
          }
          setHist({ n, more });
        } catch (e) {
          setHist({ err: e instanceof Error ? e.message : String(e) });
        }
      })();
    // A private address: which of the box's networks holds it, or whether it is the box's own; and a lease.
    if (kind !== '' && kind !== 'bad') {
      for (const p of ['/ip/address', '/ipv6/address'])
        if (byPath.has(p))
          void get<{ rows?: Record<string, unknown>[] }>(`/rest${p}`, { background: true })
            .then((o) => {
              for (const r of o.rows ?? []) {
                const pre = parsePrefix(String(r.address ?? ''));
                const exact = parseAddr(String(r.address ?? '').split('/')[0]);
                if (!pre) continue;
                if (exact && a && exact.v6 === a.v6 && exact.n === a.n) return setOwn({ iface: String(r.interface ?? ''), prefix: String(r.address), mine: true });
                if (a && contains(pre, a)) setOwn((x) => x ?? { iface: String(r.interface ?? ''), prefix: String(r.address) });
              }
            })
            .catch(() => undefined);
      const lp = a?.v6 ? '/ipv6/dhcp-server/active' : '/ip/dhcp-server/active';
      if (byPath.has(lp))
        void get<{ rows?: Record<string, unknown>[] }>(`/rest${lp}?address=${encodeURIComponent(addr)}`, { background: true })
          .then((o) => setLease(o.rows?.[0] ?? null))
          .catch(() => undefined);
    }
    // the address is the window's identity: one look when it opens
  }, [addr]);

  if (!a) return <Alert type="error" showIcon title={t('addr.bad', { addr })} />;
  const v = look.v;
  const actPath = (p: string) => byPath.get(p);
  // Ping and traceroute open the tool's own window with the address filled in, a window a run (A-4854).
  const run = (path: string, initial: Record<string, string>) => void wm.open({ kind: 'object', path, row: '', arg: JSON.stringify({ action: 'run', args: initial }) });
  const rate = now.rate !== undefined ? formatStatus(statusType('/firewall/connection', 'orig-rate'), now.rate)?.text : undefined;
  const zoneOfOwn = own ? zoneFor(own.iface, zones.byName) : undefined;
  const country = v?.country ? `${v['country-name'] ?? ''} (${v.country})` : '';
  const copy = () =>
    void navigator.clipboard
      ?.writeText(addr)
      .then(() => message.success(t('addr.copied', { addr })))
      .catch(() => message.error(t('fw.ev.copy-failed')));
  // Rows are plain facts in a card: a label and its value, beside each other, wrapping inside their column.
  const row = (label: string, value: ReactNode, testid?: string, key?: string) => (
    <div className="fw-dl-row" key={key ?? label}>
      <dt>{label}</dt>
      <dd data-testid={testid}>{value}</dd>
    </div>
  );
  const showLocation = kind === '';
  const hasLocal = !!own || !!lease;

  return (
    <div className="fw-address" data-testid="address-window" data-addr={addr} data-kind={kind || 'global'} data-family={a.v6 ? '6' : '4'}>
      <header className="fw-addr-id" data-testid="addr-identity">
        <div className="fw-addr-line">
          <Flag country={v?.country} name={v?.['country-name']} />
          <span className="fw-addr-big" data-testid="addr-big">
            <Text value={addr} mono />
          </span>
          <span className="fw-chip fw-addr-fam" data-testid="addr-family">
            {t(a.v6 ? 'addr.family.v6' : 'addr.family.v4')}
          </span>
          <Tooltip title={t('addr.copy')}>
            <Button size="small" icon={<CopyOutlined />} onClick={copy} aria-label={t('addr.copy')} data-testid="addr-copy" />
          </Tooltip>
        </div>
        {(kind !== '' || country) && (
          <div className="fw-note fw-addr-sub">
            {kind !== '' ? t(`addr.kind.${kind}` as never) : <Text value={country} />}
          </div>
        )}
      </header>
      <div className="fw-addr-toolbar" role="toolbar" aria-label={t('addr.toolbar')} data-testid="addr-toolbar">
        {byPath.has('/firewall/alias-list/entry') && (
          <Button size="small" onClick={() => wm.open({ kind: 'object', path: '/firewall/alias-list/entry', arg: JSON.stringify({ address: addr }) })} data-testid="addr-add-alias">
            {t('fw.ev.add-alias')}
          </Button>
        )}
        {actPath('/tool/ping') && (
          <Button size="small" onClick={() => run('/tool/ping', { address: addr })} data-testid="addr-ping">
            {t('addr.ping')}
          </Button>
        )}
        {actPath('/tool/traceroute') && (
          <Button size="small" onClick={() => run('/tool/traceroute', { address: addr })} data-testid="addr-traceroute">
            {t('addr.traceroute')}
          </Button>
        )}
        {actPath('/tool/capture') && (
          <Button size="small" onClick={() => captureAddress(addr)} data-testid="addr-capture">
            {t('fw.ev.capture')}
          </Button>
        )}
        <Button size="small" onClick={() => openFirewall({ tab: 'history', query: `src:${addr}` })} data-testid="addr-fw">
          {t('addr.firewall')}
        </Button>
      </div>
      <div className="fw-addr-body">
        {look.err && <Alert type="warning" showIcon title={look.err} />}
        <div className="fw-addr-cards" data-testid="address-facts">
          {(showLocation || hasLocal) && (
            <section className="fw-card" data-testid="addr-card-location">
              <header className="fw-card-head">
                <h3>{showLocation ? t('addr.card.location') : t('addr.card.local')}</h3>
              </header>
              <div className="fw-card-body">
                {showLocation && look.nodb && !nodbHidden && (
                  <Alert type="info" showIcon banner closable={{ closeIcon: true, 'aria-label': t('addr.dismiss') }} onClose={() => setNodbHidden(true)} className="fw-addr-nodb" title={t('addr.nodb.short')} data-testid="addr-nodb" />
                )}
                <dl className="fw-dl">
                  {showLocation && (
                    <>
                      {row(t('addr.country'), country ? <Text value={country} /> : look.nodb ? t('addr.no-db') : v ? t('addr.unknown') : '', 'addr-country')}
                      {row(t('addr.as'), v?.['as-number'] ? <Text value={`AS${v['as-number']}`} mono /> : v ? t('addr.unknown') : '', 'addr-network')}
                      {v?.organisation && row(t('addr.organisation'), <Text value={v.organisation} untrusted />, 'addr-org')}
                      {(v?.network || v?.['country-network']) && row(t('addr.prefix'), <Text value={v?.network ?? v?.['country-network'] ?? ''} mono />, 'addr-prefix')}
                    </>
                  )}
                  {own && row(own.mine ? t('addr.router') : t('addr.on-network'), <><Text value={`${own.iface} ${own.prefix ?? ''}`} mono /> {zoneOfOwn && <ZoneChip name={zoneOfOwn} />}</>, 'addr-own')}
                  {lease && row(t('addr.lease'), <Text value={[lease['host-name'], lease['mac-address'] ?? lease.duid, lease.status].filter(Boolean).join(', ')} untrusted />, 'addr-lease')}
                </dl>
                {/* The database's licence asks for its line wherever its data is shown (A-4296). */}
                {attribution && (v?.country || v?.['as-number']) && (
                  <p className="fw-attribution" data-testid="addr-attribution">
                    <Text value={attribution} />
                  </p>
                )}
              </div>
            </section>
          )}
          <section className="fw-card" data-testid="addr-card-names">
            <header className="fw-card-head">
              <h3>{t('addr.card.names')}</h3>
            </header>
            <div className="fw-card-body">
              <dl className="fw-dl">{row(t('addr.reverse'), ptr === null ? '' : ptr.names ? (ptr.names.length ? <Text value={ptr.names.join(', ')} untrusted /> : t('addr.no-reverse')) : t('addr.reverse-failed'), 'addr-reverse')}</dl>
            </div>
          </section>
          <section className="fw-card" data-testid="addr-card-firewall">
            <header className="fw-card-head">
              <h3>{t('addr.card.firewall')}</h3>
            </header>
            <div className="fw-card-body fw-addr-stack">
              <div>
                <h4 className="fw-addr-sub-h">{t('addr.aliases')}</h4>
                <div data-testid="addr-aliases" className="fw-addr-list">
                  {v?.aliases?.length
                    ? v.aliases.map((x) => (
                        <div key={x.alias} className="fw-addr-item" data-alias={x.alias}>
                          <span className="fw-chip fw-addr-alias">
                            <Text value={x.alias} mono />
                          </span>
                          <span className="fw-note">{x.type}</span>
                          <span className="fw-addr-why" title={t('addr.alias.why')}>
                            <Text value={x.why} />
                          </span>
                        </div>
                      ))
                    : v
                      ? <span className="fw-note">{t('addr.aliases.none')}</span>
                      : ''}
                </div>
              </div>
              <div>
                <h4 className="fw-addr-sub-h">{t('addr.rules')}</h4>
                <div data-testid="addr-rules" className="fw-addr-list">
                  {v?.rules?.length
                    ? v.rules.map((r) => {
                        const ps = (r.pairs ?? []).map(pairOf);
                        return (
                          <div key={r.rule} className="fw-addr-item" data-rule={r.rule}>
                            <ActionTag action={r.action} />
                            <RuleLink rule={r.rule} from={ps[0]?.from} to={ps[0]?.to} nav={nav} testid="addr-rule-link" />
                            <span className="fw-addr-pairs" aria-label={t('addr.rule.pairs')}>
                              {ps.map((p, i) => (
                                <PairChips key={i} from={p.from} to={p.to} />
                              ))}
                            </span>
                          </div>
                        );
                      })
                    : v
                      ? <span className="fw-note">{t('addr.rules.none')}</span>
                      : ''}
                </div>
              </div>
            </div>
          </section>
          <section className="fw-card" data-testid="addr-card-activity">
            <header className="fw-card-head">
              <h3>{t('addr.card.activity')}</h3>
            </header>
            <div className="fw-card-body">
              <dl className="fw-dl">
                {row(
                  t('addr.now'),
                  now.n !== undefined ? (
                    <>
                      {t('addr.now.text', { n: now.n, rate: rate ?? '' })}{' '}
                      {byPath.has('/firewall/connection') && (
                        <Button type="link" size="small" className="fw-addr-go" onClick={() => openFirewall({ tab: 'conn', query: addr })} title={t('addr.now.open')} data-testid="addr-now-open">
                          {t('addr.now.open.short')}
                        </Button>
                      )}
                    </>
                  ) : (
                    now.err ?? ''
                  ),
                  'addr-now',
                )}
                {row(
                  t('addr.history'),
                  hist.n !== undefined ? (
                    <>
                      {t(hist.more ? 'addr.history.more' : 'addr.history.text', { n: hist.n })}{' '}
                      <Button type="link" size="small" className="fw-addr-go" onClick={() => openFirewall({ tab: 'history', query: addr, range: 'last:7d' })} title={t('addr.history.open')} data-testid="addr-history-open">
                        {t('addr.history.open.short')}
                      </Button>
                    </>
                  ) : (
                    hist.err ?? ''
                  ),
                  'addr-history',
                )}
              </dl>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}

/** A pair as the alias lookup words it ("LAN -> PUBLIC"): its two zones. */
function pairOf(p: string): { from: string; to: string } {
  const [from, to] = p.split(' -> ');
  return { from: from ?? p, to: to ?? '' };
}

/** The zone an interface is in, from the zones' own interfaces (read with the zones). */
function zoneFor(iface: string | undefined, byName: Map<string, { name: string; interfaces?: string[] }>): string | undefined {
  if (!iface) return undefined;
  for (const z of byName.values()) if (z.interfaces?.includes(iface)) return z.name;
  return undefined;
}

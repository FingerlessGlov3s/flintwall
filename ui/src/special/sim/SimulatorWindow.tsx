import { useMemo, useState } from 'react';
import { Alert, Button, Input, Segmented, Select } from 'antd';
import { post } from '../../api/client';
import { useCandidate } from '../../api/stores';
import { t, type Key } from '../../i18n';
import { Text } from '../../text/Text';
import { ActionTag, PairChips } from '../../fw/bits';
import { RuleButtons, RuleLink, useRuleNav } from '../../fw/RuleNav';
import type { KindProps } from '../../wm/kinds';
import { wm } from '../../wm/store';
import { useHas } from '../rules/data';
import { openRules } from '../open-a';
import { answers, fromPacket, toArgs, verdictWord, type Answer, type Form } from './sim';

// The simulator (06-webui.md, Special windows; 04-firewall.md, Debug tools): fill in a packet and see the route it
// takes, its zones and pair, the rule that decides it and what NAT does, from /firewall/simulate evaluate, against
// the running configuration or this session's candidate. Nothing is sent. What the simulator can't know it lists as
// may-match, and the window shows that as it is.

const PROTOS = ['tcp', 'udp', 'icmp', 'sctp', 'gre', 'esp'];

function Result({ a }: { a: Answer }) {
  const v = verdictWord(a.verdict);
  const nav = useRuleNav();
  return (
    <div className="fw-sim-answer" data-testid="sim-answer" data-verdict={v} data-rule={a.rule ?? ''} data-pair={a.pair ?? ''}>
      {(a.proto || a.dport) && (
        <div className="fw-note">
          {a.proto} {a.dport ? `:${a.dport}` : ''} {a['icmp-type'] ?? ''}
        </div>
      )}
      <dl className="fw-dl">
        <div className="fw-dl-row">
          <dt>{t('sim.route')}</dt>
          <dd data-testid="sim-route">
            <Text value={[a.route, a.gateway].filter(Boolean).join(', ') || t('fw.none')} mono />
          </dd>
        </div>
        <div className="fw-dl-row">
          <dt>{t('sim.zones')}</dt>
          <dd data-testid="sim-zones">
            <PairChips from={a['from-zone'] ?? ''} to={a['to-zone'] ?? ''} />
            {a.tracking && <span className="fw-note"> {a.tracking}</span>}
          </dd>
        </div>
        <div className="fw-dl-row">
          <dt>{t('sim.pair')}</dt>
          <dd>
            {a.pair ? (
              <button type="button" className="fw-linkbtn" onClick={() => openRules(a.pair)} data-testid="sim-open-pair">
                <Text value={a.pair} mono />
              </button>
            ) : (
              t('fw.none')
            )}
          </dd>
        </div>
        <div className="fw-dl-row">
          <dt>{t('sim.rule')}</dt>
          <dd data-testid="sim-rule">
            <ActionTag action={v} /> <RuleLink rule={a.rule ?? ''} from={a['from-zone']} to={a['to-zone']} nav={nav} testid="sim-rule-link" />{' '}
            <RuleButtons rule={a.rule ?? ''} from={a['from-zone']} to={a['to-zone']} nav={nav} testid="sim-rule" />
          </dd>
        </div>
        <div className="fw-dl-row">
          <dt>{t('sim.dnat')}</dt>
          <dd data-testid="sim-dnat">{a['dst-nat-rule'] ? <Text value={`${a['dst-nat-rule']}: ${a['translated-dst'] ?? ''}`} mono /> : t('sim.no-nat')}</dd>
        </div>
        <div className="fw-dl-row">
          <dt>{t('sim.snat')}</dt>
          <dd data-testid="sim-snat">{a['src-nat-rule'] ? <Text value={`${a['src-nat-rule']}: ${a['translated-src'] ?? ''}`} mono /> : t('sim.no-nat')}</dd>
        </div>
      </dl>
      {a.note && <Alert type="info" showIcon title={<Text value={a.note} />} />}
      {(a['may-match'] ?? []).length > 0 && (
        <Alert type="warning" showIcon data-testid="sim-may-match" title={t('sim.may-match')} description={(a['may-match'] ?? []).map((m, i) => <div key={i}><Text value={m} /></div>)} />
      )}
      {(a['unresolved-hostnames'] ?? []).length > 0 && <Alert type="warning" showIcon title={t('sim.unresolved', { list: (a['unresolved-hostnames'] ?? []).join(', ') })} />}
      {(a['rows-checked'] ?? []).length > 0 && (
        <details open>
          <summary>{t('sim.checked', { n: (a['rows-checked'] ?? []).length })}</summary>
          <ol className="fw-why-rows" data-testid="sim-checked">
            {(a['rows-checked'] ?? []).map((r, i) => (
              <li key={i}>
                <Text value={r} />
              </li>
            ))}
          </ol>
        </details>
      )}
      {(a.path ?? []).length > 0 && (
        <details>
          <summary>{t('sim.path')}</summary>
          <ol className="fw-why-rows">
            {(a.path ?? []).map((r, i) => (
              <li key={i}>
                <Text value={r} mono />
              </li>
            ))}
          </ol>
        </details>
      )}
    </div>
  );
}

export function SimulatorWindow({ winId, arg }: KindProps) {
  const c = useCandidate();
  const has = useHas('/firewall/simulate', 'evaluate');
  const init = useMemo(() => {
    try {
      return fromPacket((JSON.parse(arg ?? '{}').packet as Record<string, string>) ?? {});
    } catch {
      return fromPacket({});
    }
    // only the first arg fills the form
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const [f, setF] = useState<Form>(init);
  const [out, setOut] = useState<{ list: Answer[]; service?: string; from: string } | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const put = (p: Partial<Form>) => setF((x) => ({ ...x, ...p }));

  const run = async () => {
    setErr('');
    const a = toArgs(f, c.id);
    if ('error' in a) {
      setErr(t(`sim.err.${a.error}` as Key));
      return;
    }
    setBusy(true);
    try {
      const r = await post<Answer & { answers?: Answer[]; service?: string }>('/rest/firewall/simulate/action/evaluate', a.args);
      setOut({ list: answers(r), service: r.service, from: f.origin === 'box' ? '' : f['in-interface'].trim() });
      // The packet is kept with the window, as a view keeps filters.
      wm.setArg(winId, JSON.stringify({ packet: f }));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
      setOut(null);
    } finally {
      setBusy(false);
    }
  };
  const field = (k: keyof Form, label: Key, ph = '', cls = '') => (
    <label className={`fw-sim-field ${cls}`}>
      <span>{t(label)}</span>
      <Input size="small" value={String(f[k])} placeholder={ph} onChange={(e) => put({ [k]: e.target.value } as Partial<Form>)} onPressEnter={() => void run()} data-testid={`sim-${k}`} />
    </label>
  );

  if (!has) return <div className="fw-empty">{t('rules.none-here')}</div>;
  return (
    <div className="fw-simwin" data-testid="simulator-window">
      <div className="fw-sim-form">
        {/* Source beside destination, each with its address and port, and its interface under it (A-5003). */}
        <div className="fw-sim-pair" data-testid="sim-pair">
          <fieldset className="fw-sim-side" data-side="src">
            <legend>{t('sim.src')}</legend>
            <div className="fw-sim-row">
              {field('src', 'sim.addr', '', 'fw-sim-addr')}
              {field('sport', 'sim.port', '', 'fw-sim-port')}
            </div>
            <label className="fw-sim-field">
              <span>{t('sim.origin')}</span>
              <Segmented
                size="small"
                value={f.origin}
                onChange={(v) => put({ origin: v as 'host' | 'box' })}
                options={[
                  { value: 'host', label: t('sim.origin.host') },
                  { value: 'box', label: t('sim.origin.box') },
                ]}
                data-testid="sim-origin"
              />
            </label>
            {f.origin === 'host' && field('in-interface', 'sim.in', '')}
          </fieldset>
          <fieldset className="fw-sim-side" data-side="dst">
            <legend>{t('sim.dst')}</legend>
            <div className="fw-sim-row">
              {field('dst', 'sim.addr', '', 'fw-sim-addr')}
              {field('dport', 'sim.port', '', 'fw-sim-port')}
            </div>
            <div className="fw-sim-row">
              {field('service', 'sim.service', '')}
              <label className="fw-sim-field">
                <span>{t('sim.service-side')}</span>
                <Segmented size="small" value={f.serviceSide} onChange={(v) => put({ serviceSide: v as 'dst' | 'src' })} options={[{ value: 'dst', label: t('sim.side.dst') }, { value: 'src', label: t('sim.side.src') }]} />
              </label>
            </div>
            {field('out-interface', 'sim.out', '')}
          </fieldset>
        </div>
        <div className="fw-sim-options">
          <label className="fw-sim-field">
            <span>{t('sim.proto')}</span>
            <Select size="small" value={f.proto} disabled={!!f.service.trim()} onChange={(v) => put({ proto: v })} options={PROTOS.map((p) => ({ value: p, label: p }))} aria-label={t('sim.proto')} data-testid="sim-proto" />
          </label>
          {field('icmp-type', 'sim.icmp', '')}
          {field('mark', 'sim.mark', '', 'fw-sim-port')}
          {field('ttl', 'sim.ttl', '', 'fw-sim-port')}
          <label className="fw-sim-field">
            <span>{t('sim.against')}</span>
            <Segmented
              size="small"
              value={f.against}
              onChange={(v) => put({ against: v as 'running' | 'candidate' })}
              options={[
                { value: 'running', label: t('sim.running') },
                { value: 'candidate', label: t('sim.candidate'), disabled: !c.id },
              ]}
              data-testid="sim-against"
            />
          </label>
          <Button type="primary" size="small" onClick={() => void run()} loading={busy} data-testid="sim-run">
            {t('sim.run')}
          </Button>
        </div>
      </div>
      <div className="fw-sim-out">
        {err && <Alert type="error" showIcon data-testid="sim-error" title={<Text value={err} />} />}
        {out && (
          <div className="fw-sim-assumed" data-testid="sim-assumed" data-from={out.from}>
            {out.from ? t('sim.assumed.host', { in: out.from }) : t('sim.assumed.box')}
          </div>
        )}
        {out?.service && <div className="fw-note">{t('sim.service-answers', { service: out.service, n: out.list.length })}</div>}
        {out?.list.map((a, i) => <Result key={i} a={a} />)}
        {!out && !err && <div className="fw-empty">{t('sim.hint')}</div>}
      </div>
    </div>
  );
}

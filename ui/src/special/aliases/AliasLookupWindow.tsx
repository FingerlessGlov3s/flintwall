import { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, Button, Input, Segmented } from 'antd';
import { post } from '../../api/client';
import { useCandidate } from '../../api/stores';
import { t } from '../../i18n';
import { parseAddr } from '../../ip/ip';
import { Text } from '../../text/Text';
import { ActionTag, Flag } from '../../fw/bits';
import type { KindProps } from '../../wm/kinds';
import { wm } from '../../wm/store';
import { useHas } from '../rules/data';
import { choice, rememberChoice } from '../../wm/viewopts';

// The alias lookup (06-webui.md, Special windows; 04-firewall.md, Aliases and services): an address, and every alias
// it is in and why, nesting included, the rules that use those aliases, and the address's country and network from
// the box's own database. Against what is running or this session's candidate. "Which aliases?" on an address
// anywhere opens it with the address filled in.

interface Lookup {
  address?: string;
  country?: string;
  'country-name'?: string;
  'as-number'?: number;
  organisation?: string;
  network?: string;
  aliases?: { alias: string; type?: string; why?: string }[] | null;
  rules?: { rule: string; pairs?: string[] | null; action?: string }[] | null;
}

export function AliasLookupWindow({ winId, arg }: KindProps) {
  const c = useCandidate();
  const has = useHas('/firewall/alias-list', 'lookup');
  const first = useMemo(() => {
    try {
      return String(JSON.parse(arg ?? '{}').address ?? '');
    } catch {
      return '';
    }
  }, [arg]);
  const [addr, setAddr] = useState(first);
  const [source, setSourceNow] = useState<'running' | 'candidate'>(() => choice<'running' | 'candidate'>('aliases', 'source'));
  const setSource = (v: 'running' | 'candidate') => (setSourceNow(v), rememberChoice('aliases', 'source', v));
  const [out, setOut] = useState<Lookup | null>(null);
  const [err, setErr] = useState('');

  const look = useCallback(
    async (a: string, src: 'running' | 'candidate') => {
      setErr('');
      if (!parseAddr(a)) {
        setErr(t('aliases.bad-address'));
        setOut(null);
        return;
      }
      try {
        const body: Record<string, string> = { address: a.trim().replace(/^\[|\]$/g, '') };
        if (src === 'candidate' && c.id) Object.assign(body, { source: 'candidate', candidate: c.id });
        setOut(await post<Lookup>('/rest/firewall/alias-list/action/lookup', body));
      } catch (e) {
        setErr(e instanceof Error ? e.message : String(e));
        setOut(null);
      }
    },
    [c.id],
  );
  // A window opened, or brought forward, for an address looks it up at once.
  useEffect(() => {
    if (first) {
      setAddr(first);
      void look(first, source);
    }
    // source is the user's choice after that
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [first]);

  const go = () => {
    wm.setArg(winId, JSON.stringify({ address: addr }));
    void look(addr, source);
  };
  if (!has) return <div className="fw-empty">{t('rules.none-here')}</div>;
  return (
    <div className="fw-aliaswin" data-testid="aliases-window">
      <div className="fw-toolbar">
        <Input size="small" className="fw-aliases-addr" value={addr} placeholder={t('aliases.address')} aria-label={t('aliases.address')} onChange={(e) => setAddr(e.target.value)} onPressEnter={go} data-testid="aliases-address" />
        <Segmented
          size="small"
          value={source}
          onChange={(v) => setSource(v as 'running' | 'candidate')}
          options={[
            { value: 'running', label: t('sim.running') },
            { value: 'candidate', label: t('sim.candidate'), disabled: !c.id },
          ]}
        />
        <Button size="small" type="primary" onClick={go} data-testid="aliases-go">
          {t('aliases.go')}
        </Button>
      </div>
      <div className="fw-aliases-body">
        {err && <Alert type="error" showIcon data-testid="aliases-error" title={<Text value={err} />} />}
        {out && (
          <>
            <p data-testid="aliases-where">
              <Text value={out.address ?? addr} mono /> <Flag country={out.country} name={out['country-name']} />
              {out['country-name'] && <Text value={out['country-name']} />}
              {out['as-number'] !== undefined && <span className="fw-mono"> AS{out['as-number']}</span>}
              {out.organisation && (
                <span>
                  {' '}
                  <Text value={out.organisation} untrusted />
                </span>
              )}
              {out.network && <span className="fw-mono fw-note"> {out.network}</span>}
            </p>
            <h3>{(out.aliases ?? []).length === 1 ? t('aliases.in.one') : t('aliases.in', { n: (out.aliases ?? []).length })}</h3>
            {(out.aliases ?? []).length === 0 ? (
              <p className="fw-note" data-testid="aliases-none">{t('aliases.none')}</p>
            ) : (
              <table className="fw-hist-table" data-testid="aliases-table">
                <thead>
                  <tr>
                    <th>{t('aliases.col.alias')}</th>
                    <th>{t('aliases.col.type')}</th>
                    <th>{t('aliases.col.why')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(out.aliases ?? []).map((a) => (
                    <tr key={a.alias} data-testid="aliases-row" data-alias={a.alias} onDoubleClick={() => wm.open({ kind: 'object', path: '/firewall/alias-list', row: a.alias })}>
                      <td className="fw-mono">
                        <Text value={a.alias} />
                      </td>
                      <td>{a.type}</td>
                      <td>
                        <Text value={a.why ?? ''} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {(out.rules ?? []).length > 0 && (
              <>
                <h3>{t('aliases.rules')}</h3>
                <table className="fw-hist-table" data-testid="aliases-rules">
                  <tbody>
                    {(out.rules ?? []).map((r) => (
                      <tr key={r.rule} data-rule={r.rule}>
                        <td className="fw-mono">
                          <Text value={r.rule} />
                        </td>
                        <td>
                          <ActionTag action={r.action ?? ''} />
                        </td>
                        <td className="fw-mono">{(r.pairs ?? []).join(', ')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
          </>
        )}
        {!out && !err && <div className="fw-empty">{t('aliases.hint')}</div>}
      </div>
    </div>
  );
}

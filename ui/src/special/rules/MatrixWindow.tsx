import { useEffect, useMemo, type MouseEvent } from 'react';
import { Alert } from 'antd';
import { t } from '../../i18n';
import { useSession } from '../../api/session';
import { ctxMenu, openCtx, type CtxItem } from '../../ctx/registry';
import { Text } from '../../text/Text';
import { ActionTag, ZoneChip } from '../../fw/bits';
import type { KindProps } from '../../wm/kinds';
import { wm } from '../../wm/store';
import { openRules } from '../open-a';
import { openPairPolicy, openZoneRules } from './prefill';
import { loadMatrix, useHas, usePolled } from './data';
import { pairFindings, pairKey, type PairInfo } from './rules';

// The zone matrix (06-webui.md, Special windows; 04-firewall.md, Debug tools): a from-and-to grid in zone colours,
// every ordered pair whether it has a policy row or not, each cell its verdict, tracking, rule count and the drops its
// default action caught. A cell opens that pair's rules alone, a from zone's header that zone's pairs (A-4505). Unzoned interfaces and the configuration check's
// findings are said above it. From /firewall/policy matrix, read every three seconds while seen.

/** A cell's width, a row header's, and a row's height, as the grid draws them. */
const MATRIX_CELL_W = 160;
const MATRIX_LABEL = 130;
const MATRIX_CELL_H = 46;

const fmt = (n: number | undefined) => (typeof n === 'number' ? n.toLocaleString() : '');

/** The grid's rows and columns: the zones in the matrix's own order, then self. */
export function axes(pairs: PairInfo[]): string[] {
  const out: string[] = [];
  for (const p of pairs) for (const z of [p.from, p.to]) if (z !== 'self' && !out.includes(z)) out.push(z);
  return [...out, 'self'];
}

/** What a cell's menu offers: its rules, and its policy to edit or add. The writing ones are off for a user who cannot write policy. */
export function cellItems(p: { from: string; to: string; explicit?: boolean }, canWrite: boolean, open: { rules: () => void; policy: () => void }): CtxItem[] {
  const items: CtxItem[] = [{ key: 'matrix-rules', label: t('matrix.menu.rules'), onClick: open.rules }];
  items.push(
    p.explicit
      ? { key: 'matrix-edit', label: t('matrix.menu.edit'), onClick: open.policy, disabled: !canWrite }
      : { key: 'matrix-new', label: t('matrix.menu.new', { from: p.from, to: p.to }), onClick: open.policy, disabled: !canWrite },
  );
  return items;
}

/** The verdict as a word: drop, accept or what it says. */
const verdictWord = (v: string) => (v.startsWith('deny') ? 'drop' : v.startsWith('accept') ? 'accept' : v);
const wordText = (w: string) => (['accept', 'drop', 'reject'].includes(w) ? t(`fw.act.${w}` as 'fw.act.drop') : w);

/** What a cell reads: policy: <action> where a zone policy exists, default <action> where the default applies. */
export const cellLabel = (explicit: boolean | undefined, verdict: string) => t(explicit ? 'matrix.policy' : 'matrix.default', { action: wordText(verdictWord(verdict)) });

export function MatrixWindow({ winId }: KindProps) {
  const canWrite = useSession().self?.access?.['/firewall/policy'] === 'write';
  const has = useHas('/firewall/policy', 'matrix');
  const m = usePolled(winId, 3000, has ? loadMatrix : null);
  const pairs = m.v?.pairs ?? [];
  const zones = useMemo(() => axes(pairs), [pairs]);
  const cell = useMemo(() => new Map(pairs.map((p) => [pairKey(p.from, p.to), p])), [pairs]);
  // The window opens as big as its grid: a column for each zone and self, a row for each (A-5001).
  const n = zones.length;
  const notes = (m.v?.['unzoned-interfaces'] ?? []).length > 0 || (m.v?.['lint-findings'] ?? []).length > 0;
  useEffect(() => {
    if (m.v && n > 1) wm.fitContent(winId, { w: MATRIX_LABEL + n * MATRIX_CELL_W + 48, h: 150 + n * MATRIX_CELL_H + (notes ? 40 : 0) });
  }, [winId, m.v, n, notes]);
  if (!has) return <div className="fw-empty">{t('rules.none-here')}</div>;
  return (
    <div className="fw-matrixwin" data-testid="matrix-window">
      {m.err && (
        <div className="fw-list-error" role="alert">
          <Text value={m.err} />
        </div>
      )}
      {(m.v?.['unzoned-interfaces'] ?? []).length > 0 && <Alert type="warning" showIcon title={t('rules.unzoned', { list: (m.v?.['unzoned-interfaces'] ?? []).join(', ') })} data-testid="matrix-unzoned" />}
      {(m.v?.['lint-findings'] ?? []).length > 0 && (
        <details className="fw-matrix-lint" data-testid="matrix-lint">
          <summary>{(m.v?.['lint-findings'] ?? []).length === 1 ? t('matrix.findings.one') : t('matrix.findings', { n: (m.v?.['lint-findings'] ?? []).length })}</summary>
          <ul>
            {(m.v?.['lint-findings'] ?? []).map((f, i) => (
              <li key={i}>
                <Text value={f} />
              </li>
            ))}
          </ul>
        </details>
      )}
      <div className="fw-matrix-scroll">
        {!m.v && !m.err && <div className="fw-empty">{t('app.loading')}</div>}
        {m.v && (
          <table className="fw-matrix" data-testid="matrix">
            <thead>
              <tr>
                <th className="fw-matrix-corner">{t('matrix.corner')}</th>
                {zones.map((z) => (
                  <th key={z} scope="col">
                    <ZoneChip name={z} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {zones.map((from) => (
                <tr key={from}>
                  <th scope="row">
                    {from === 'self' ? (
                      <ZoneChip name={from} />
                    ) : (
                      <button type="button" className="fw-matrix-zbtn" onClick={() => openZoneRules(from)} title={t('matrix.zone.help', { zone: from })} data-testid="matrix-zone" data-zone={from}>
                        <ZoneChip name={from} />
                      </button>
                    )}
                  </th>
                  {zones.map((to) => {
                    const p = cell.get(pairKey(from, to));
                    if (!p) return <td key={to} className="fw-matrix-none" aria-label={t('matrix.no-pair')} />;
                    const v = p.verdict ?? '';
                    const word = verdictWord(v);
                    const pair = pairKey(from, to);
                    const items = cellItems(p, canWrite, { rules: () => openRules(pair), policy: () => void openPairPolicy(from, to, !!p.explicit) });
                    // A right-click, or the menu key or Shift+F10 on the focused cell.
                    const onMenu = (e: MouseEvent) => void openCtx(e, [], { winId }, items);
                    const nf = pairFindings(p).length;
                    return (
                      <td key={to} className={`fw-matrix-cell${p.explicit ? '' : ' fw-matrix-implicit'}`} data-testid="matrix-td" data-pair={pair} data-explicit={p.explicit ? '1' : '0'} onContextMenu={onMenu}>
                        <div className="fw-matrix-cellwrap">
                        <div className="fw-matrix-main">
                        <button
                          type="button"
                          className="fw-matrix-btn"
                          onClick={() => openRules(pairKey(from, to))}
                          title={`${from} > ${to}: ${v}`}
                          data-testid="matrix-cell"
                          data-pair={pairKey(from, to)}
                          data-verdict={v}
                          data-rules={p['rule-count'] ?? 0}
                          data-drops={p['default-hits'] ?? ''}
                        >
                          <ActionTag action={word} label={cellLabel(p.explicit, v)} />
                          {/* Only what differs from the usual is written: stateless tracking, rules, and drops caught. */}
                          {p.tracking === 'stateless' && <span className="fw-matrix-track">{t('matrix.stateless')}</span>}
                          {(p['rule-count'] ?? 0) > 0 && <span className="fw-matrix-n">{p['rule-count'] === 1 ? t('matrix.rule.one') : t('matrix.rules', { n: p['rule-count'] ?? 0 })}</span>}
                          {p['default-hits'] === undefined ? <span className="fw-unset">{t('rules.counter.unknown')}</span> : p['default-hits'] > 0 ? <span className="fw-matrix-n">{t('matrix.drops', { n: fmt(p['default-hits']) })}</span> : null}
                        </button>
                        {nf > 0 && (
                          <button type="button" className="fw-matrix-chipbtn" onClick={() => openRules(pair)} title={t('matrix.finding.help', { pair: `${from} > ${to}` })} data-testid="matrix-findings" data-pair={pair} data-n={nf}>
                            <span className="fw-chip fw-chip-warn">{nf === 1 ? t('matrix.finding.one') : t('matrix.finding', { n: nf })}</span>
                          </button>
                        )}
                        </div>
                        <button
                          type="button"
                          className="fw-matrix-more"
                          aria-haspopup="menu"
                          aria-label={t('matrix.more', { pair: `${from} > ${to}` })}
                          title={t('matrix.more', { pair: `${from} > ${to}` })}
                          data-testid="matrix-more"
                          onClick={(e) => {
                            const r = e.currentTarget.getBoundingClientRect();
                            ctxMenu.open({ x: Math.round(r.left), y: Math.round(r.bottom), items, back: e.currentTarget });
                          }}
                        >
                          {'⋯'}
                        </button>
                        </div>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <div className="fw-note fw-matrix-legend">{t('matrix.legend')}</div>
    </div>
  );
}

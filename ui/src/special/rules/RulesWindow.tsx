import { useEffect, useMemo, useRef, useState, type DragEvent, type KeyboardEvent, type MouseEvent, type PointerEvent, type ReactNode } from 'react';
import { Alert, Button, Input, Segmented, Select, Switch, Tooltip } from 'antd';
import { ArrowDownOutlined, ArrowUpOutlined, ExportOutlined, PlusOutlined, TableOutlined } from '@ant-design/icons';
import { openCtx } from '../../ctx/registry';
import { post, rowPath } from '../../api/client';
import { ensureCandidate, optionOf, refreshPending, setOption, useOptions } from '../../api/stores';
import { t, type Key } from '../../i18n';
import { Text } from '../../text/Text';
import { ActionTag, PairChips, ZoneChip } from '../../fw/bits';
import { hitState, LastHit } from '../../fw/LastHit';
import { useZones, zoneByName } from '../../fw/stores';
import type { KindProps } from '../../wm/kinds';
import { wm } from '../../wm/store';
import { openRules } from '../open-a';
import { loadChain, loadMatrix, loadRules, useHas, usePolled, useRuleStatus, type Chain } from './data';
import { IMPLICIT_WORDS, bySource, pairFindings, pairsOfRules, dropMove, implicitKind, sharedWith, inPair, matchSummary, pairKey, ruleMatches, sectionRows, shownPairs, splitPair, stepMove, zoneName, type Move, type PairInfo, type RuleRow, type RuleStatus } from './rules';
import { addRule } from './prefill';

// The Firewall rules window (06-webui.md, Special windows): the rules by from zone, each zone a section that opens
// onto its pairs (A-4504); each pair a section headed in its zones' colours with its verdict and live counters, and
// inside, the implicit rows the pair compiles to with their counters, the pair's rules in order with theirs, and the
// default action last. A rule is dragged to a new place in its pair, or moved with Alt and the arrow keys; either
// stages a move of the one global list into this session's candidate, never a commit. One pair can be filtered to,
// or opened in a window of its own; one from zone too. A search narrows every view. The other view is every rule in
// the one global order. A rule added from a pair or a zone is filled in with them (A-4505).

interface Arg {
  pair?: string;
  only?: boolean;
  open?: string[];
  all?: boolean;
  /** One from zone's pairs alone. */
  zone?: string;
  /** The from zones whose groups are closed; every other is open (A-4551). */
  zclosed?: string[];
  /** The pairs as one list, not grouped by from zone. */
  flat?: boolean;
  /** The view: by zone (unset) or every rule in the global order. */
  view?: 'zone' | 'global';
  q?: string;
  /**
   * A rule to show: opened, scrolled into view and marked for a few seconds. A rule's id, or "default" for a
   * pair's default row, with `fpair` the pair it is wanted in (the event's, where one is known). Cleared once done.
   */
  focus?: string;
  fpair?: string;
  /** Only rules hit (yes) or never hit (no) since the box began watching their counters (A-4722). */
  hit?: 'yes' | 'no';
}

/** How long a shown rule stays marked. */
export const FLASH_MS = 4500;

const fmt = (n: number | undefined) => (typeof n === 'number' ? n.toLocaleString() : '');


function Counter({ packets, bytes }: { packets?: number; bytes?: number }) {
  if (packets === undefined) return <span className="fw-unset" title={t('rules.counter.none')}>{t('rules.counter.unknown')}</span>;
  return (
    <span className="fw-num fw-rules-ctr" data-testid="counter" data-packets={packets}>
      {bytes === undefined ? t('rules.counter.packets', { p: fmt(packets) }) : t('rules.counter', { p: fmt(packets), b: fmt(bytes) })}
    </span>
  );
}

/** What a click inside a header row must not toggle it for: a real control, which does its own thing. */
const CONTROLS = 'button, a, input, select, textarea, label, [role="button"], [role="switch"], [role="link"], .ant-switch, .ant-select, .ant-tooltip';

/**
 * A header row that opens and closes its section wherever it is clicked. A press that moved (a drag to select text),
 * a text selection, and a click on a real control inside the row do not toggle; the row's own button is the keyboard's
 * way in (Enter and Space), and keeps aria-expanded.
 */
export function useRowToggle(toggle: () => void) {
  const down = useRef<{ x: number; y: number } | null>(null);
  return {
    onPointerDown: (e: PointerEvent) => {
      down.current = { x: e.clientX, y: e.clientY };
    },
    onClick: (e: MouseEvent) => {
      const d = down.current;
      down.current = null;
      const sel = window.getSelection();
      if (rowClickToggles({ onControl: !!(e.target as Element).closest(CONTROLS), moved: d ? Math.hypot(e.clientX - d.x, e.clientY - d.y) : 0, selected: !!sel && !sel.isCollapsed && sel.toString() !== '' })) toggle();
    },
  };
}

/** Whether a click in a header row toggles it: not on a control, not after the pointer moved, not with text selected. */
export function rowClickToggles(c: { onControl: boolean; moved: number; selected: boolean }): boolean {
  return !c.onControl && c.moved <= 4 && !c.selected;
}

function ZoneHead({ zone, onToggle, children }: { zone: string; onToggle: () => void; children: ReactNode }) {
  const rowToggle = useRowToggle(onToggle);
  return (
    <header className={`fw-rules-zhead fw-rules-clickable fw-rules-z-${zoneByName(zone)?.color || 'none'}`} data-testid="rules-zone-head" {...rowToggle}>
      {children}
    </header>
  );
}

function PairSection(p: {
  pair: PairInfo;
  open: boolean;
  onToggle: () => void;
  rules: RuleRow[];
  status: Map<string, RuleStatus>;
  chain: Chain | null;
  chainErr: string;
  onMove: (m: Move) => void;
  alone: boolean;
  /** Whether the implicit rows are drawn (A-4541): hidden by default, and counted where they are. */
  implicit: boolean;
  /** The row marked as just shown: a rule's id, or "default". */
  flash?: string;
}) {
  const { pair } = p;
  const key = pairKey(pair.from, pair.to);
  const [drag, setDrag] = useState('');
  const verdict = pair.verdict ?? '';
  const allRows = sectionRows(p.rules, p.chain?.rows ?? null, verdict);
  const rows = p.implicit ? allRows : allRows.filter((r) => r.kind !== 'implicit');
  const hidden = allRows.length - rows.length;
  const shared = sharedWith(p.chain?.rows ?? []);
  const order = p.rules.map((r) => r.id);
  const onKey = (e: KeyboardEvent, id: string) => {
    if (e.altKey && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
      e.preventDefault();
      const m = stepMove(order, id, e.key === 'ArrowUp' ? -1 : 1);
      if (m) p.onMove(m);
    } else if (e.key === 'Enter') wm.open({ kind: 'object', path: '/firewall/rule', row: id });
  };
  const rowToggle = useRowToggle(p.onToggle);
  const verdictWord = verdict.startsWith('deny') ? 'drop' : verdict.startsWith('accept') ? 'accept' : verdict;
  return (
    <section className={`fw-rules-pair${p.open ? ' fw-open' : ''}`} data-testid="rules-pair" data-pair={key} data-open={p.open ? '1' : '0'}>
      <header className={`fw-rules-head fw-rules-clickable fw-rules-z-${zoneByName(pair.from)?.color || 'none'}`} data-testid="rules-pair-head" {...rowToggle}>
        <button type="button" className="fw-rules-toggle" aria-expanded={p.open} onClick={p.onToggle} data-testid="rules-toggle">
          <span aria-hidden="true">{p.open ? '▾' : '▸'}</span>
          <PairChips from={pair.from} to={pair.to} />
        </button>
        <span className="fw-rules-meta">
          <ActionTag action={verdictWord} /> {pair.explicit ? '' : <span className="fw-note">{t('rules.no-policy')}</span>}
          <span className="fw-note"> {pair.tracking}</span>
          <span className="fw-note"> {t('rules.count', { n: pair['rule-count'] ?? p.rules.length })}</span>
          {typeof pair['implicit-row-count'] === 'number' && (
            <span className="fw-note" data-testid="rules-pair-implicit" title={t('rules.implicit.help')}>
              {' '}
              {t('rules.implicit.count', { n: pair['implicit-row-count'] })}
            </span>
          )}
          {pairFindings(pair).length > 0 && (
            <span className="fw-chip fw-chip-warn" data-testid="rules-pair-findings-chip" data-n={pairFindings(pair).length}>
              {' '}
              {pairFindings(pair).length === 1 ? t('matrix.finding.one') : t('matrix.finding', { n: pairFindings(pair).length })}
            </span>
          )}
          {pair.packets !== undefined && <span className="fw-num"> {t('rules.pair.packets', { n: fmt(pair.packets) })}</span>}
          {pair['default-hits'] !== undefined && <span className="fw-num"> {t('rules.pair.drops', { n: fmt(pair['default-hits']) })}</span>}
        </span>
        <span className="fw-grow" />
        <Tooltip title={t('rules.pair.add.help', { pair: `${pair.from} > ${pair.to}` })}>
          <Button size="small" icon={<PlusOutlined />} onClick={() => addRule(pair.from, pair.to)} aria-label={t('rules.pair.add.help', { pair: `${pair.from} > ${pair.to}` })} data-testid="rules-pair-add" />
        </Tooltip>
        {!p.alone && (
          <Tooltip title={t('rules.alone.help')}>
            <Button size="small" icon={<ExportOutlined />} onClick={() => openRules(key)} aria-label={t('rules.alone')} data-testid="rules-alone" />
          </Tooltip>
        )}
      </header>
      {p.open && (
        <div className="fw-rules-body">
          {p.chainErr && <div className="fw-list-error">{t('rules.chain.failed', { error: p.chainErr })}</div>}
          {p.chain?.countersUnreadable && <div className="fw-note">{t('rules.counters.unreadable', { why: p.chain.countersUnreadable })}</div>}
          {pairFindings(pair).length > 0 && (
            <div className="fw-rules-findings" data-testid="rules-pair-findings" data-n={pairFindings(pair).length}>
              <strong>{t('rules.findings')}</strong>
              <ul>
                {pairFindings(pair).map((f, i) => (
                  <li key={i} data-testid="rules-pair-finding">
                    <Text value={f} />
                  </li>
                ))}
              </ul>
            </div>
          )}
          {pair.note && (
            <div className="fw-note">
              <Text value={pair.note} />
            </div>
          )}
          {hidden > 0 && (
            <div className="fw-note fw-rules-hidden" data-testid="rules-implicit-hidden" data-n={hidden} title={t('rules.implicit.help')}>
              {t('rules.implicit.hidden', { n: hidden })}
            </div>
          )}
          <table className="fw-rules-table">
            <tbody>
              {rows.map((r, i) => {
                if (r.kind === 'implicit') {
                  const w = implicitKind(r.row.tag);
                  return (
                    <tr key={`i${i}`} className="fw-rules-implicit" data-testid="rules-implicit" data-tag={r.row.tag} title={r.row.text}>
                      <td className="fw-rules-grip" />
                      <td>
                        <span className="fw-chip">{t('rules.implicit')}</span>
                      </td>
                      <td>{IMPLICIT_WORDS.includes(w) ? t(`rules.implicit.${w}` as Key) : w}</td>
                      <td className="fw-rules-act" />
                      <td className="fw-mono fw-rules-text">
                        <Text value={r.row.text} />
                      </td>
                      <td>
                        {shared.get(r.row) ? (
                          <span className="fw-note" data-testid="counter-shared" title={t('rules.counter.shared.help')}>
                            {t('rules.counter.shared', { row: IMPLICIT_WORDS.includes(implicitKind(shared.get(r.row)!.tag)) ? t(`rules.implicit.${implicitKind(shared.get(r.row)!.tag)}` as Key) : shared.get(r.row)!.tag })}
                          </span>
                        ) : r.row.counter ? (
                          <Counter packets={r.row.packets} bytes={r.row.bytes} />
                        ) : null}
                      </td>
                      <td className="fw-rules-hit">{r.row.counter && !shared.get(r.row) ? <LastHit s={r.row as unknown as Record<string, unknown>} /> : null}</td>
                    </tr>
                  );
                }
                if (r.kind === 'compiled-only')
                  return (
                    <tr key={`c${r.id}`} className="fw-rules-implicit" data-testid="rules-compiled-only" data-rule={r.id}>
                      <td />
                      <td>
                        <span className="fw-chip">{t('rules.dynamic')}</span>
                      </td>
                      <td colSpan={5} className="fw-mono">
                        {r.id}
                      </td>
                    </tr>
                  );
                if (r.kind === 'default')
                  return (
                    <tr key="default" className={`fw-rules-default${p.flash === 'default' ? ' fw-flash' : ''}`} data-testid="rules-default" data-verdict={r.verdict} data-flash={p.flash === 'default' ? '1' : undefined}>
                      <td />
                      <td>
                        <span className="fw-chip">{t('rules.default')}</span>
                      </td>
                      <td />
                      <td className="fw-rules-act">
                        <ActionTag action={verdictWord} />
                      </td>
                      <td>
                        <Text value={r.verdict} />
                      </td>
                      <td>
                        <Counter packets={r.packets ?? pair['default-hits']} />
                      </td>
                      <td className="fw-rules-hit">
                        <LastHit s={r.row as unknown as Record<string, unknown> | undefined} />
                      </td>
                    </tr>
                  );
                const rule = r.rule;
                const st = p.status.get(rule.id);
                const idx = order.indexOf(rule.id);
                return (
                  <tr
                    key={rule.id}
                    className={`fw-rules-rule${rule.disabled ? ' fw-disabled' : ''}${drag === rule.id ? ' fw-dragging' : ''}${p.flash === rule.id ? ' fw-flash' : ''}`}
                    data-testid="rules-rule"
                    data-flash={p.flash === rule.id ? '1' : undefined}
                    data-rule={rule.id}
                    data-name={rule.name ?? ''}
                    tabIndex={0}
                    draggable
                    onDragStart={(e: DragEvent) => {
                      setDrag(rule.id);
                      e.dataTransfer.setData('text/plain', rule.id);
                      e.dataTransfer.effectAllowed = 'move';
                    }}
                    onDragEnd={() => setDrag('')}
                    onDragOver={(e: DragEvent) => {
                      if (drag) e.preventDefault();
                    }}
                    onDrop={(e: DragEvent) => {
                      e.preventDefault();
                      const id = drag || e.dataTransfer.getData('text/plain');
                      setDrag('');
                      const m = dropMove(order, id, rule.id);
                      if (m) p.onMove(m);
                    }}
                    onKeyDown={(e) => onKey(e, rule.id)}
                    onDoubleClick={() => wm.open({ kind: 'object', path: '/firewall/rule', row: rule.id })}
                    onContextMenu={(e) =>
                      openCtx(e, [{ type: 'rule', path: '/firewall/rule', sel: rule.id, name: rule.name || rule.id, disabled: rule.disabled === true }, { type: 'row', path: '/firewall/rule', sel: rule.id, row: rule }], {
                        move: (dir) => {
                          const m = stepMove(order, rule.id, dir);
                          if (m) p.onMove(m);
                        },
                      })
                    }
                  >
                    <td className="fw-rules-grip" title={t('rules.drag')}>
                      <span aria-hidden="true">{'≡'}</span>
                    </td>
                    <td className="fw-num">{idx + 1}</td>
                    <td>
                      <Text value={rule.name || rule.id} />
                      {rule.disabled && <span className="fw-note"> {t('rules.disabled')}</span>}
                      {r.compiled === false && !rule.disabled && <span className="fw-note"> {t('rules.not-compiled')}</span>}
                    </td>
                    <td className="fw-rules-act" data-testid="rules-action">
                      <ActionTag action={String(rule.action ?? 'accept')} />
                    </td>
                    <td className="fw-mono">{matchSummary(rule)}</td>
                    <td>
                      <Counter packets={st?.packets} bytes={st?.bytes} />
                      <span className="fw-rules-move">
                        <Button size="small" type="text" icon={<ArrowUpOutlined />} disabled={idx <= 0} aria-label={t('rules.up')} onClick={() => { const m = stepMove(order, rule.id, -1); if (m) p.onMove(m); }} data-testid="rules-up" />
                        <Button size="small" type="text" icon={<ArrowDownOutlined />} disabled={idx >= order.length - 1} aria-label={t('rules.down')} onClick={() => { const m = stepMove(order, rule.id, 1); if (m) p.onMove(m); }} data-testid="rules-down" />
                      </span>
                    </td>
                    <td className="fw-rules-hit">
                      <LastHit s={st as Record<string, unknown> | undefined} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function OpenSection(props: { winId: number; pair: PairInfo } & Omit<Parameters<typeof PairSection>[0], 'chain' | 'chainErr'>) {
  const { from, to } = props.pair;
  // The compiled chain runs the compiler and nft's check, so it is read only while open, and less often.
  const ch = usePolled(props.winId, 6000, props.open ? () => loadChain(from, to) : null, [from, to, props.open]);
  return <PairSection {...props} chain={ch.v} chainErr={ch.err} />;
}

/** Every rule in the one global order, with its pair, for the view that is not by zone. */
function GlobalList({ rules, status, byId, onMove }: { rules: RuleRow[]; status: Map<string, RuleStatus>; byId: Map<string, string>; onMove: (m: Move) => void }) {
  const [drag, setDrag] = useState('');
  const order = rules.map((r) => r.id);
  return (
    <table className="fw-rules-table fw-rules-flat" data-testid="rules-flat">
      <tbody>
        {rules.map((rule, idx) => {
          const st = status.get(rule.id);
          const m = (dir: -1 | 1) => {
            const mv = stepMove(order, rule.id, dir);
            if (mv) onMove(mv);
          };
          return (
            <tr
              key={rule.id}
              className={`fw-rules-rule${rule.disabled ? ' fw-disabled' : ''}${drag === rule.id ? ' fw-dragging' : ''}`}
              data-testid="rules-flat-rule"
              data-rule={rule.id}
              data-name={rule.name ?? ''}
              tabIndex={0}
              draggable
              onDragStart={(e: DragEvent) => {
                setDrag(rule.id);
                e.dataTransfer.setData('text/plain', rule.id);
                e.dataTransfer.effectAllowed = 'move';
              }}
              onDragEnd={() => setDrag('')}
              onDragOver={(e: DragEvent) => drag && e.preventDefault()}
              onDrop={(e: DragEvent) => {
                e.preventDefault();
                const id = drag || e.dataTransfer.getData('text/plain');
                setDrag('');
                const mv = dropMove(order, id, rule.id);
                if (mv) onMove(mv);
              }}
              onKeyDown={(e) => {
                if (e.altKey && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
                  e.preventDefault();
                  m(e.key === 'ArrowUp' ? -1 : 1);
                } else if (e.key === 'Enter') wm.open({ kind: 'object', path: '/firewall/rule', row: rule.id });
              }}
              onDoubleClick={() => wm.open({ kind: 'object', path: '/firewall/rule', row: rule.id })}
              onContextMenu={(e) => openCtx(e, [{ type: 'rule', path: '/firewall/rule', sel: rule.id, name: rule.name || rule.id, disabled: rule.disabled === true }, { type: 'row', path: '/firewall/rule', sel: rule.id, row: rule }], { move: m })}
            >
              <td className="fw-rules-grip" title={t('rules.drag')}>
                <span aria-hidden="true">{'\u2261'}</span>
              </td>
              <td className="fw-num">{idx + 1}</td>
              <td>
                <Text value={rule.name || rule.id} />
                {rule.disabled && <span className="fw-note"> {t('rules.disabled')}</span>}
              </td>
              <td>
                <PairChips from={zoneName(rule.from, byId)} to={zoneName(rule.to, byId)} />
                {rule['both-directions'] && <span className="fw-note"> {t('rules.both-ways')}</span>}
              </td>
              <td className="fw-rules-act" data-testid="rules-action">
                <ActionTag action={String(rule.action ?? 'accept')} />
              </td>
              <td className="fw-mono">{matchSummary(rule)}</td>
              <td>
                <Counter packets={st?.packets} bytes={st?.bytes} />
                <span className="fw-rules-move">
                  <Button size="small" type="text" icon={<ArrowUpOutlined />} disabled={idx <= 0} aria-label={t('rules.up')} onClick={() => m(-1)} />
                  <Button size="small" type="text" icon={<ArrowDownOutlined />} disabled={idx >= rules.length - 1} aria-label={t('rules.down')} onClick={() => m(1)} />
                </span>
              </td>
              <td className="fw-rules-hit">
                <LastHit s={st as Record<string, unknown> | undefined} />
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

export function RulesWindow({ winId, arg }: KindProps) {
  const st0 = useMemo<Arg>(() => {
    try {
      return JSON.parse(arg ?? '{}') as Arg;
    } catch {
      return {};
    }
  }, [arg]);
  const z = useZones();
  const hasMatrix = useHas('/firewall/policy', 'matrix');
  const hasRules = useHas('/firewall/rule');
  const has = hasMatrix && hasRules;
  const matrix = usePolled(winId, 2000, has ? loadMatrix : null);
  const rules = usePolled(winId, 4000, has ? loadRules : null);
  const status = useRuleStatus(winId, 2000, has);
  const [moveErr, setMoveErr] = useState('');
  const byId = useMemo(() => new Map([...z.byName.values()].map((x) => [x.id, x.name])), [z]);
  const setArg = (p: Partial<Arg>) => wm.setArg(winId, JSON.stringify({ ...st0, ...p }));
  const q = st0.q ?? '';
  const view = st0.view === 'global' ? 'global' : 'zone';

  // Without the matrix (a box whose firewall does not answer it), the pairs the rules name, so the rules are still
  // by zone; the matrix's error is said above them.
  const pairs = matrix.v?.pairs ?? (matrix.err && rules.v ? pairsOfRules(rules.v, byId) : []);
  const statusMap = status.v ?? new Map<string, RuleStatus>();
  const allRules = rules.v ?? [];
  const hitOK = (id: string) => {
    if (!st0.hit) return true;
    const h = hitState(statusMap.get(id) as Record<string, unknown> | undefined);
    return st0.hit === 'yes' ? h === 'hit' || h === 'before' : h === 'never';
  };
  const found = allRules.filter((r) => ruleMatches(r, q, byId) && hitOK(r.id));
  const rulesOf = (pair: PairInfo) => found.filter((r) => inPair(r, statusMap.get(r.id), pair.from, pair.to, byId));
  // A search narrows the pairs to those with a rule it finds, or whose zones it names.
  const pairFound = (p: PairInfo) => !q || rulesOf(p).length > 0 || ruleMatches({ id: '', from: p.from, to: p.to, action: ' ' }, q, new Map());
  let shown = shownPairs(pairs, !!st0.all || !!st0.zone, st0.pair || undefined).filter(pairFound);
  if (st0.zone && !st0.pair) shown = shown.filter((p) => p.from === st0.zone);
  const groups = bySource(shown);
  const few = shown.length <= 4;
  // Each pair is a row of its own; the from zone only groups them, and every group is open until closed (A-4551).
  const zclosed = new Set(st0.zclosed ?? []);
  const zopen = new Set(groups.map((g) => g.zone).filter((zn) => !zclosed.has(zn)));
  const groupOpen = (zone: string) => zopen.has(zone);
  const pairOpen = (p: PairInfo) => (st0.open ? st0.open.includes(pairKey(p.from, p.to)) : few || ((!!q || !!st0.zone) && groupOpen(p.from)));
  const toggle = (k: string) => {
    const cur = shown.filter(pairOpen).map((p) => pairKey(p.from, p.to));
    setArg({ open: cur.includes(k) ? cur.filter((x) => x !== k) : [...cur, k] });
  };
  const toggleZone = (zone: string) => {
    const n = new Set(zclosed);
    if (n.has(zone)) n.delete(zone);
    else n.add(zone);
    setArg({ zclosed: [...n] });
  };
  const grouped = st0.flat !== true;
  const opts = useOptions();
  const implicit = optionOf(opts.entries, 'rules.implicit') === 'on';

  const move = async (m: Move) => {
    setMoveErr('');
    try {
      const cid = await ensureCandidate();
      await post(`${rowPath('/firewall/rule', m.id)}/move`, 'before' in m ? { before: m.before } : { after: m.after }, { candidate: cid });
      await refreshPending();
      rules.reload();
    } catch (e) {
      setMoveErr(e instanceof Error ? e.message : String(e));
    }
  };

  // Add from the toolbar fills in what the window is on: a pair, a from zone, or nothing (A-4505).
  const at = st0.pair ? splitPair(st0.pair) : null;
  const addHere = () => addRule(at?.from ?? st0.zone, at?.to);
  const fromZones = [...new Set(pairs.map((p) => p.from))];

  // Show a rule (from an event, an address, the simulator): its pair opened, its row scrolled to and marked.
  const root = useRef<HTMLDivElement>(null);
  const [flash, setFlash] = useState<{ pair: string; row: string } | null>(null);
  useEffect(() => {
    if (!st0.focus || !rules.v || !(matrix.v || matrix.err)) return;
    const isDefault = st0.focus === 'default';
    let key = st0.fpair;
    if (!isDefault || !key) {
      const rule = allRules.find((r) => r.id === st0.focus);
      const mine = rule ? pairs.filter((p) => inPair(rule, statusMap.get(rule.id), p.from, p.to, byId)) : [];
      if (!key || (rule && !mine.some((p) => pairKey(p.from, p.to) === key))) key = mine.length ? pairKey(mine[0].from, mine[0].to) : key;
    }
    if (!key) {
      setArg({ focus: undefined, fpair: undefined });
      return;
    }
    const from = splitPair(key)?.from ?? '';
    const cur = shown.filter(pairOpen).map((p) => pairKey(p.from, p.to));
    setFlash({ pair: key, row: st0.focus });
    // A pair with no rules of its own is not listed unless asked for: asked for, as it is the one wanted.
    const listed = shown.some((p) => pairKey(p.from, p.to) === key);
    const known = pairs.some((p) => pairKey(p.from, p.to) === key);
    setArg({ ...(!listed && known ? { all: true } : {}), open: cur.includes(key) ? cur : [...cur, key], zclosed: (st0.zclosed ?? []).filter((x) => x !== from), pair: st0.only ? st0.pair : '', view: undefined, q: '', focus: undefined, fpair: undefined });
  }, [st0.focus, st0.fpair, rules.v, matrix.v, matrix.err]);
  useEffect(() => {
    if (!flash) return;
    let tm: ReturnType<typeof setTimeout> | undefined;
    // The row is drawn once the pair has opened and its rows have come: look for it until it is there.
    const find = setInterval(() => {
      const sel = flash.row === 'default' ? `[data-pair="${CSS.escape(flash.pair)}"] [data-testid="rules-default"]` : `[data-pair="${CSS.escape(flash.pair)}"] [data-testid="rules-rule"][data-rule="${CSS.escape(flash.row)}"]`;
      const el = root.current?.querySelector(sel);
      if (!el) return;
      clearInterval(find);
      el.scrollIntoView({ block: 'center', behavior: 'auto' });
      tm = setTimeout(() => setFlash(null), FLASH_MS);
    }, 100);
    const give = setTimeout(() => clearInterval(find), 5000);
    return () => {
      clearInterval(find);
      clearTimeout(give);
      if (tm) clearTimeout(tm);
    };
  }, [flash]);

  const section = (pair: PairInfo) => {
    const k = pairKey(pair.from, pair.to);
    return <OpenSection key={k} winId={winId} pair={pair} open={pairOpen(pair)} onToggle={() => toggle(k)} rules={rulesOf(pair)} status={statusMap} onMove={(m) => void move(m)} alone={!!st0.only} implicit={implicit} flash={flash?.pair === k ? flash.row : undefined} />;
  };

  if (!has) return <div className="fw-empty">{t('rules.none-here')}</div>;
  return (
    <div className="fw-ruleswin" ref={root} data-testid="rules-window" data-only={st0.only ? st0.pair : ''} data-zone={st0.zone ?? ''} data-view={view}>
      <div className="fw-toolbar fw-rules-toolbar">
        <Select
          size="small"
          value={st0.hit ?? ''}
          onChange={(v) => setArg({ hit: v === 'yes' || v === 'no' ? v : undefined })}
          options={[
            { value: '', label: `${t('hit.filter')}: ${t('hit.filter.any')}` },
            { value: 'yes', label: `${t('hit.filter')}: ${t('hit.filter.yes')}` },
            { value: 'no', label: `${t('hit.filter')}: ${t('hit.filter.no')}` },
          ]}
          aria-label={t('hit.filter')}
          data-testid="rules-hit-filter"
          popupMatchSelectWidth={false}
        />
        <Input.Search size="small" allowClear className="fw-rules-search" placeholder={t('rules.search')} aria-label={t('rules.search')} defaultValue={q} onSearch={(v) => setArg({ q: v })} onChange={(e) => !e.target.value && q && setArg({ q: '' })} data-testid="rules-search" />
        <Segmented
          size="small"
          value={view}
          onChange={(v) => setArg({ view: v === 'global' ? 'global' : undefined })}
          options={[
            { value: 'zone', label: t('rules.view.zone') },
            { value: 'global', label: <Tooltip title={t('rules.view.global.help')}>{t('rules.view.global')}</Tooltip> },
          ]}
          data-testid="rules-view"
        />
        {view === 'zone' && (
          <>
            <Select
              size="small"
              className="fw-rules-zfilter"
              allowClear
              showSearch
              placeholder={t('rules.zone-filter')}
              aria-label={t('rules.zone-filter')}
              value={st0.zone || undefined}
              onChange={(v) => setArg({ zone: v ?? undefined, pair: '', only: false })}
              options={fromZones.map((x) => ({ value: x, label: x }))}
              optionRender={(o) => <ZoneChip name={String(o.value)} />}
              data-testid="rules-zone-filter"
            />
            <Select
              size="small"
              className="fw-rules-filter"
              allowClear
              showSearch
              placeholder={t('rules.filter')}
              aria-label={t('rules.filter')}
              value={st0.pair || undefined}
              onChange={(v) => setArg({ pair: v ?? '', only: false })}
              options={pairs.filter((p) => !st0.zone || p.from === st0.zone).map((p) => ({ value: pairKey(p.from, p.to), label: `${p.from} > ${p.to}` }))}
              data-testid="rules-filter"
            />
            <Tooltip title={t('rules.all.help')}>
              <span className="fw-switch">
                <Switch size="small" checked={!!st0.all} onChange={(v) => setArg({ all: v })} aria-label={t('rules.all')} data-testid="rules-all" />
                {t('rules.all')}
              </span>
            </Tooltip>
            <span className="fw-switch">
              <Switch size="small" checked={grouped} onChange={(v) => setArg({ flat: v ? undefined : true })} aria-label={t('rules.group')} data-testid="rules-group" />
              {t('rules.group')}
            </span>
            <Tooltip title={t('rules.implicit.help')}>
              <span className="fw-switch">
                <Switch size="small" checked={implicit} onChange={(v) => setOption('rules.implicit', v ? 'on' : undefined)} aria-label={t('rules.implicit.show')} data-testid="rules-implicit-show" />
                {t('rules.implicit.show')}
              </span>
            </Tooltip>
          </>
        )}
        <span className="fw-grow" />
        <Tooltip title={t('rules.table.help')}>
          <Button size="small" icon={<TableOutlined />} onClick={() => wm.open({ kind: 'list', path: '/firewall/rule' })} data-testid="rules-table">
            {t('rules.table')}
          </Button>
        </Tooltip>
        <Tooltip title={at ? t('rules.pair.add.help', { pair: `${at.from} > ${at.to}` }) : st0.zone ? t('rules.zone.add.help', { zone: st0.zone }) : t('rules.add.help')}>
          <Button size="small" type="primary" icon={<PlusOutlined />} onClick={addHere} data-testid="rules-add">
            {t('rules.add')}
          </Button>
        </Tooltip>
      </div>
      {(matrix.err || rules.err || status.err || moveErr) && (
        <div className="fw-list-error" role="alert">
          <Text value={moveErr || matrix.err || rules.err || status.err} />
        </div>
      )}
      {(matrix.v?.['unzoned-interfaces'] ?? []).length > 0 && (
        <Alert type="warning" showIcon className="fw-rules-unzoned" title={t('rules.unzoned', { list: (matrix.v?.['unzoned-interfaces'] ?? []).join(', ') })} />
      )}
      <div className="fw-rules-list">
        {!matrix.v && !matrix.err && <div className="fw-empty">{t('app.loading')}</div>}
        {view === 'global' && <div className="fw-note fw-rules-global-help" data-testid="rules-global-help">{t('rules.view.global.help')}</div>}
        <div className="fw-note fw-rules-kbd">{t('rules.keyboard')}</div>
        {view === 'global' && rules.v && (found.length ? <GlobalList rules={found} status={statusMap} byId={byId} onMove={(m) => void move(m)} /> : <div className="fw-empty">{t('rules.none-found')}</div>)}
        {view === 'zone' && (matrix.v || rules.v) && !shown.length && <div className="fw-empty">{q ? t('rules.none-found') : t('rules.no-pairs')}</div>}
        {view === 'zone' && (st0.pair || !grouped ? shown.map(section) : groups.map((g) => {
          const n = g.pairs.reduce((a, p) => a + rulesOf(p).length, 0);
          const open = groupOpen(g.zone);
          return (
            <section key={g.zone} className={`fw-rules-zone${open ? ' fw-open' : ''}`} data-testid="rules-zone" data-zone={g.zone} data-open={open ? '1' : '0'}>
              <ZoneHead zone={g.zone} onToggle={() => toggleZone(g.zone)}>
                <button type="button" className="fw-rules-toggle" aria-expanded={open} onClick={() => toggleZone(g.zone)} data-testid="rules-zone-toggle">
                  <span aria-hidden="true">{open ? '\u25be' : '\u25b8'}</span>
                  <span className="fw-note">{t('rules.from')}</span> <ZoneChip name={g.zone} />
                </button>
                <span className="fw-note">{t(g.pairs.length === 1 ? 'rules.zone.counts.one' : 'rules.zone.counts', { pairs: g.pairs.length, rules: n })}</span>
                <span className="fw-grow" />
                <Tooltip title={t('rules.zone.add.help', { zone: g.zone })}>
                  <Button size="small" icon={<PlusOutlined />} onClick={() => addRule(g.zone)} aria-label={t('rules.zone.add.help', { zone: g.zone })} data-testid="rules-zone-add" />
                </Tooltip>
              </ZoneHead>
              {open && <div className="fw-rules-zbody">{g.pairs.map(section)}</div>}
            </section>
          );
        }))}
      </div>
    </div>
  );
}

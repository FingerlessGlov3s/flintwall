import { Button, Tooltip } from 'antd';
import { useSchema } from '../../api/stores';
import { t, type Key } from '../../i18n';
import { Text } from '../../text/Text';
import { wm } from '../../wm/store';
import { defaultColumns } from '../../schema/columns';
import type { ObjectMeta } from '../../schema/types';
import { byObject, IMPACTS, impactRank, shown, type RowDiff } from './flow';

// Changes by object, as the Diff and commit window and the History window show them: each object's path and title,
// each row's operation, name and impact, and each field's old and new value. A row the reader may not read is shown
// as changed, without its values (A-2895).

export function ImpactTag({ impact }: { impact?: string }) {
  const i = impact || 'live';
  const rank = impactRank(i);
  const known = (IMPACTS as readonly string[]).includes(i) ? i : 'other';
  return (
    <span className={`fw-chip fw-impact fw-impact-${rank === 0 ? 'live' : rank >= 3 ? 'high' : 'mid'}`} data-testid="impact" data-impact={i} title={t(`impact.help.${known}` as Key)}>
      {i}
    </span>
  );
}

export function OpTag({ op, moved }: { op: string; moved?: boolean }) {
  const word = op === 'add' ? t('diff.op.add') : op === 'remove' ? t('diff.op.remove') : moved && op === 'update' ? t('diff.op.moved') : t('diff.op.update');
  return (
    <span className={`fw-op fw-op-${op}`} data-testid="diff-op" data-op={op}>
      {word}
    </span>
  );
}

/**
 * What a row is called in the diff: its name where it has one, else what the list tells such rows apart by (a zone
 * pair, an address and its interface), from the values the change carries, else the object's title. Never the row's
 * id, which means nothing to a person (A-5009).
 */
export function rowTitle(o: ObjectMeta | undefined, r: RowDiff): string {
  if (r.name) return r.name;
  if (!o || o.kind === 'singleton' || r.id === 'singleton' || !r.id) return o?.title ?? r.path;
  const has = new Map((r.fields ?? []).map((f) => [f.name, r.op === 'remove' ? f.old : (f.new ?? f.old)]));
  const parts: string[] = [];
  for (const c of defaultColumns(o)) {
    const v = has.get(c);
    if (v === undefined || v === null || v === '' || c === 'comment' || c === 'disabled') continue;
    parts.push(shown(v));
    if (parts.length === 2) break;
  }
  return parts.length ? parts.join(' ') : t('diff.row.unnamed', { title: o.title });
}

/** A value of a changed field: the word for nothing is said, not drawn as a dash that reads as a value. */
function Value({ v }: { v: unknown }) {
  return v === undefined || v === null || v === '' ? <span className="fw-unset" data-testid="diff-notset">{t('diff.notset')}</span> : <Text value={shown(v)} mono />;
}

export function DiffView({ rows, onDiscard, empty }: { rows: RowDiff[]; onDiscard?: (r: RowDiff) => void; empty?: string }) {
  const { byPath } = useSchema();
  if (!rows.length) return <div className="fw-empty" data-testid="diff-empty">{empty ?? t('diff.none')}</div>;
  return (
    <div className="fw-diff" data-testid="diff">
      {byObject(rows).map(([path, list]) => {
        const o = byPath.get(path);
        return (
          <section key={path} className="fw-diff-object" data-testid="diff-object" data-path={path}>
            <h4>
              <span className="fw-mono">{path}</span>
              {o && <span className="fw-note"> {o.title}</span>}
              <span className="fw-note"> {t('diff.rows', { n: list.length })}</span>
            </h4>
            {list.map((r) => (
              <div key={`${r.id}:${r.op}`} className="fw-diff-row" data-testid="diff-row" data-id={r.id} data-name={r.name ?? ''} data-op={r.op}>
                <div className="fw-diff-rowhead">
                  <OpTag op={r.op} moved={r.moved} />
                  <span className="fw-mono fw-diff-name">
                    {r.withheld ? t('diff.withheld') : <Text value={rowTitle(o, r)} />}
                  </span>
                  <ImpactTag impact={r.impact} />
                  <span className="fw-grow" />
                  {o && r.op !== 'remove' && !r.withheld && (
                    <Button size="small" type="link" onClick={() => wm.open({ kind: 'object', path, row: o.kind === 'singleton' ? '' : r.name || r.id })} data-testid="diff-open">
                      {t('diff.open')}
                    </Button>
                  )}
                  {onDiscard && (
                    <Tooltip title={t('diff.discard.help')}>
                      <Button size="small" onClick={() => onDiscard(r)} data-testid="diff-discard">
                        {t('diff.discard')}
                      </Button>
                    </Tooltip>
                  )}
                </div>
                {!r.withheld && (r.fields ?? []).length > 0 && (
                  <table className="fw-diff-fields">
                    <tbody>
                      {(r.fields ?? []).map((f) => (
                        <tr key={f.name} data-testid="diff-field" data-field={f.name}>
                          <th className="fw-mono">{f.name}</th>
                          <td className="fw-diff-old" data-testid="diff-old">
                            <Value v={f.old} />
                          </td>
                          <td className="fw-nat-arrow" aria-hidden="true">
                            {'→'}
                          </td>
                          <td className="fw-diff-new" data-testid="diff-new">
                            <Value v={f.new} />
                          </td>
                          <td>{f.impact && f.impact !== 'live' && <ImpactTag impact={f.impact} />}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            ))}
          </section>
        );
      })}
    </div>
  );
}

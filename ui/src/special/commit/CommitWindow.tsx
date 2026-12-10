import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Button, Checkbox, Input, Spin } from 'antd';
import { ApiError, get, post, request } from '../../api/client';
import { candidateStore, useCandidate, useSchema } from '../../api/stores';
import { events } from '../../api/events';
import { t, type Key } from '../../i18n';
import { Text } from '../../text/Text';
import type { KindProps } from '../../wm/kinds';
import { DiffView, ImpactTag } from './DiffView';
import { allAcked, askable, askedAfter, bySubsystem, changedSince, errors, expectOf, impactLines, needsAck, needsConfirm, needsPassword, outcome, standingWarnings, warnings, type Conflict, type Problem, type Report, type RowDiff } from './flow';
import { candidateGone, commitNow, discardOwn, dryRun, useCommitState } from './state';
import { Outcome } from './Outcome';

// The Diff and commit window (06-webui.md, Special windows, Commit flow): this session's pending changes by object,
// the impact summary, lint with an acknowledgement for each warning, the plan per subsystem and the compiled output
// where a subsystem can show it, a commit message, a confirm time and the current password when the commit needs
// them, and the result, which says what failed and that it was reverted. Everything comes from the core: the diff
// (/rest/diff) and a dry run of the commit (/rest/commit dry-run), read again whenever the candidate changes.

interface DiffInfo {
  rows?: RowDiff[] | null;
  conflicts?: Conflict[] | null;
  pending?: number;
  base?: number;
  latest?: number;
}

function useCompileTargets() {
  const { doc } = useSchema();
  // A whole-subsystem compile that takes a candidate: the preview of what the commit compiles to.
  return useMemo(
    () => (doc?.objects ?? []).filter((o) => o.actions?.some((a) => a.name === 'compile' && a.scope === 'object' && a['read-only'] && a.args?.some((x) => x.name === 'candidate'))).map((o) => o.path),
    [doc],
  );
}

function Compiled({ path, cand }: { path: string; cand: string }) {
  const [out, setOut] = useState<{ text?: string; error?: string } | null>(null);
  const load = async () => {
    setOut({});
    try {
      const r = await post<Record<string, unknown>>(`/rest${path}/action/compile`, { candidate: cand });
      const text = typeof r.text === 'string' ? r.text : Array.isArray(r.rules) ? r.rules.join('\n') : JSON.stringify(r, null, 2);
      setOut({ text: `${typeof r.check === 'string' ? `${t('commit.compiled.check', { check: r.check })}\n\n` : ''}${text}` });
    } catch (e) {
      setOut({ error: e instanceof Error ? e.message : String(e) });
    }
  };
  return (
    <div className="fw-compiled" data-testid="compiled" data-path={path}>
      <Button size="small" onClick={() => void load()} data-testid="compiled-show">
        {t('commit.compiled.show', { path })}
      </Button>
      {out && !out.text && !out.error && <Spin size="small" />}
      {out?.error && <Alert type="error" showIcon title={<Text value={out.error} />} />}
      {out?.text && (
        <pre className="fw-lines" data-testid="compiled-text">
          {out.text}
        </pre>
      )}
    </div>
  );
}

export function CommitWindow({ arg }: KindProps) {
  const c = useCandidate();
  const cs = useCommitState();
  const targets = useCompileTargets();
  const why = useMemo<string[]>(() => {
    try {
      return (JSON.parse(arg ?? '{}').why as string[]) ?? [];
    } catch {
      return [];
    }
  }, [arg]);
  const [diff, setDiff] = useState<DiffInfo | null>(null);
  const [dry, setDry] = useState<Report | null>(null);
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(false);
  const [acked, setAcked] = useState<Set<string>>(new Set());
  // The warnings the core asked to be acknowledged (a needs-ack dry run), with what each said: they stay listed
  // once the dry run that acknowledges them gives the plan.
  const [asked, setAsked] = useState<Problem[]>([]);
  const [message, setMessage] = useState('');
  const [confirm, setConfirm] = useState('');
  const [useConfirm, setUseConfirm] = useState(false);
  const [password, setPassword] = useState('');
  const [result, setResult] = useState<Report | null>(null);
  // The commit was refused because what this window showed had changed: which of the two it was, until checked again.
  const [changed, setChanged] = useState<'candidate' | 'running' | null>(null);
  const ackRef = useRef<{ acked: Set<string>; asked: Problem[] }>({ acked, asked });
  ackRef.current = { acked, asked };

  const load = useCallback(async () => {
    const id = candidateStore.get().id;
    setErr('');
    if (!id) {
      setDiff({ rows: [] });
      setDry(null);
      return;
    }
    setLoading(true);
    try {
      const [d, first] = await Promise.all([get<DiffInfo>('/rest/diff', { candidate: id, background: true }), dryRun()]);
      setDiff(d);
      let r = first;
      let list = ackRef.current.asked;
      if (first && needsAck(first)) {
        const have = new Set(list.map((p) => p.code));
        list = [...list, ...warnings(first).filter((p) => p.code && !have.has(p.code))];
        setAsked(list);
      }
      const codes = [...new Set(list.map((p) => p.code ?? ''))].filter(Boolean);
      // Every code acknowledged: the dry run again with them, for the plan a needs-ack run stops before.
      if (first && needsAck(first) && allAcked(codes, ackRef.current.acked)) r = await dryRun(codes);
      setDry(r);
    } catch (e) {
      // The candidate went away meanwhile: nothing is pending now, and the bar says why once.
      if (e instanceof ApiError && e.status === 404) {
        candidateGone(id);
        setDiff({ rows: [] });
        setDry(null);
      } else setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    return events.on((m) => {
      if ((m.type === 'candidate' && m.id === candidateStore.get().id) || m.type === 'commit') void load();
    });
  }, [load]);
  useEffect(() => void load(), [c.id, c.pending, load, acked]);

  const rows = diff?.rows ?? [];
  const conflicts = diff?.conflicts ?? dry?.conflicts ?? [];
  // With a confirm time the core accepts the lockout warning without an acknowledgement (A-180), as the CLI does.
  const askCodes = askable(asked, useConfirm || (!!dry && needsConfirm(dry)));
  const warns = dry ? [...warnings(dry).filter((p) => !askCodes.includes(p.code ?? '')), ...standingWarnings(dry)] : [];
  const errs = dry ? errors(dry).filter((p) => p.code !== 'E-CONFIRM-1' && p.rule !== 'current-password') : [];
  const wantConfirm = !!dry && needsConfirm(dry);
  const wantPassword = !!dry && needsPassword(dry);
  const confirmOn = wantConfirm || useConfirm;
  const blocked =
    !c.id ||
    !rows.length ||
    errs.length > 0 ||
    conflicts.length > 0 ||
    !dry ||
    !allAcked(askCodes, acked) ||
    (confirmOn && !/^\d+[smh]$/.test(confirm.trim())) ||
    (wantPassword && !password) ||
    cs.phase !== 'idle';

  const doCommit = async () => {
    setResult(null);
    setChanged(null);
    // The digest and revision of the check on show: if either has moved, the core refuses and applies nothing.
    const rep = await commitNow({ expect: expectOf(dry), message, acknowledge: askCodes.filter((x) => acked.has(x)), confirm: confirmOn ? confirm.trim() : undefined, password: wantPassword ? password : undefined });
    const moved = changedSince(rep);
    setChanged(moved);
    // A refusal for a change is the notice below, with the way to check again, not an error listing.
    setResult(moved ? null : rep);
    setPassword('');
    // A commit's own needs-ack lists its warnings even when the dry run could not get that far (a commit that
    // needs the current password is refused for it before the warnings are weighed, in a dry run without one):
    // they are offered for acknowledging here, so the review never asks for what it doesn't show.
    const more = askedAfter(ackRef.current.asked, rep);
    if (more !== ackRef.current.asked) setAsked(more);
    if (outcome(rep).ok) {
      setMessage('');
      setAcked(new Set());
      setAsked([]);
    }
    void load();
  };

  const discardRow = async (r: RowDiff) => {
    const id = candidateStore.get().id;
    if (!id) return;
    try {
      await request('POST', '/rest/discard', { body: { path: r.path, selector: r.id }, candidate: id });
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
    void load();
  };

  const rebase = async (resolve: 'ours' | 'theirs') => {
    const id = candidateStore.get().id;
    if (!id) return;
    try {
      await post(`/rest/candidate/${encodeURIComponent(id)}/rebase`, { resolve });
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
    void load();
  };

  const plan = dry?.plan ?? [];
  const lines = impactLines(plan);
  return (
    <div className="fw-commitwin" data-testid="commit-window">
      <div className="fw-toolbar">
        <span className="fw-count" data-testid="commit-pending" data-count={rows.length}>
          {t('commit.pending', { n: rows.length })}
        </span>
        {dry?.impact?.max && <ImpactTag impact={dry.impact.max} />}
        <span className="fw-grow" />
        <Button size="small" onClick={() => void load()} loading={loading} data-testid="commit-check">
          {t('commit.check')}
        </Button>
        <Button size="small" danger disabled={!rows.length} onClick={() => void discardOwn().then(load)} data-testid="commit-discard-all">
          {t('commit.discard-all')}
        </Button>
      </div>
      <div className="fw-commit-body">
        {why.length > 0 && rows.length > 0 && (
          <Alert type="info" showIcon data-testid="commit-why" title={why.map((w) => t(`commit.why.${w}` as Key)).join(' ')} />
        )}
        {err && <Alert type="error" showIcon title={<Text value={err} />} />}
        <h3>{t('commit.changes')}</h3>
        <DiffView rows={rows} onDiscard={(r) => void discardRow(r)} />
        {(diff?.base ?? 0) > 0 && diff?.latest !== undefined && diff.base !== diff.latest && <p className="fw-note">{t('commit.base', { base: diff.base ?? 0, latest: diff.latest })}</p>}

        {conflicts.length > 0 && (
          <section data-testid="commit-conflicts">
            <h3>{t('commit.conflicts')}</h3>
            <ul>
              {conflicts.map((x) => (
                <li key={`${x.path}:${x.id}:${x.field ?? ''}`}>
                  <span className="fw-mono">
                    {x.path} {x.id} {x.field}
                  </span>
                  : <Text value={x.reason ?? ''} />
                </li>
              ))}
            </ul>
            <Button size="small" onClick={() => void rebase('ours')} data-testid="rebase-ours">
              {t('commit.rebase.ours')}
            </Button>{' '}
            <Button size="small" onClick={() => void rebase('theirs')} data-testid="rebase-theirs">
              {t('commit.rebase.theirs')}
            </Button>
          </section>
        )}

        {dry && rows.length > 0 && (
          <>
            <h3>{t('commit.impact')}</h3>
            <div data-testid="commit-impact" data-max={dry.impact?.max ?? 'live'}>
              {lines.length ? (
                <ul className="fw-impact-lines">
                  {lines.map((l, i) => (
                    <li key={i}>
                      <Text value={l} mono />
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="fw-note">{t('commit.impact.none')}</p>
              )}
            </div>

            <h3>{t('commit.lint')}</h3>
            <div data-testid="commit-lint">
              {!errs.length && !warns.length && !askCodes.length && <p className="fw-note">{t('commit.lint.none')}</p>}
              {errs.map((p, i) => (
                <Alert key={`e${i}`} type="error" showIcon data-testid="lint-error" data-code={p.code} title={<span><span className="fw-mono">{p.code}</span> <Text value={p.message ?? ''} /></span>} />
              ))}
              {askCodes.map((code) => (
                <div key={code} className="fw-ack" data-testid="lint-warning" data-code={code}>
                  <Checkbox
                    checked={acked.has(code)}
                    onChange={(e) => setAcked((s) => {
                      const n = new Set(s);
                      if (e.target.checked) n.add(code);
                      else n.delete(code);
                      return n;
                    })}
                    data-testid="ack"
                  >
                    <span className="fw-mono">{code}</span>{' '}
                    {asked.filter((w) => w.code === code).map((w, i) => (
                      <Text key={i} value={w.message ?? ''} />
                    ))}
                  </Checkbox>
                </div>
              ))}
              {warns.length > 0 && (
                <div data-testid="lint-known">
                  <p className="fw-note">{t('commit.lint.known')}</p>
                  <ul>
                    {warns.map((w, i) => (
                      <li key={i}>
                        <span className="fw-mono">{w.code}</span> <Text value={w.message ?? ''} />
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            <h3>{t('commit.preview')}</h3>
            <div data-testid="commit-preview">
              {!plan.length && <p className="fw-note">{t('commit.preview.none')}</p>}
              {bySubsystem(plan).map((g) => (
                <details key={g.subsystem} className="fw-plan" data-testid="plan-subsystem" data-subsystem={g.subsystem}>
                  <summary>
                    <span className="fw-mono">{g.subsystem}</span> {t('commit.preview.ops', { n: g.ops.length })} <ImpactTag impact={g.max} />
                  </summary>
                  <table className="fw-plan-ops">
                    <tbody>
                      {g.ops.map((op, i) => (
                        <tr key={i} data-testid="plan-op">
                          <td className="fw-mono">{op.kind}</td>
                          <td className="fw-mono">
                            <Text value={op.object} />
                          </td>
                          <td>
                            <Text value={op.detail ?? ''} />
                            {op.because && (
                              <span className="fw-note">
                                {' '}
                                {t('commit.preview.because')} <Text value={op.because} />
                              </span>
                            )}
                          </td>
                          <td>
                            <ImpactTag impact={op.impact} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </details>
              ))}
              {c.id && targets.map((p) => <Compiled key={p} path={p} cand={c.id} />)}
            </div>
          </>
        )}
      </div>
      <div className="fw-object-foot fw-commit-foot">
        <Input size="small" className="fw-commit-msg" placeholder={t('commit.message')} aria-label={t('commit.message')} value={message} onChange={(e) => setMessage(e.target.value)} maxLength={1024} data-testid="commit-message" />
        <Checkbox checked={confirmOn} disabled={wantConfirm} onChange={(e) => setUseConfirm(e.target.checked)} data-testid="commit-use-confirm">
          {t('commit.confirm.use')}
        </Checkbox>
        {confirmOn && <Input size="small" className="fw-commit-confirm" placeholder="5m" aria-label={t('commit.confirm.time')} value={confirm} onChange={(e) => setConfirm(e.target.value)} data-testid="commit-confirm-time" />}
        {wantPassword && <Input.Password size="small" className="fw-commit-pw" placeholder={t('commit.password')} aria-label={t('commit.password')} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" data-testid="commit-password" />}
        <Button type="primary" size="small" disabled={blocked} loading={cs.phase === 'committing'} onClick={() => void doCommit()} data-testid="commit-go">
          {t('commit.go')}
        </Button>
        {wantConfirm && <Alert type="warning" showIcon data-testid="commit-needs-confirm" title={t('commit.confirm.needed')} />}
        {changed && (
          <Alert
            type="warning"
            showIcon
            data-testid="commit-changed"
            data-which={changed}
            title={changed === 'candidate' ? t('commit.changed.candidate') : t('commit.changed.running')}
            description={t('commit.changed.help')}
            action={
              <Button size="small" onClick={() => { setChanged(null); void load(); }} data-testid="commit-review-again">
                {t('commit.changed.again')}
              </Button>
            }
          />
        )}
        {result && <Outcome report={result} />}
      </div>
    </div>
  );
}

import { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, Button, Checkbox, Input, Spin } from 'antd';
import { get, request } from '../../api/client';
import { events } from '../../api/events';
import { t, type Key } from '../../i18n';
import { Text } from '../../text/Text';
import { localTime } from '../../schema/status';
import type { KindProps } from '../../wm/kinds';
import { ResizableTh, useColWidths } from '../../data/colresize';
import { DiffView } from '../commit/DiffView';
import { ackCodes, allAcked, changedSince, expectOf, impactLines, warnings, type Report, type RowDiff } from '../commit/flow';
import { Outcome } from '../commit/Outcome';
import { comparePair, SOURCES, withRuns, type Commit } from './history';

// The History window (06-webui.md, Special windows; 03-config-and-commit.md, History and rollback): the commits,
// newest first and paged, a run of auto commits under one line; a diff of one commit, or between any two picked; and
// a rollback, to a revision or of a session's commits, which is a new commit through the pipeline, checked first by
// a dry run whose impact and warnings are shown before anything applies.

type Rollback = { to?: number; session?: string };

export function HistoryWindow(_: KindProps) {
  const cw = useColWidths('history');
  const [commits, setCommits] = useState<Commit[]>([]);
  const [next, setNext] = useState<string>('');
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(false);
  const [picked, setPicked] = useState<number[]>([]);
  const [diff, setDiff] = useState<{ from: number; to: number; rows: RowDiff[] } | null>(null);
  const [diffErr, setDiffErr] = useState('');
  const [rb, setRb] = useState<{ target: Rollback; dry: Report | null; error: string; result: Report | null } | null>(null);
  const [acked, setAcked] = useState<Set<string>>(new Set());
  const [message, setMessage] = useState('');

  const load = useCallback(async (after = '') => {
    setLoading(true);
    try {
      const out = await get<{ commits?: Commit[]; more?: boolean; next?: string }>(`/rest/history?limit=50${after ? `&after=${encodeURIComponent(after)}` : ''}`, { background: true });
      setCommits((have) => {
        const m = new Map((after ? have : []).map((c) => [c.rev, c]));
        for (const c of out.commits ?? []) m.set(c.rev, c);
        return [...m.values()].sort((a, b) => b.rev - a.rev);
      });
      setNext(out.more ? (out.next ?? '') : '');
      setErr('');
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    void load();
    return events.on((m) => m.type === 'commit' && void load());
  }, [load]);

  const byRev = useMemo(() => new Map(commits.map((c) => [c.rev, c])), [commits]);
  const pair = comparePair(picked, byRev);
  const pick = (rev: number, on: boolean) => setPicked((p) => (on ? [...p.filter((x) => x !== rev), rev].slice(-2) : p.filter((x) => x !== rev)));

  const showDiff = async () => {
    if (!pair) return;
    setDiffErr('');
    setDiff(null);
    try {
      if (picked.length === 1) {
        const one = await get<Commit & { diff?: RowDiff[] }>(`/rest/history/${pair.to}`);
        setDiff({ from: pair.from, to: pair.to, rows: one.diff ?? [] });
      } else {
        const d = await get<{ rows?: RowDiff[] }>(`/rest/history/diff?from=${pair.from}&to=${pair.to}`);
        setDiff({ from: pair.from, to: pair.to, rows: d.rows ?? [] });
      }
    } catch (e) {
      setDiffErr(e instanceof Error ? e.message : String(e));
    }
  };

  const check = async (target: Rollback) => {
    setAcked(new Set());
    setRb({ target, dry: null, error: '', result: null });
    try {
      const a = await request<Report>('POST', '/rest/rollback', { body: { ...target, 'dry-run': true }, accept: [200, 403, 404, 409, 422, 500] });
      setRb({ target, dry: a.data, error: '', result: null });
    } catch (e) {
      setRb({ target, dry: null, error: e instanceof Error ? e.message : String(e), result: null });
    }
  };
  const roll = async () => {
    if (!rb?.dry) return;
    try {
      const a = await request<Report>('POST', '/rest/rollback', { body: { ...rb.target, message, acknowledge: ackCodes(rb.dry).filter((c) => acked.has(c)), 'expect-revision': expectOf(rb.dry)?.revision }, accept: [200, 403, 404, 409, 422, 500] });
      const moved = changedSince(a.data);
      if (moved) {
        // The running configuration moved since the check: nothing was undone. Check again, so what is shown is what is there now.
        await check(rb.target);
        setRb((cur) => (cur ? { ...cur, error: t('hist.rb.changed') } : cur));
      } else {
        setRb({ ...rb, result: a.data });
        setMessage('');
      }
    } catch (e) {
      setRb({ ...rb, error: e instanceof Error ? e.message : String(e) });
    }
    void load();
  };

  const word = (s?: string) => ((SOURCES as readonly string[]).includes(s ?? '') ? t(`hist.source.${s}` as Key) : (s ?? ''));
  const dryBad = !!rb?.dry && !['ok', 'needs-ack'].includes(rb.dry.status);
  return (
    <div className="fw-histwin" data-testid="history-window">
      <div className="fw-toolbar">
        <span className="fw-count">{commits.length === 1 ? t('hist.count.one') : t('hist.count', { n: commits.length })}</span>
        <Button size="small" disabled={!pair} onClick={() => void showDiff()} data-testid="hist-compare">
          {picked.length === 2 && pair ? t('hist.compare', { from: pair.from, to: pair.to }) : pair ? t('hist.show', { rev: pair.to }) : t('hist.pick')}
        </Button>
        <Button size="small" disabled={picked.length !== 1} onClick={() => void check({ to: picked[0] })} data-testid="hist-rollback">
          {picked.length === 1 ? t('hist.rollback', { rev: picked[0] }) : t('hist.rollback.pick')}
        </Button>
        <span className="fw-grow" />
        {loading && <Spin size="small" />}
      </div>
      {err && <Alert type="error" showIcon title={<Text value={err} />} />}
      <div className="fw-hist-body">
        <table ref={cw.tableRef} className={`fw-hist-table ${cw.table.className}`} style={cw.table.style} data-testid="hist-table">
          <thead>
            <tr>
              <ResizableTh cw={cw} id="pick" title={t('hist.col.pick')}>{t('hist.col.compare')}</ResizableTh>
              <ResizableTh cw={cw} id="rev" className="fw-num">{t('hist.col.rev')}</ResizableTh>
              <ResizableTh cw={cw} id="time">{t('hist.col.time')}</ResizableTh>
              <ResizableTh cw={cw} id="author">{t('hist.col.author')}</ResizableTh>
              <ResizableTh cw={cw} id="source">{t('hist.col.source')}</ResizableTh>
              <ResizableTh cw={cw} id="message" flex>{t('hist.col.message')}</ResizableTh>
              <ResizableTh cw={cw} id="status">{t('hist.col.status')}</ResizableTh>
            </tr>
          </thead>
          <tbody>
            {withRuns(commits).map((l) =>
              l.kind === 'run' ? (
                <tr key={`run:${l.session}:${l.last}`} className="fw-hist-run" data-testid="hist-run" data-session={l.session}>
                  <td />
                  <td colSpan={5}>
                    {t('hist.run', { n: l.count, user: l.author, first: l.first, last: l.last })}{' '}
                    <span className="fw-mono fw-note">{l.session}</span>
                  </td>
                  <td>
                    <Button size="small" onClick={() => void check({ session: l.session })} data-testid="hist-undo-session">
                      {t('hist.undo-session')}
                    </Button>
                  </td>
                </tr>
              ) : (
                <tr
                  key={l.c.rev}
                  className={`${picked.includes(l.c.rev) ? 'fw-selected' : ''}${l.inRun ? ' fw-hist-inrun' : ''}${l.c.status && l.c.status !== 'applied' ? ' fw-hist-notapplied' : ''}`}
                  data-testid="hist-row"
                  data-rev={l.c.rev}
                  data-source={l.c.source}
                  data-status={l.c.status}
                  onClick={() => setPicked([l.c.rev])}
                >
                  <td onClick={(e) => e.stopPropagation()}>
                    <Checkbox checked={picked.includes(l.c.rev)} onChange={(e) => pick(l.c.rev, e.target.checked)} aria-label={t('hist.col.pick')} data-testid="hist-pick" />
                  </td>
                  <td className="fw-num">{l.c.rev}</td>
                  <td className="fw-mono">{l.c.time ? localTime(l.c.time) : ''}</td>
                  <td className="fw-hist-author" title={l.c.author ?? ''}>
                    <Text value={l.c.author ?? ''} />
                  </td>
                  <td className="fw-hist-source" title={`${word(l.c.source)}${l.c.via && l.c.via !== l.c.source ? ` (${l.c.via})` : ''}`}>
                    {word(l.c.source)}
                    {l.c.via && l.c.via !== l.c.source ? ` (${l.c.via})` : ''}
                    {l.c.auto && <span className="fw-chip fw-hist-auto">{t('hist.auto')}</span>}
                  </td>
                  <td className="fw-hist-message">
                    <Text value={l.c.message ?? ''} />
                    {l.c['revert-to'] !== undefined && <span className="fw-note"> {t('hist.revert-to', { rev: l.c['revert-to'] })}</span>}
                    {/* In a narrow window the author and source columns are hidden, and are said under the message instead (A-5193). */}
                    <span className="fw-hist-who fw-note" data-testid="hist-who">
                      {[l.c.author, `${word(l.c.source)}${l.c.via && l.c.via !== l.c.source ? ` (${l.c.via})` : ''}`].filter(Boolean).join(' · ')}
                    </span>
                  </td>
                  <td className="fw-hist-status" title={[l.c.status, l.c.reason].filter(Boolean).join(': ')}>
                    {l.c.status}
                    {l.c.reason && (
                      <span className="fw-note">
                        {' '}
                        <Text value={l.c.reason} />
                      </span>
                    )}
                  </td>
                </tr>
              ),
            )}
          </tbody>
        </table>
        {next && (
          <Button size="small" onClick={() => void load(next)} data-testid="hist-more">
            {t('hist.more')}
          </Button>
        )}
        {diffErr && <Alert type="error" showIcon title={<Text value={diffErr} />} />}
        {diff && (
          <section data-testid="hist-diff" data-from={diff.from} data-to={diff.to}>
            <h3>{t('hist.diff', { from: diff.from, to: diff.to })}</h3>
            <DiffView rows={diff.rows} empty={t('hist.diff.none')} />
          </section>
        )}
        {rb && (
          <section className="fw-hist-rollback" data-testid="hist-rb" data-status={rb.dry?.status ?? ''}>
            <h3>{rb.target.session ? t('hist.rb.session', { session: rb.target.session }) : t('hist.rb.to', { rev: rb.target.to ?? 0 })}</h3>
            {rb.error && <Alert type="error" showIcon title={<Text value={rb.error} />} />}
            {!rb.dry && !rb.error && <Spin size="small" />}
            {rb.dry && !rb.result && (
              <>
                {dryBad ? (
                  <Outcome report={rb.dry} />
                ) : (
                  <>
                    {(rb.dry['rolled-back'] ?? []).length > 0 && <p>{t('hist.rb.undoes', { revs: (rb.dry['rolled-back'] ?? []).join(', ') })}</p>}
                    <DiffView rows={rb.dry.rows ?? []} empty={t('hist.rb.nothing')} />
                    {impactLines(rb.dry.plan ?? []).map((x, i) => (
                      <div key={i} className="fw-mono">
                        <Text value={x} />
                      </div>
                    ))}
                    {ackCodes(rb.dry).map((code) => (
                      <div key={code} className="fw-ack" data-testid="lint-warning" data-code={code}>
                        <Checkbox checked={acked.has(code)} onChange={(e) => setAcked((s) => (e.target.checked ? new Set([...s, code]) : new Set([...s].filter((x) => x !== code))))}>
                          <span className="fw-mono">{code}</span>{' '}
                          {warnings(rb.dry!).filter((w) => w.code === code).map((w, i) => (
                            <Text key={i} value={w.message ?? ''} />
                          ))}
                        </Checkbox>
                      </div>
                    ))}
                    <div className="fw-object-foot">
                      <Input size="small" className="fw-commit-msg" placeholder={t('commit.message')} aria-label={t('commit.message')} value={message} onChange={(e) => setMessage(e.target.value)} maxLength={1024} />
                      <Button type="primary" danger size="small" disabled={!(rb.dry.rows ?? []).length || !allAcked(ackCodes(rb.dry), acked)} onClick={() => void roll()} data-testid="hist-rb-go">
                        {t('hist.rb.go')}
                      </Button>
                      <Button size="small" onClick={() => setRb(null)}>
                        {t('common.cancel')}
                      </Button>
                    </div>
                  </>
                )}
              </>
            )}
            {rb.result && <Outcome report={rb.result} />}
          </section>
        )}
      </div>
    </div>
  );
}

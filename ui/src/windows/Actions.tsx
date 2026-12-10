import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { Alert, Button, Space } from 'antd';
import { CloseOutlined, StopOutlined } from '@ant-design/icons';
import { ApiError, csrfToken, get, post, request, rowPath, type Problem } from '../api/client';
import { adoptCandidate, ensureCandidate, refreshPending } from '../api/stores';
import { refName } from '../api/refs';
import { cliForAction } from '../schema/cli';
import { isSet, shown } from '../schema/form';
import type { ActionMeta, FieldMeta, ObjectMeta, Row, StatusMeta } from '../schema/types';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { dataChanged } from './bus';
import { AdvancedToggle, FieldRow, type FieldState } from './Form';
import { ToolResult, typedTool } from './ToolResult';
import { TrafficResult, trafficTool } from './TrafficResult';
import { readTable, type TrafficTable } from './trafficrows';
import { PagedTable } from '../data/PagedTable';
import { RecordView } from '../data/DataView';
import { wordsOf } from '../text/sanitize';
import { CopyCLI } from './CopyCLI';
import { MenuButton, type MenuEntry } from './ActionMenu';
import { blockedReason, isDestructive, plainName, stripOf } from './actionlayout';
import { enterRuns, feed, keptLines, newLive, nextRun, runControl, runName, type Live, type RunEvent, type RunState, type StreamMsg } from './runlive';

// Actions as data (A-3472, A-4263): every action an object declares, offered where its scope says (a row's window,
// or the list's toolbar), run in a panel inside that window (A-4854) with its arguments as a generated form, an
// inline confirmation for one that disrupts or destroys, and its answer right below, shown as the schema says: lines, a table, named fields, a file to save, a candidate staged, a job
// followed to its end, or a stream as it comes.

/** The actions a place offers: a row's window offers row and either; a list or a singleton, object and either. */
export function actionsFor(o: ObjectMeta, where: 'row' | 'object'): ActionMeta[] {
  return (o.actions ?? []).filter((a) => a.scope === 'either' || a.scope === where);
}

const target = (o: ObjectMeta, sel: string | undefined, a: ActionMeta) => (sel && o.kind !== 'singleton' ? `${rowPath(o.path, sel)}/action/${encodeURIComponent(a.name)}` : `/rest${o.path}/action/${encodeURIComponent(a.name)}`);

/** The menu entries of a list of actions: plain names, the ones that disrupt or destroy last after a divider, in the danger colour. */
export function menuEntries(menu: ActionMeta[], perms: string[] | undefined, open?: string): MenuEntry[] {
  const first = menu.findIndex(isDestructive);
  return menu.map((a, i) => ({ key: a.name, label: plainName(a), title: a.help, danger: isDestructive(a), disabled: blockedReason(a, perms), on: open === a.name, divider: first > 0 && i === first }));
}

export function ActionStrip({ o, where, sel, onRun, except, hide = [], open, perms }: { o: ObjectMeta; where: 'row' | 'object'; sel?: string; onRun: (a: ActionMeta) => void; except?: string | string[]; hide?: string[]; open?: string; perms?: string[] }) {
  const skip = Array.isArray(except) ? except : except ? [except] : [];
  const list = actionsFor(o, where).filter((a) => !skip.includes(a.name) && !hide.includes(a.name));
  if (!list.length) return null;
  const { button, menu } = stripOf(list);
  const byName = (k: string) => list.find((a) => a.name === k);
  const why = button ? blockedReason(button, perms) : undefined;
  return (
    <div className="fw-actions" data-testid="action-strip" data-where={where}>
      {button && (
        <Button
          size="small"
          danger={isDestructive(button)}
          onClick={() => !why && onRun(button)}
          title={why ?? button.help}
          aria-disabled={why ? true : undefined}
          data-testid="action"
          data-action={button.name}
          data-primary={list.length > 1 && !isDestructive(button) ? 'yes' : undefined}
          aria-pressed={open === button.name}
          type={open === button.name ? 'primary' : 'default'}
          ghost={open === button.name}
        >
          {plainName(button)}
          {why && <span className="fw-uis-sr">{`. ${why}`}</span>}
        </Button>
      )}
      {menu.length > 0 && (
        <MenuButton
          label={t('action.more')}
          ariaLabel={t('action.more.aria')}
          testid="action-more"
          entries={menuEntries(menu, perms, open)}
          pressed={menu.some((a) => a.name === open)}
          onPick={(k) => {
            const a = byName(k);
            if (a) onRun(a);
          }}
        />
      )}
    </div>
  );
}

interface JobDoc {
  id: string;
  state: string;
  progress?: { done: number; total?: number; unit?: string; text?: string };
  lines?: string[];
  result?: Record<string, unknown>;
  problems?: Problem[];
  cancellable?: boolean;
}

/** The paging an answer's table is driven by, when the action pages on the box (A-4661). */
interface Paging {
  offset: number;
  limit: number;
  filter: string;
  /** The cursors of the pages before this one, for Previous; the last is this page's. */
  cursors: string[];
}

/** The paging arguments an action declares, by what each is to the table. */
export function pagingArgs(a: ActionMeta): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of a.args ?? []) if (f.paging) out[f.paging] = f.name;
  return out;
}

/** The answer of an action, as the schema says to show it: typed by its declared parts, never JSON text (A-4662). */
export function Answer({ a, out, paging, onPage }: { a: ActionMeta; out: Record<string, unknown>; paging?: Paging; onPage?: (p: { dir: 'first' | 'prev' | 'next'; limit: number; filter: string }) => void }) {
  // A file: the core gives a ticket for this session, a path of the UI itself, never a link built from text.
  const file = (out.href ? out : (out.file as Record<string, unknown> | undefined)) as Record<string, unknown> | undefined;
  if (file && typeof file.href === 'string' && file.href.startsWith('/rest/download/')) {
    return (
      <div data-testid="action-file">
        <a href={file.href} download={typeof file.name === 'string' ? file.name : true}>
          {t('action.download', { name: String(file.name ?? ''), size: String(file.size ?? '') })}
        </a>
        {typeof file.sha256 === 'string' && (
          <div className="fw-note">
            sha256 <Text value={file.sha256} mono />
          </div>
        )}
      </div>
    );
  }
  const returns = a.returns ?? [];
  if (a.shows === 'lines') {
    const v = out[a['shows-key'] || 'lines'];
    const lines = Array.isArray(v) ? v.map((x) => wordsOf(x)) : typeof v === 'string' ? v.split('\n') : [];
    return (
      <pre className="fw-lines" data-testid="action-lines">
        <Text value={lines.join('\n')} untrusted />
      </pre>
    );
  }
  if (a.shows === 'table') {
    const key = a['shows-key'] || 'rows';
    const v = out[key];
    const rows = Array.isArray(v) ? v : [];
    const declared = returns.find((r) => r.name === key)?.type;
    // A row that is a word is one column, named by the declaration's first column, never a column per character.
    const column = a.columns?.length === 1 ? a.columns[0] : 'value';
    const fields: StatusMeta[] | undefined =
      declared?.kind === 'list' && declared.elem?.kind === 'record'
        ? declared.elem.fields
        : a.columns?.length && rows.some((r) => r && typeof r === 'object')
          ? a.columns.map((name) => ({ name, type: { kind: 'json' } }))
          : declared?.kind === 'list' && declared.elem && declared.elem.kind !== 'json'
            ? [{ name: column, type: declared.elem }]
            : undefined;
    const pa = pagingArgs(a);
    const total = typeof out.total === 'number' ? out.total : undefined;
    const next = a['page-next'] ? out[a['page-next']] : undefined;
    const others = Object.fromEntries(Object.entries(out).filter(([k]) => k !== key && k !== 'total' && k !== a['page-next']));
    return (
      <>
        <PagedTable
          rows={rows}
          column={column}
          fields={fields}
          server={
            paging && onPage && (pa.offset || pa.after)
              ? { total, offset: paging.offset, limit: paging.limit, filter: paging.filter, filterable: !!pa.filter, more: pa.after ? next !== undefined && next !== null && next !== '' : undefined, back: pa.after ? paging.cursors.length > 0 : undefined, page: onPage }
              : undefined
          }
        />
        {Object.keys(others).length > 0 && <RecordView value={others} fields={returns} />}
      </>
    );
  }
  return (
    <div data-testid="action-fields">
      <RecordView value={out} fields={returns} />
    </div>
  );
}

const CHUNK = 4 << 20;

function toBase64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

/** The arguments a person fills in: not the paging ones a table drives, nor an upload's chunks (A-4661). */
export function formArgs(a: ActionMeta): FieldMeta[] {
  return (a.args ?? []).filter((f) => !f.paging && !(a.upload && ['offset', 'data', 'done', 'sha256'].includes(f.name)));
}

/** Whether a field is drawn: its conditions hold, and it is common, Show advanced is on, or it holds a value. */
export const drawn = (f: FieldMeta, values: Row, o: ObjectMeta, showAdv: boolean) => shown(f, values, o) && (!f.advanced || showAdv || isSet(values[f.name]));

/**
 * An action's arguments as a form (A-4854): label, control and one short line each, the common ones first and the
 * advanced ones behind the panel's switch. Pure, so the reach test draws it as the panel does.
 */
export function ActionForm({ a, path, edited, onEdit, showAdv, stateOf, winId }: { a: ActionMeta; path: string; edited: Row; onEdit: (n: string, v: unknown) => void; showAdv: boolean; stateOf: (f: FieldMeta) => FieldState; winId: string | number }) {
  const fields = formArgs(a);
  const o: ObjectMeta = { path, title: a.name, help: '', kind: 'singleton', fields };
  const vis = fields.filter((f) => drawn(f, edited, o, showAdv));
  const order = [...vis.filter((f) => !f.advanced), ...vis.filter((f) => f.advanced)];
  return (
    <div className="fw-action-form" data-testid="action-form">
      {order.map((f) => (
        <FieldRow key={f.name} f={f} stored={{}} edited={edited} onEdit={onEdit} isNew state={stateOf(f)} winId={winId} hint />
      ))}
    </div>
  );
}

/** How many of an action's arguments Show advanced adds. */
export function advancedCount(a: ActionMeta, path: string, edited: Row): number {
  const fields = formArgs(a);
  const o: ObjectMeta = { path, title: a.name, help: '', kind: 'singleton', fields };
  return fields.filter((f) => f.advanced && shown(f, edited, o) && !isSet(edited[f.name])).length;
}

/**
 * One action, run inside the window it belongs to (A-4854): its arguments, an inline confirmation for one that
 * disrupts or destroys, Run and Stop, and its answer right below, typed: never a dialog over the desktop. A tool's
 * run is its window's own panel, always there; any other action's opens in the window where it was pressed and
 * closes back to its button.
 */
export function ActionPanel({ o, a, sel, initial, onClose, primary, winId }: { o: ObjectMeta; a: ActionMeta; sel?: string; initial?: Row; onClose?: () => void; primary?: boolean; winId: string | number }) {
  const args = formArgs(a);
  const allArgs = a.args ?? [];
  const pa = pagingArgs(a);
  const switchId = useId();
  const [paging, setPaging] = useState<Paging>({ offset: 0, limit: 100, filter: '', cursors: [] });
  // Arguments another window filled in (a capture's filter, a kill's addresses), shown for review before Run.
  const [edited, setEdited] = useState<Row>(() => Object.fromEntries(Object.entries(initial ?? {}).filter(([k, v]) => v !== undefined && allArgs.some((f) => f.name === k))));
  const [showAdv, setShowAdv] = useState(false);
  const [confirming, setConfirming] = useState(false);
  // Run, Stop, done (A-4910): busy while a run goes or is being stopped.
  const [rs, setRs] = useState<RunState>('idle');
  const step = (e: RunEvent) => setRs((cur) => nextRun(cur, e));
  const busy = rs === 'running' || rs === 'stopping';
  const [problems, setProblems] = useState<Problem[]>([]);
  const [out, setOut] = useState<Record<string, unknown> | null>(null);
  const [job, setJob] = useState<JobDoc | null>(null);
  // What the run's stream said, read as it came, bounded (A-4916); a new version draws it again.
  const live = useRef<Live>(newLive());
  const [, setVersion] = useState(0);
  const frame = useRef(0);
  const redraw = () => {
    if (frame.current) return;
    frame.current = requestAnimationFrame(() => {
      frame.current = 0;
      setVersion((v) => v + 1);
    });
  };
  // The name this run is interrupted by (A-4911), and the stream's own abort.
  const name = useRef('');
  // The live traffic table the core sends beside the text lines.
  const [table, setTable] = useState<TrafficTable | null>(null);
  const [ran, setRan] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const abort = useRef<AbortController | null>(null);
  const nextCursor = useRef<string | undefined>(undefined);
  const stop = useRef(false);
  const root = useRef<HTMLElement>(null);
  const result = useRef<HTMLDivElement>(null);
  const formBody = useRef<HTMLDivElement>(null);
  // A tool's form taller than half its window (Show advanced on a short window): the window body scrolls, and the
  // results then take the whole of the window's height below the form, so once scrolled to they fill it, with the
  // table the one scroll area in sight (A-4917).
  const [tall, setTall] = useState(false);
  useEffect(() => {
    if (!primary || typeof ResizeObserver === 'undefined') return;
    const holder = root.current?.closest('.ant-tabs-body-holder') as HTMLElement | null;
    const body = formBody.current;
    if (!holder || !body) return;
    const check = () => setTall(body.offsetHeight > holder.clientHeight * 0.55);
    const ro = new ResizeObserver(check);
    ro.observe(holder);
    ro.observe(body);
    check();
    return () => ro.disconnect();
  }, [primary]);
  useEffect(() => {
    stop.current = false;
    // Closing the window ends its run: the stream goes, and the core ends the run as a caller that goes (A-4914).
    return () => {
      stop.current = true;
      abort.current?.abort();
      if (frame.current) cancelAnimationFrame(frame.current);
    };
  }, []);
  // A candidate result stages into this session's candidate: the argument is filled in, not asked for.
  const needsCandidate = a.result === 'candidate' && allArgs.some((f) => f.name === 'candidate');

  const body = async (pg: Paging = paging): Promise<Record<string, unknown>> => {
    const b: Record<string, unknown> = {};
    for (const f of allArgs) if (!f.paging && edited[f.name] !== undefined && edited[f.name] !== null && edited[f.name] !== '') b[f.name] = edited[f.name];
    if (pa.limit) b[pa.limit] = pg.limit;
    if (pa.offset && pg.offset > 0) b[pa.offset] = pg.offset;
    if (pa.after && pg.cursors.length) b[pa.after] = pg.cursors[pg.cursors.length - 1];
    if (pa.filter && pg.filter.trim()) b[pa.filter] = pg.filter.trim();
    if (needsCandidate) b.candidate = await ensureCandidate();
    return b;
  };

  const followJob = async (id: string) => {
    while (!stop.current) {
      const j = (await get<{ job: JobDoc }>(`/rest/job/${encodeURIComponent(id)}`, { background: true })).job;
      setJob(j);
      if (j.state !== 'running') {
        if (j.result) setOut(j.result);
        if (j.problems?.length) setProblems(j.problems);
        return;
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
  };

  const runStream = async (b: Record<string, unknown>) => {
    abort.current = new AbortController();
    name.current = runName();
    const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/x-ndjson', 'X-Flintwall-Run': name.current };
    const csrf = csrfToken();
    if (csrf) headers['X-Flintwall-CSRF'] = csrf;
    const r = await fetch(`${target(o, sel, a)}?stream=1`, { method: 'POST', body: JSON.stringify(b), headers, credentials: 'same-origin', signal: abort.current.signal });
    if (!r.ok || !r.body) {
      const text = await r.text();
      let msg = text;
      let probs: Problem[] | undefined;
      try {
        const j = JSON.parse(text);
        probs = Array.isArray(j.problems) && j.problems.length ? j.problems : undefined;
        msg = (j.problems ?? []).map((p: Problem) => p.message).join('; ') || j.detail || text;
      } catch {
        /* text */
      }
      throw new ApiError(r.status, probs ?? [{ message: msg }], msg);
    }
    const rd = r.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await rd.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl: number;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        if (!line.trim()) continue;
        const m = JSON.parse(line) as StreamMsg & { result?: Record<string, unknown>; error?: Problem };
        if (typeof m.text === 'string' || m.name) {
          feed(live.current, o.path, m);
          redraw();
        }
        if ((m as { table?: unknown }).table !== undefined) setTable(readTable((m as { table?: unknown }).table));
        if (m.result) setOut(m.result);
        if (m.error) setProblems([m.error]);
      }
    }
  };

  const runUpload = async (b: Record<string, unknown>) => {
    if (!file) throw new ApiError(400, [{ message: t('action.upload.none') }], t('action.upload.none'));
    const data = new Uint8Array(await file.arrayBuffer());
    const sha = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', data)))
      .map((x) => x.toString(16).padStart(2, '0'))
      .join('');
    let last: Record<string, unknown> = {};
    for (let off = 0; off < data.length || off === 0; off += CHUNK) {
      const end = Math.min(data.length, off + CHUNK);
      const done = end >= data.length;
      const chunk = { ...b, offset: off, data: toBase64(data.subarray(off, end)), done, ...(done ? { sha256: sha } : {}) };
      last = await post<Record<string, unknown>>(target(o, sel, a), chunk);
      setJob({ id: '', state: 'running', progress: { done: end, total: data.length, unit: 'bytes' } });
      if (done) break;
    }
    setJob(null);
    setOut(last);
  };

  // Whether the run shown asked for names: what it was sent with, not what the form says now.
  const [ranDns, setRanDns] = useState(false);
  const run = async (pg: Paging = { ...paging, offset: 0, cursors: [] }) => {
    // The answer is in sight as it comes: the window scrolls to it once a run starts (A-4855).
    setTimeout(() => result.current?.scrollIntoView?.({ block: 'start', behavior: 'smooth' }), 150);
    if (busy) return;
    setConfirming(false);
    step('run');
    setRan(true);
    setProblems([]);
    live.current = newLive();
    setVersion((v) => v + 1);
    setTable(null);
    setOut(null);
    setJob(null);
    setPaging(pg);
    try {
      const b = await body(pg);
      setRanDns(b['use-dns'] === true || b['use-dns'] === 'yes');
      let answer: Record<string, unknown> | undefined;
      if (a.upload) await runUpload(b);
      else if (a.run === 'stream') await runStream(b);
      else {
        const ans = await request<Record<string, unknown>>('POST', target(o, sel, a), { body: b });
        const j = ans.data?.job as JobDoc | undefined;
        if (ans.status === 202 && j?.id) await followJob(j.id);
        else setOut((answer = ans.data ?? {}));
        // The cursor that names the next page, kept for Next.
        if (pa.after && a['page-next']) nextCursor.current = answer?.[a['page-next']] as string | undefined;
      }
      if (a.result === 'candidate') {
        const id = (answer?.candidate as string | undefined) ?? (b.candidate as string | undefined);
        if (id) adoptCandidate(id);
        void refreshPending();
      }
      if (!a['read-only']) dataChanged(o.path);
    } catch (e) {
      if (e instanceof ApiError) setProblems(e.problems.length ? e.problems : [{ message: e.message }]);
      else if (!(e instanceof DOMException && e.name === 'AbortError')) setProblems([{ message: e instanceof Error ? e.message : String(e) }]);
    } finally {
      name.current = '';
      step('end');
    }
  };

  // Run, or for an action that disrupts or destroys, the inline confirmation first.
  const press = () => (a.impact ? setConfirming(true) : void run());

  // An action with nothing to fill in and nothing to confirm runs as it is pressed: its panel is its answer.
  const nothingToAsk = args.length === 0 && !a.upload && !a.impact && !primary;
  useEffect(() => {
    if (nothingToAsk) void run();
    else if (args.length === 0 && !a.upload && a.impact && !primary) setConfirming(true);
    // Shown where it opened: scrolled to, as the window may be long. A tool's own panel is the window's top: left as it is.
    if (!primary) root.current?.scrollIntoView?.({ block: 'nearest' });
  }, []); // once, as the panel opens

  // The table's Previous, Next, page size and filter: the same action run again with its paging arguments.
  const onPage = (p: { dir: 'first' | 'prev' | 'next'; limit: number; filter: string }) => {
    const base: Paging = { ...paging, limit: p.limit, filter: p.filter };
    if (p.dir === 'first') return void run({ ...base, offset: 0, cursors: [] });
    if (pa.after) {
      const cursors = p.dir === 'next' ? (nextCursor.current ? [...paging.cursors, nextCursor.current] : paging.cursors) : paging.cursors.slice(0, -1);
      return void run({ ...base, cursors });
    }
    const offset = p.dir === 'next' ? paging.offset + p.limit : Math.max(0, paging.offset - p.limit);
    return void run({ ...base, offset });
  };

  // Stop: this window's run alone, at once, with no question (A-4910). A stream is interrupted by its name, as Ctrl-C,
  // so it ends with what it has, ping's summary among it; if the core does not know the name (a run that has not
  // started yet, or an older core), the stream is dropped, which ends the run too. A job is cancelled.
  const cancel = async () => {
    if (!busy) return;
    step('stop');
    if (job?.id) {
      await post(`/rest/job/${encodeURIComponent(job.id)}/cancel`, {}).catch(() => {});
      return;
    }
    const n = name.current;
    const ctl = abort.current;
    if (a.run === 'stream' && n) {
      const ok = await post(`/rest/stream/${encodeURIComponent(n)}/interrupt`, {}).then(
        () => true,
        () => false,
      );
      if (ok) {
        // A run that does not end once asked (a program that ignores the interrupt) is dropped after a while.
        setTimeout(() => {
          if (name.current === n) ctl?.abort();
        }, 8000);
        return;
      }
    }
    ctl?.abort();
  };

  const fieldProblem = (n: string) => problems.filter((p) => p.field === n).map((p) => p.message).join('; ') || undefined;
  const general = problems.filter((p) => !p.field || !args.some((f) => f.name === p.field));
  const pct = job?.progress?.total ? Math.min(100, Math.round((job.progress.done / job.progress.total) * 100)) : undefined;
  const nAdv = advancedCount(a, o.path, edited);
  const typed = typedTool(o.path) && a.name === 'run';
  const stoppable = !!(job?.cancellable || a.run === 'stream' || a.cancel);
  const control = runControl(rs, stoppable);
  const lines = keptLines(live.current);
  const queries = typeof edited.queries === 'number' ? edited.queries : Number(edited.queries) || undefined;
  // Enter in a field runs it, as Run does (A-4915).
  const onKey = (e: KeyboardEvent) => {
    if (!enterRuns({ key: e.key, shiftKey: e.shiftKey, ctrlKey: e.ctrlKey, altKey: e.altKey, metaKey: e.metaKey, isComposing: e.nativeEvent.isComposing, defaultPrevented: e.defaultPrevented, target: e.target as HTMLInputElement }, busy || confirming)) return;
    e.preventDefault();
    press();
  };
  const title = primary ? o.title : a.name;

  return (
    <section ref={root} className={`fw-card fw-actpanel${primary ? ' fw-actpanel-primary' : ''}${tall ? ' fw-actpanel-tall' : ''}`} data-testid="action-panel" data-action={a.name} data-busy={busy ? 'yes' : 'no'} aria-label={t('action.panel', { action: a.name })}>
      <header className="fw-card-head">
        <h3 className={primary ? undefined : 'fw-mono'}>{title}</h3>
        <AdvancedToggle n={nAdv} on={showAdv} onChange={setShowAdv} id={switchId} />
        {onClose && (
          <Button size="small" type="text" onClick={onClose} aria-label={t('action.close.named', { action: a.name })} data-testid="action-close" icon={<CloseOutlined />} />
        )}
      </header>
      <div className="fw-card-body" ref={formBody}>
        {/* A tool's own run: the window says what the tool does above it, so the run's help is not said twice. */}
        {a.help && !primary && <p className="fw-note fw-actpanel-help">{a.help}</p>}
        {a.guard && <Alert type="warning" showIcon title={t(a.guard === 'login' ? 'form.guard.login' : a.guard === 'addon' ? 'form.guard.addon' : 'form.guard.secrets', { guard: a.guard })} />}
        <div onKeyDown={onKey} className="fw-actpanel-fields">
        <ActionForm
          a={a}
          path={o.path}
          edited={edited}
          onEdit={(n, v) => setEdited((e) => ({ ...e, [n]: v }))}
          showAdv={showAdv}
          stateOf={(f) => ({ problem: fieldProblem(f.name), readOnly: needsCandidate && f.name === 'candidate' ? t('action.candidate.auto') : undefined })}
          winId={`${winId}-act-${a.name}`}
        />
        </div>
        {a.upload && (
          <label className="fw-field">
            <span className="fw-field-label">{t('action.upload.file')}</span>
            <input type="file" data-testid="action-file-input" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          </label>
        )}
        {confirming ? (
          <div className="fw-confirm-bar" role="alert" data-testid="action-confirm" data-impact={a.impact}>
            <span>{t(a.impact === 'destroys' ? 'action.confirm.destroys' : 'action.confirm.disrupts')}</span>
            <Space wrap>
              <Button size="small" type="primary" danger onClick={() => void run()} data-testid="action-confirm-run">
                {t('action.confirm.run', { action: a.name })}
              </Button>
              <Button size="small" onClick={() => (args.length === 0 && onClose ? onClose() : setConfirming(false))} data-testid="action-confirm-cancel">
                {t('common.cancel')}
              </Button>
            </Space>
          </div>
        ) : (
          <div className="fw-actpanel-buttons">
            {control === 'stop' ? (
              // Run turns into Stop in its place while the run goes (A-4910).
              <Button size="small" type="primary" danger icon={<StopOutlined />} loading={rs === 'stopping'} onClick={() => void cancel()} data-testid="action-stop" data-state={rs} title={t('action.stop.help')}>
                {rs === 'stopping' ? t('action.stopping') : t('action.stop')}
              </Button>
            ) : (
              <Button size="small" type="primary" danger={a.impact === 'destroys'} loading={control === 'busy'} onClick={press} data-testid="action-run">
                {control === 'again' ? t('action.run.again') : t('action.run')}
              </Button>
            )}
            <CopyCLI lines={() => [cliForAction(o, a, sel, edited, refName)]} />
          </div>
        )}
      </div>
      {(ran || job || lines.length > 0 || general.length > 0) && (
        <div ref={result} className="fw-actpanel-result" data-testid="action-result" aria-live="polite">
          {job && (
            <div className="fw-job" data-testid="action-job" data-state={job.state}>
              <div className="fw-job-bar" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={t('action.progress')}>
                <div className="fw-job-fill" style={{ width: `${pct ?? (job.state === 'running' ? 30 : 100)}%` }} />
              </div>
              <span className="fw-note">
                {t('action.job', { state: job.state, done: String(job.progress?.done ?? 0), total: job.progress?.total ? `/${job.progress.total}` : '', unit: job.progress?.unit ?? '' })}
                {job.progress?.text ? ` ${job.progress.text}` : ''}
              </span>
              {job.lines?.length ? (
                <pre className="fw-lines">
                  <Text value={job.lines.join('\n')} untrusted />
                </pre>
              ) : null}
            </div>
          )}
          {general.length > 0 && <Alert type="error" showIcon data-testid="action-problems" title={general.map((p) => [p.code, p.message].filter(Boolean).join(': ')).join('\n')} />}
          {trafficTool(o.path) && a.name === 'run' ? (
            <TrafficResult table={table} out={out} running={busy} />
          ) : typed ? (
            <ToolResult path={o.path} live={live.current} out={out} running={busy} queries={queries} dns={ranDns} />
          ) : (
            <>
              {lines.length > 0 && (
                <pre className="fw-lines" data-testid="action-stream">
                  <Text value={lines.join('\n')} untrusted />
                </pre>
              )}
              {out && <Answer a={a} out={out} paging={paging} onPage={onPage} />}
              {ran && !busy && !out && !lines.length && !general.length && !job && <p className="fw-note" data-testid="action-done">{t('action.done')}</p>}
            </>
          )}
        </div>
      )}
    </section>
  );
}

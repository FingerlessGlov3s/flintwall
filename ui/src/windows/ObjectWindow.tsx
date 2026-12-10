import { Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Alert, App, Button, Modal, Space, Switch, Tabs } from 'antd';
import { useSession } from '../api/session';
import { ApiError, get, patch, post, rowPath, type Problem } from '../api/client';
import { candidateStore, ensureCandidate, refreshPending, useCandidate, useSchema } from '../api/stores';
import { refName, useRefVersion } from '../api/refs';
import { cliForSave } from '../schema/cli';
import { afterSave, changes, effective, secretInfo, trimmedCredentials } from '../schema/form';
import type { ActionMeta, FieldMeta, ObjectMeta, Row, StatusMeta } from '../schema/types';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { wm } from '../wm/store';
import { ActionPanel, ActionStrip, actionsFor } from './Actions';
import { dataChanged, onDataChanged } from './bus';
import { CopyCLI } from './CopyCLI';
import { FormView, guardText, SHOW_ADVANCED, type FieldState } from './Form';
import { ToolStatus } from './ToolResult';
import { useSeen } from './live';
import { useLive } from '../api/useLive';
import { openFirewall } from './open';
import { SessionsTab, firewallTerm } from './Sessions';
import { StatusValue, StatusView, viewShows } from './StatusView';
import { Spark, trafficSeries, type Sample } from './Traffic';
import { hasRates, LiveRates } from '../special/traffic/LiveRates';
import { InterfaceTools } from '../special/hooks';
import { ZoneTools } from '../special/rules/ZoneTools';
import { statusReply } from '../api/statusreply';
import { showField, useFocusField } from '../search/focus';
import { sections } from '../schema/form';
import { setUnsaved } from '../shell/esc';
import { statusPanel } from '../statuspanels/panels';
import { IfaceStatus } from '../statuspanels/panels';
import { setRowTitle } from '../wm/titles';
import { rowSummary } from './rowsummary';
import { madeBy } from './madeby';
import { hasSelector } from './selector';
import { PEER_PATH, PeersSummary, PeersTab, TUNNEL_PATH, usePeerStats } from './peers';
import { IfaceEditButton, IfaceSettingsNote, useIfaceEdit } from './IfaceSettings';
import { fromIface } from './ifaceedit';

/** A tool's window opened with its run filled in (a right-click's Ping): the action, and its arguments (A-4364). */
export function actionFill(fill: string | undefined): { action: string; args: Row } | null {
  if (!fill) return null;
  try {
    const j = JSON.parse(fill);
    if (typeof j?.action !== 'string' || !j.args || typeof j.args !== 'object') return null;
    return { action: j.action, args: j.args as Row };
  } catch {
    return null;
  }
}

const pathOf = (o: ObjectMeta, row: string) => (o.kind === 'singleton' ? `/rest${o.path}` : rowPath(o.path, row));

/** ?view=effective's row: each field's value and where it came from, and who published the row. */
interface EffRow {
  id: string;
  owner?: string;
  fields?: Record<string, { value: unknown; provenance: string }>;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** A filled-in row's values, only those the object has as fields, and none that is empty. */
export function fillValues(o: ObjectMeta, fill: string): Row {
  try {
    const v = JSON.parse(fill) as Record<string, unknown>;
    const names = new Set((o.fields ?? []).map((f) => f.name));
    return Object.fromEntries(Object.entries(v).filter(([k, x]) => names.has(k) && x !== undefined && x !== null && x !== '' && !(Array.isArray(x) && x.length === 0)));
  } catch {
    return {};
  }
}

/** Reads a row from the candidate, falling back to the running config when the candidate has gone. */
async function readRow(url: string): Promise<Row> {
  const id = candidateStore.get().id;
  try {
    return await get<Row>(url, id ? { candidate: id } : {});
  } catch (e) {
    if (!(id && e instanceof ApiError && e.status === 404 && e.code() === 'E-CANDIDATE')) throw e;
    if (candidateStore.get().id === id) candidateStore.set({ id: '', pending: 0 });
    return get<Row>(url);
  }
}

/**
 * The status fields a collapsed section's open condition reads, such as a rule's stateless (A-4768): read once when
 * the window opens a row, and again when the row changes, never polled.
 */
function useOpenStatus(o: ObjectMeta, row: string, on: boolean, version: unknown): Row {
  const [st, setSt] = useState<Row>({});
  const names = (o.collapsed ?? []).flatMap((c) => (c['open-when'] ?? []).map((w) => w.field)).filter((n) => (o.status ?? []).some((s) => s.name === n));
  const want = on && names.length > 0 && !o.view;
  useEffect(() => {
    if (!want) return;
    let stop = false;
    get<Record<string, unknown>>(`${pathOf(o, row)}/status`, { background: true })
      .then((out) => {
        if (stop) return;
        const s = statusReply(out);
        setSt(Object.fromEntries(names.filter((n) => n in s).map((n) => [n, s[n]])));
      })
      .catch(() => {});
    return () => {
      stop = true;
    };
  }, [o, row, want, version]); // names follows o
  return st;
}

/** The live status of one row, polled once a second while the window is seen and a tab that shows it is open. */
function useRowStatus(o: ObjectMeta, row: string, on: boolean) {
  const want = on && (o.status ?? []).length > 0 && !o.view;
  // Pushed while the event socket is open, polled at 1 s while not (A-4737).
  const live = useLive<Record<string, unknown>>(want ? `${pathOf(o, row)}/status` : null, want, 1000);
  const st = useMemo(() => (live.v ? statusReply(live.v) : null), [live.v]);
  const samples = useRef<Sample[]>([]);
  const last = useRef<Record<string, unknown> | null>(null);
  last.current = st;
  const [, bump] = useState(0);
  // The Traffic tab's samples are one a second whether or not a value changed: a pushed value that did not change
  // is not sent again, and is still the value now.
  useEffect(() => {
    if (!want) return;
    const take = () => {
      if (!last.current) return;
      samples.current = [...samples.current.slice(-299), { at: Date.now(), values: last.current }];
      bump((n) => n + 1);
    };
    const id = setInterval(take, 1000);
    return () => clearInterval(id);
  }, [want]);
  return { st, err: live.err, samples: samples.current };
}

function TrafficTab({ o, samples }: { o: ObjectMeta; samples: Sample[] }) {
  const series = trafficSeries(o.status ?? [], samples);
  return (
    <div className="fw-traffic" data-testid="traffic-tab">
      <p className="fw-note">{t('traffic.since-open')}</p>
      {series.length === 0 && <Alert type="info" showIcon title={t('traffic.none')} />}
      {series.map((s) => (
        <div key={s.label} className="fw-traffic-row" data-testid="traffic-series" data-name={s.label}>
          <span className="fw-mono">{s.label}</span>
          <Spark points={s.points} unit={s.unit} />
          <span className="fw-mono" data-testid="traffic-now">
            {s.now}
          </span>
        </div>
      ))}
    </div>
  );
}

interface LogLine {
  id?: string;
  time?: string;
  severity?: string;
  topic?: string;
  event?: string;
  message?: string;
  object?: string;
}

function LogTab({ o, sel, on }: { o: ObjectMeta; sel: string; on: boolean }) {
  const { byPath } = useSchema();
  const log = byPath.get('/log');
  const [lines, setLines] = useState<LogLine[] | null>(null);
  const [err, setErr] = useState('');
  const object = sel || o.path;
  useEffect(() => {
    if (!on || !log) return;
    let stop = false;
    const tick = async () => {
      try {
        const out = await get<{ rows: LogLine[] }>(`/rest/log?object=${encodeURIComponent(object)}&limit=100`, { background: true });
        if (!stop) {
          setLines(out.rows ?? []);
          setErr('');
        }
      } catch (e) {
        if (!stop) setErr(e instanceof Error ? e.message : String(e));
      }
    };
    void tick();
    const id = setInterval(() => void tick(), 2000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [on, object, log]);
  if (!log) return <Alert type="info" showIcon title={t('log.none')} />;
  const sev = log.status?.find((s) => s.name === 'severity');
  return (
    <div className="fw-logtab" data-testid="log-tab">
      <p className="fw-note">{t('log.about', { object })}</p>
      {err && <Alert type="warning" showIcon title={err} />}
      {lines && lines.length === 0 && <div className="fw-empty">{t('log.empty')}</div>}
      <div className="fw-log-lines">
        {(lines ?? []).map((l, i) => (
          <div key={l.id ?? i} className="fw-log-line" data-testid="log-line">
            <span className="fw-mono">{l.time}</span> {sev ? <StatusValue type={sev.type} value={l.severity} cell /> : <Text value={l.severity} />} <Text value={l.topic} /> <Text value={l.event} /> <Text value={l.message} untrusted />
          </div>
        ))}
      </div>
    </div>
  );
}

/**
 * Whether the log has a line about this row, read once when the window opens: a Log tab for an object the log never
 * mentions is an empty page (A-4982). Not known yet is the same as none, so the tab appears when there is something
 * to show; a read that fails shows it, so the reason is visible.
 */
function useHasLog(o: ObjectMeta, sel: string, on: boolean): boolean {
  const { byPath } = useSchema();
  const has = !!byPath.get('/log');
  const [yes, setYes] = useState(false);
  useEffect(() => {
    setYes(false);
    if (!on || !has) return;
    let stop = false;
    get<{ rows?: LogLine[] }>(`/rest/log?object=${encodeURIComponent(sel || o.path)}&limit=1`, { background: true })
      .then((out) => !stop && setYes((out.rows ?? []).length > 0))
      .catch(() => !stop && setYes(true));
    return () => {
      stop = true;
    };
  }, [on, has, o.path, sel]);
  return yes;
}

/**
 * The Enabled switch, drawn in the window's title bar beside the title (A-4980). It is the object's `disabled` field,
 * inverted: the same field, the same pending change, the same CLI, only drawn in another place. It changes the form's
 * edit, so on a tab that has no Save it waits (the title says where).
 */
function HeaderEnabled({ winId, off, onChange, disabled, why }: { winId: number; off: boolean; onChange: (off: boolean) => void; disabled: boolean; why: string }) {
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  useLayoutEffect(() => setSlot(document.getElementById(`fw-slot-${winId}`)), [winId]);
  if (!slot) return null;
  return createPortal(
    <label className="fw-win-enabled" title={why} data-testid="header-enabled">
      <span>{t('form.enabled')}</span>
      <Switch size="small" checked={!off} disabled={disabled} onChange={(on) => onChange(!on)} aria-label={t('form.enabled')} data-testid="header-enabled-switch" />
    </label>,
    slot,
  );
}

/** A row id: 26 characters of a ULID. */
const ID_RE = /^[0-9A-Z]{26}$/;

// A generated object window: one row's fields, in the schema's groups as sections of General, each with its
// advanced fields behind "Show advanced"; its live status, traffic and log; its actions; and Copy as CLI. A save
// sends only what changed, to this session's candidate (06-webui.md, Object window).
export function ObjectWindow({ object: o, row, winId, fill }: { object: ObjectMeta; row?: string; winId: number; fill?: string }) {
  const { message } = App.useApp();
  const cand = useCandidate();
  const { byPath: schemaByPath } = useSchema();
  const refVersion = useRefVersion();
  const isNew = row === undefined;
  // A row of an object with no key is selected by its id. A window asked for it by its name (a link, a script, a saved
  // layout) finds the row by that name once and goes on by id, so the form, its status and its open conditions read the
  // same row however the window was opened (A-4836).
  const [resolved, setResolved] = useState<string | null>(null);
  const sel = resolved ?? row ?? '';
  const byName = !resolved && !!row && !o.view && !o.key && !ID_RE.test(row) && (o.fields ?? []).some((f) => f.name === 'name');
  const [stored, setStored] = useState<Row>({});
  const [running, setRunning] = useState<Row | null>(null);
  const [eff, setEff] = useState<EffRow | null>(null);
  // A new row another window filled in (a rule from an event): its values are edits for review, staged only when the
  // user adds it, and never committed from here (06-webui.md, Event details).
  const [edited, setEdited] = useState<Row>(() => (isNew && fill ? fillValues(o, fill) : {}));
  const [loadErr, setLoadErr] = useState('');
  const [problems, setProblems] = useState<Problem[]>([]);
  const [advanced, setAdvanced] = useState<Record<string, boolean>>({});
  const [saving, setSaving] = useState(false);
  // An object with nothing to set and nothing to run (the resources) is its status: one tab, Status, with its sentence
  // above it, never a General tab holding only that sentence (A-5163).
  const statusOnly = !isNew && !o.view && !(o.fields ?? []).length && !(o.actions ?? []).length && (o.status ?? []).length > 0;
  const [tab, setTab] = useState(statusOnly ? 'status' : 'general');
  // An action asked for by whoever opened the window, filled in for review: shown once, as the window opens.
  const asked = !isNew ? actionFill(fill) : null;
  // A tool (an object with nothing stored and a run, such as ping) is its run: the window's General tab is the run's
  // form, its Run and Stop, and the result right below, never a dialog over the desktop (A-4854).
  const primary = !isNew && o.kind === 'singleton' && !o.view && !(o.fields ?? []).length ? (o.actions ?? []).find((a) => a.name === 'run') : undefined;
  // A tool's run is stopped by its own Stop, in Run's place (A-4910): the tool's stop, every run of it with a
  // confirmation, is not a button in its window. The API and the CLI keep it.
  const perms = useSession().self?.permissions;
  const stripSkip = primary ? [primary.name, 'stop'] : undefined;
  const [action, setAction] = useState<ActionMeta | null>(() => (asked && asked.action !== primary?.name ? ((o.actions ?? []).find((a) => a.name === asked.action) ?? null) : null));
  const [actionInit, setActionInit] = useState<Row | undefined>(asked && asked.action !== primary?.name ? asked.args : undefined);
  const primaryInit = asked && primary && asked.action === primary.name ? asked.args : undefined;
  // A button pressed again closes its panel; another opens in its place.
  const toggleAction = (a: ActionMeta) => {
    setActionInit(undefined);
    setAction((cur) => (cur?.name === a.name ? null : a));
  };
  const [revealed, setRevealed] = useState<Record<string, unknown> | null>(null);
  const seen = useSeen(winId);
  // A field the search asked for: its tab and its section's advanced fields are opened, then it is shown.
  const [focusField, doneFocus] = useFocusField(winId);
  const formRoot = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!focusField) return;
    setTab('general');
    // Its section opened, and Show advanced on when it is an advanced field (A-4853).
    const sec = sections(o).find((x) => [...x.fields, ...x.advanced].some((f) => f.name === focusField));
    if (sec) setAdvanced((a) => ({ ...a, ['open:' + sec.group]: true, ...(sec.advanced.some((f) => f.name === focusField) ? { [SHOW_ADVANCED]: true } : {}) }));
    const tm = setTimeout(() => {
      if (formRoot.current) showField(formRoot.current, focusField);
      doneFocus();
    }, 80);
    return () => clearTimeout(tm);
  }, [focusField, o]);

  const load = useCallback(async () => {
    if (isNew) return;
    try {
      if (byName) {
        const list = await get<{ rows?: Row[] }>(`/rest${o.path}`, { background: true, ...(cand.id ? { candidate: cand.id } : {}) }).catch(() => null);
        const hit = (list?.rows ?? []).filter((x) => x.name === row);
        // Found by its name: go on by its id. Not found, or not one: go on as asked, so a row that is not there says so.
        setResolved(hit.length === 1 && typeof hit[0].id === 'string' ? hit[0].id : row);
        return;
      }
      if (o.view) {
        setStored(await get<Row>(pathOf(o, sel)));
        setLoadErr('');
        return;
      }
      const url = pathOf(o, sel);
      // The effective row is read first: a row a subsystem made (a lease's address, an addon's route) is there and in no
      // config, so its own read would be a 404 first (A-5263). A row of the config says so in the same answer, and then
      // is read as it is stored.
      const ef0 = await get<EffRow>(`${url}?view=effective`, { background: true }).catch(() => null);
      let r: Row | null = null;
      if (!ef0?.owner) {
        try {
          r = await readRow(url);
        } catch (e) {
          // A row a subsystem published is in the effective view only: it is shown, read-only.
          if (!(e instanceof ApiError && e.status === 404)) throw e;
        }
      }
      const run = candidateStore.get().id && !ef0?.owner ? await get<Row>(url).catch(() => null) : null;
      // A row the list shows from the effective view (an addon's, a lease's) that its own read does not give: found in
      // that list by its id, so the window reads what the list showed and never opens empty (A-5160).
      let ef = ef0;
      if (!r && !ef) {
        const all = await get<{ rows?: EffRow[] }>(`/rest${o.path}?view=effective`, { background: true }).catch(() => null);
        ef = (all?.rows ?? []).find((x) => x.id === sel) ?? null;
      }
      if (!r && ef) r = Object.fromEntries([['id', ef.id], ...Object.entries(ef.fields ?? {}).filter(([, v]) => v.provenance !== 'default').map(([k, v]) => [k, v.value])]);
      if (!r) throw new Error(t('form.no-row', { row: sel }));
      setStored(r);
      setRunning(run);
      setEff(ef);
      setLoadErr('');
    } catch (e) {
      setLoadErr(e instanceof Error ? e.message : String(e));
    }
  }, [o, sel, row, resolved, byName, isNew, cand.id]);
  useEffect(() => {
    void load();
    return onDataChanged((p) => p === o.path && Object.keys(edited).length === 0 && void load());
  }, [load, o.path, edited]);

  // Not by a name that is not yet an id, and not for a row with no selector at all (a new row's form asked for
  // /rest/firewall/rule//status and got a 404): nothing reads a row that has no such selector (A-5192); a singleton is read at its own path, so it passes.
  const hasSel = hasSelector(o, sel); // a singleton has no selector; its status is read at its own path (selector.ts)
  const status = useRowStatus(o, sel, !isNew && hasSel && !byName && seen && (tab === 'status' || tab === 'traffic'));
  // A WireGuard tunnel's peers are a tab of its window and a summary on its Status tab (the Interfaces window lists them all).
  const peersObj = o.path === TUNNEL_PATH ? schemaByPath.get(PEER_PATH) : undefined;
  const tunnel = { id: String(stored.id ?? (ID_RE.test(sel) ? sel : '')), name: String(stored.name ?? (ID_RE.test(sel) ? '' : sel)) };
  const peerStats = usePeerStats(tunnel, !isNew && !!peersObj && !!sel && seen && (tab === 'status' || tab === 'peers'));
  const hasLog = useHasLog(o, sel, !isNew && hasSel && !byName && seen && !o.view);
  const openStatus = useOpenStatus(o, sel, !isNew && hasSel && !byName && seen, stored);
  const rowOwner = eff?.owner;
  // A row of the Interfaces window (the /interface view): where its settings are, and a button that opens them (A-5053).
  const ifaceView = !!o.view && o.path === '/interface' && !isNew;
  const ifEdit = useIfaceEdit(stored, ifaceView && Object.keys(stored).length > 0);
  // An add form the Interfaces window filled in for an interface with no settings row yet says so.
  const createdFor = isNew ? fromIface(fill) : '';
  const managed = useMemo(() => {
    const m: Record<string, string> = {};
    for (const [k, v] of Object.entries(eff?.fields ?? {})) if (v.provenance?.startsWith('managed:')) m[k] = v.provenance.slice(8);
    return m;
  }, [eff]);
  // A row that is not stored has no action that changes it: only the ones that read are offered (A-5263).
  const notForPublished = rowOwner ? actionsFor(o, 'row').filter((a) => !a['read-only']).map((a) => a.name) : [];
  const readOnly = (name: string) => !!managed[name] || !!rowOwner || !!o.view;
  const pending = changes(o, stored, edited, isNew, readOnly);
  const dirty = Object.keys(pending).length > 0;
  // Esc asks before it closes a window with changes not saved (A-4481).
  const nPending = Object.keys(pending).length;
  useEffect(() => {
    setUnsaved(winId, nPending);
    return () => setUnsaved(winId, 0);
  }, [winId, nPending]);
  const fields = o.fields ?? [];
  // The row's summary, for its window's title and the taskbar: kept as the row is read (A-4981).
  useEffect(() => {
    // A row a subsystem made has an id of its own making (dhcp4-...): it is named by its summary as well (A-5263).
    if (!isNew && row && (ID_RE.test(row) || rowOwner)) setRowTitle(o.path, row, rowSummary(o, stored));
  }, [o, row, isNew, stored, refVersion, rowOwner]);
  const disabledField = fields.find((f) => f.name === 'disabled' && f.type.kind === 'bool');
  const disabledOff = disabledField ? ('disabled' in edited ? edited.disabled === true : stored.disabled === undefined ? effective(disabledField, stored) === true : stored.disabled === true) : false;
  const general = problems.filter((p) => !p.field || !fields.some((f) => f.name === p.field));

  const stateOf = (f: FieldMeta): FieldState => {
    const st: FieldState = {};
    if (managed[f.name]) st.managedBy = managed[f.name];
    if (rowOwner) st.readOnly = t('form.published', { owner: madeBy(rowOwner) });
    if (running && !same(running[f.name], stored[f.name]) && !(secretInfo(running[f.name]) && same(secretInfo(running[f.name]), secretInfo(stored[f.name])))) st.running = { value: running[f.name] };
    st.problem = problems.filter((p) => p.field === f.name).map((p) => p.message).join('; ') || undefined;
    return st;
  };

  const save = async () => {
    setSaving(true);
    setProblems([]);
    try {
      const cid = await ensureCandidate();
      const trimmed = trimmedCredentials(o, edited);
      let out: { revealed?: Record<string, unknown> } | undefined;
      if (isNew) {
        out = await post(`/rest${o.path}`, pending, { candidate: cid });
        const s = o.key && typeof pending[o.key] === 'string' ? String(pending[o.key]) : '';
        if (!out?.revealed) wm.close(winId);
        if (s) wm.open({ kind: 'object', path: o.path, row: s });
      } else {
        const sent = edited;
        out = await patch(pathOf(o, sel), pending, { candidate: cid });
        setEdited((now) => afterSave(now, sent));
      }
      // A value the box made and shows once (a generated key, a token) is shown now, and never again.
      if (out?.revealed && Object.keys(out.revealed).length) setRevealed(out.revealed);
      dataChanged(o.path);
      void refreshPending();
      message.success(t('form.saved'));
      if (trimmed.length) message.info(t('form.secret.trimmed', { fields: trimmed.join(', ') }));
    } catch (e) {
      if (e instanceof ApiError) setProblems(e.problems.length ? e.problems : [{ message: e.message }]);
      else setProblems([{ message: e instanceof Error ? e.message : String(e) }]);
    } finally {
      setSaving(false);
    }
  };

  const onEdit = (name: string, v: unknown) => setEdited((e) => ({ ...e, [name]: v }));
  const cliLines = () => {
    if (dirty || isNew) return cliForSave(o, sel, pending, isNew, refName);
    // Nothing changed: the command that makes the row as it stands, as the text export writes it.
    const all: Record<string, unknown> = {};
    for (const f of fields) if (stored[f.name] !== undefined && !secretInfo(stored[f.name])) all[f.name] = stored[f.name];
    return cliForSave(o, sel, all, o.kind !== 'singleton', refName);
  };

  // The tunnel's peer count is the summary's now; the other statuses are the object's own.
  const statusFields: StatusMeta[] = (o.status ?? []).filter((s) => !(peersObj && s.name === 'peer-count'));
  // A row that could not be read at all is its error alone: an empty form beside it reads as a row with nothing set.
  const missing = !isNew && !!loadErr && Object.keys(stored).length === 0 && !byName;
  const Panel = statusPanel(o.path);
  const tabs = [
    {
      key: 'general',
      label: t('form.tab.general'),
      children: (
        <>
          {loadErr && <Alert type="error" showIcon title={loadErr} data-testid="load-error" />}
          {missing ? null : (
            <>
          {o.help && <p className="fw-note">{o.help}</p>}
          {ifaceView && <IfaceSettingsNote e={ifEdit} />}
          {createdFor && <Alert type="info" showIcon title={t('iface.edit.create-note', { name: createdFor })} data-testid="iface-create-note" />}
          {o.guard && <Alert type="warning" showIcon title={t(o.guard === 'login' ? 'form.guard.login' : o.guard === 'addon' ? 'form.guard.addon' : 'form.guard.secrets', { guard: o.guard })} data-testid="object-guard" />}
          {rowOwner && <Alert type="info" showIcon title={t('form.published.long', { owner: madeBy(rowOwner) })} data-testid="row-published" data-owner={rowOwner} />}
          {!isNew && <ActionStrip o={o} where={o.kind === 'singleton' ? 'object' : 'row'} sel={sel} onRun={toggleAction} except={stripSkip} hide={[...(statusFields.length ? ['monitor'] : []), ...notForPublished]} open={action?.name} perms={perms} />}
          {action && (
            <ActionPanel
              key={action.name}
              o={o}
              a={action}
              sel={o.kind === 'singleton' ? undefined : sel}
              initial={actionInit}
              winId={winId}
              onClose={() => {
                setAction(null);
                setActionInit(undefined);
              }}
            />
          )}
          {primary && <ActionPanel key={`primary-${fill ?? ''}`} o={o} a={primary} initial={primaryInit} winId={winId} primary />}
          {o.view ? (
            <>
              {hasRates(o) && <LiveRates st={stored} />}
              <StatusView status={viewShows(statusFields, o.fields)} values={stored} grouped={hasRates(o)} />
            </>
          ) : primary ? null : (
            <FormView o={o} winId={winId} headerFields={disabledField ? ['disabled'] : []} stored={stored} edited={edited} onEdit={onEdit} isNew={isNew} stateOf={stateOf} advanced={advanced} onAdvanced={(g, v) => setAdvanced((a) => ({ ...a, [g]: v }))} context={openStatus} />
          )}
            </>
          )}
        </>
      ),
    },
  ];
  if (!isNew && !o.view && statusFields.length && !missing) {
    const none = status.st !== null && !status.err && !statusFields.some((s) => status.st![s.name] !== undefined);
    tabs.push({
      key: 'status',
      label: t('form.tab.status'),
      children: (
        <div className="fw-status" data-testid="status-tab">
          {statusOnly && loadErr && <Alert type="error" showIcon title={loadErr} data-testid="load-error" />}
          {statusOnly && o.help && <p className="fw-note">{o.help}</p>}
          {status.err && <Alert type="warning" showIcon title={status.err} />}
          {none && <Alert type="info" showIcon title={t('form.status.none')} data-testid="status-none" />}
          {hasRates(o) && <LiveRates st={status.st} />}
          {peersObj && <PeersSummary stats={peerStats} onOpen={() => setTab('peers')} />}
          {primary ? (
            <ToolStatus path={o.path} st={status.st} status={statusFields} />
          ) : Panel ? (
            <>
              {status.st && (
                <Suspense fallback={null}>
                  <Panel st={status.st} status={statusFields} />
                </Suspense>
              )}
              {/* Every field the box reports, one click away under the panel (A-4667). */}
              <details className="fw-status-all" data-testid="status-all">
                <summary>{t('status.all')}</summary>
                <StatusView status={statusFields} values={status.st} config={stored} fields={fields} />
              </details>
            </>
          ) : hasRates(o) && status.st ? (
            // An interface's status as cards (A-5200); what no card shows stays in the list.
            <Suspense fallback={null}>
              <IfaceStatus st={status.st} status={statusFields} config={stored} fields={fields} />
            </Suspense>
          ) : (
            <StatusView status={statusFields} values={status.st} config={stored} fields={fields} grouped={hasRates(o)} />
          )}
        </div>
      ),
    });
    // Only what has a throughput of its own: an interface's, or a peer's receive and send counters. A rule's or a zone's
    // totals are in its Status already (A-4982).
    // The graph of a thing with a rate is in its Status tab; this tab is only for counters with no rate of their own.
    if (!primary && !hasRates(o) && trafficSeries(statusFields, []).some((s) => /^[rt]x-/.test(s.label))) tabs.push({ key: 'traffic', label: t('form.tab.traffic'), children: <TrafficTab o={o} samples={status.samples} /> });
  }
  if (!isNew && peersObj && !missing && sel)
    tabs.push({ key: 'peers', label: peerStats ? t('form.tab.peers.n', { n: peerStats.n }) : t('form.tab.peers'), children: tab === 'peers' ? <PeersTab peers={peersObj} tunnel={tunnel} /> : <></> });
  if (!isNew && !primary && (hasLog || tab === 'log')) tabs.push({ key: 'log', label: t('form.tab.log'), children: <LogTab o={o} sel={sel} on={seen && tab === 'log'} /> });
  // A PPPoE or L2TP client's sessions, one row each: a tab in the client's own window (06-webui.md, Session history).
  const sessions = schemaByPath.get(o.path + '/session');
  if (!isNew && sessions?.view && (o.path === '/interface/pppoe-client' || o.path === '/interface/l2tp-client'))
    tabs.push({ key: 'sessions', label: t('form.tab.sessions'), children: <SessionsTab o={sessions} client={String(stored.name ?? sel)} on={seen && tab === 'sessions'} /> });
  // What the firewall log says about this rule, zone or interface: the Firewall window, filtered (From anywhere).
  const fwTerm = isNew ? '' : firewallTerm(o.path, String(stored.name ?? sel));

  const shownTabs = statusOnly && !missing ? tabs.filter((x) => x.key !== 'general') : tabs;
  const activeTab = shownTabs.some((x) => x.key === tab) ? tab : shownTabs[0].key;
  const onGeneral = tab === 'general';
  const form = !o.view && !primary && !missing;
  const nChanged = Object.keys(pending).length;
  return (
    <div className={`fw-object${primary ? ' fw-tool-window' : ''}`} ref={formRoot} data-testid="object-window" data-path={o.path} data-row={sel}>
      {disabledField && !o.view && (
        <HeaderEnabled
          winId={winId}
          off={disabledOff}
          onChange={(off) => onEdit('disabled', off)}
          disabled={readOnly('disabled') || !onGeneral}
          why={!onGeneral ? t('form.enabled.general') : managed.disabled ? t('form.managed.help', { owner: madeBy(managed.disabled) }) : rowOwner ? t('form.published', { owner: madeBy(rowOwner) }) : [disabledField.help, guardText(disabledField)].filter(Boolean).join('\n')}
        />
      )}
      <Tabs size="small" items={shownTabs} activeKey={activeTab} onChange={setTab} className={`fw-object-tabs${shownTabs.length === 1 ? ' fw-tabs-one' : ''}`} />
      <footer className="fw-object-foot">
        {general.length > 0 && <Alert type="error" showIcon title={general.map((p) => [p.code, p.message].filter(Boolean).join(': ')).join('\n')} data-testid="form-problems" />}
        {/* The form's own buttons, on the tab that is the form; the links to other windows are a group of their own (A-4983). */}
        {form && onGeneral && (
          <Space wrap className="fw-foot-form" data-testid="foot-form">
            <Button size="small" onClick={() => setEdited({})} disabled={!dirty}>
              {t('form.revert')}
            </Button>
            <Button size="small" type="primary" loading={saving} disabled={!dirty || !!rowOwner} onClick={() => void save()} data-testid="form-save">
              {isNew ? t('form.add') : t('form.save')}
            </Button>
            <CopyCLI lines={cliLines} />
          </Space>
        )}
        {ifaceView && ifEdit && (ifEdit.kind === 'row' || ifEdit.kind === 'create') && (
          <Space wrap className="fw-foot-form" data-testid="foot-iface">
            <IfaceEditButton e={ifEdit} />
          </Space>
        )}
        <span className="fw-count">
          {dirty && !onGeneral ? (
            <button type="button" className="fw-link" onClick={() => setTab('general')} data-testid="unsaved-link">
              {t('form.changed.elsewhere', { n: nChanged })}
            </button>
          ) : dirty ? (
            t('form.changed', { n: nChanged })
          ) : (
            ''
          )}
        </span>
        {(o.view && !isNew) || (form && !isNew) ? (
          <span className="fw-foot-links" data-testid="foot-links">
            <InterfaceTools o={o} sel={sel} row={stored} />
            {form && <ZoneTools o={o} row={stored} />}
            {form && fwTerm && (
              <Button size="small" onClick={() => openFirewall({ tab: 'history', query: fwTerm })} data-testid="object-fw-log">
                {t('form.firewall-log')}
              </Button>
            )}
          </span>
        ) : null}
      </footer>
      {revealed && (
        <Modal open title={t('form.revealed.title')} onCancel={() => setRevealed(null)} footer={null}>
          <p>{t('form.revealed.help')}</p>
          <dl className="fw-dl" data-testid="revealed">
            {Object.entries(revealed).map(([k, v]) => (
              <div key={k} className="fw-dl-row">
                <dt>{k}</dt>
                <dd>
                  <Text value={v} mono />
                </dd>
              </div>
            ))}
          </dl>
        </Modal>
      )}
    </div>
  );
}

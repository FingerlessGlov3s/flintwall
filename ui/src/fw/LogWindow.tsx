import { useRuleNav } from './RuleNav';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Button, Input, Modal, Select } from 'antd';
import { CaretRightOutlined, PauseOutlined, ThunderboltOutlined } from '@ant-design/icons';
import { useSchema } from '../api/stores';
import { localTime } from '../schema/status';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { wm } from '../wm/store';
import { columnWidths, rememberColumnWidths } from '../wm/viewopts';
import { useSeen, useCadence } from '../windows/live';
import { StatusValue } from '../windows/StatusView';
import { openCtx, type CtxItem } from '../ctx/registry';
import type { FwCol } from './columns';
import { statusType } from './columns';
import { rangeTimes, SPANS, useFeed } from './data';
import { EventTable } from './EventTable';
import { registerList } from './details';
import type { FwEvent } from './model';
import { registerLines } from './LogLineWindow';
import type { Shown } from './shape';
import { putSavedSearch, useSavedSearches } from './stores';

// The Log window, the first menu item: every line of the box's log, live, with pause, and a search by time, topic,
// severity, object and event, and text (06-webui.md, Special windows: Log). It follows the log by entry id: each
// poll asks for what came after the newest line it has. Scrolling back pauses it, with a count of what has come
// since. One click narrows it to connection events: PPPoE and L2TP drops and reconnects, DHCP leases.

export interface LogState {
  topic: string[];
  severity: string;
  object: string;
  event: string;
  text: string;
  range: string;
  live: boolean;
}

/** The topics of a WAN's connection coming and going. */
export const CONNECTION_TOPICS = ['connection', 'ppp', 'l2tp', 'dhcp-client'];

export function readLogState(arg?: string): LogState {
  let a: Partial<LogState> & { query?: Record<string, string> } = {};
  try {
    a = arg ? JSON.parse(arg) : {};
  } catch {
    /* defaults */
  }
  const q = a.query ?? {};
  const str = (v: unknown, d = '') => (typeof v === 'string' ? v : d);
  return {
    topic: Array.isArray(a.topic) ? a.topic.map(String) : q.topic ? q.topic.split(',') : [],
    severity: str(a.severity, q.severity ?? ''),
    object: str(a.object, q.object ?? ''),
    event: str(a.event, q.event ?? ''),
    text: str(a.text, q.text ?? ''),
    range: str(a.range, 'last:1h'),
    live: a.live !== false,
  };
}

/** The /log filters for a state: every one the view reads, and empty for those not set. */
export function logFilters(s: LogState): Record<string, string> {
  const f: Record<string, string> = { topic: s.topic.join(',') };
  if (s.severity) f.severity = s.severity;
  if (s.object) f.object = s.object;
  if (s.event) f.event = s.event;
  if (s.text) f.text = s.text;
  return f;
}

const LOG = '/log';
const col = (id: string, label: Parameters<typeof t>[0], width: number, render: (e: FwEvent) => React.ReactNode, sort?: (e: FwEvent) => string | number | undefined): FwCol => ({ id, label, width: (d) => (d === 'compact' ? width : Math.round(width * 1.15)), render: (s) => render(s.e), sort });
const raw = (e: FwEvent, k: string) => (e.raw[k] === undefined ? '' : String(e.raw[k]));

export function LogWindow({ winId, arg, width, height }: { winId: number; arg?: string; width: number; height: number }) {
  const { byPath } = useSchema();
  const seen = useSeen(winId);
  const [st, setSt] = useState<LogState>(() => readLogState(arg));
  const put = (p: Partial<LogState>) => setSt((s) => ({ ...s, ...p }));
  useEffect(() => {
    const id = setTimeout(() => wm.setArg(winId, JSON.stringify(st)), 400);
    return () => clearTimeout(id);
  }, [st, winId]);
  const [atTop, setAtTop] = useState(true);
  const [widths, setWidths] = useState<Record<string, number>>(() => columnWidths('log'));
  // The two bars wrap when the window is narrow: the table is given what they leave (A-5007).
  const bars = useRef<HTMLDivElement>(null);
  const [barH, setBarH] = useState(68);
  useEffect(() => {
    const el = bars.current;
    if (!el) return;
    const read = () => setBarH(Math.max(34, el.offsetHeight));
    read();
    const ro = new ResizeObserver(read);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const [byHand, setByHand] = useState(false);
  const paused = byHand || !atTop;
  const [draft, setDraft] = useState({ object: st.object, event: st.event, text: st.text });
  const [saving, setSaving] = useState<string | null>(null);
  const saved = useSavedSearches();
  const filters = useMemo(() => logFilters(st), [st]);
  const cadence = useCadence(winId);
  const feed = useFeed('log', filters, st.range, st.live, paused, seen && byPath.has(LOG), cadence);
  const rows: Shown[] = useMemo(() => feed.events.map((e) => ({ e, repeats: 1 })), [feed.events]);
  useEffect(() => registerList(winId, () => feed.events.filter((e) => raw(e, 'topic') === 'firewall')), [winId, feed.events]);
  useEffect(() => registerLines(winId, () => feed.events.filter((e) => raw(e, 'topic') !== 'firewall')), [winId, feed.events]);

  const sevType = statusType(LOG, 'severity');
  const severities = sevType.values ?? sevType.states?.map((s) => s.value) ?? [];
  const topicsSeen = [...new Set([...CONNECTION_TOPICS, ...feed.events.map((e) => raw(e, 'topic')).filter(Boolean), ...st.topic])].sort();
  // A column with one value on every row says nothing: the program is left out until two differ (A-5007).
  const programs = useMemo(() => new Set(feed.events.map((e) => raw(e, 'program'))), [feed.events]);
  const cols: FwCol[] = [
    // Wide enough for the whole time with its milliseconds, in the monospace font: a time is never cut short.
    col('time', 'fw.col.time', 180, (e) => <span className="fw-mono">{e.time === undefined ? '' : localTime(new Date(e.time).toISOString(), true)}</span>, (e) => e.time),
    col('severity', 'log.col.severity', 84, (e) => <StatusValue type={sevType} value={e.raw.severity} cell />),
    col('topic', 'log.col.topic', 90, (e) => <Text value={raw(e, 'topic')} />),
    ...(programs.size > 1 ? [col('program', 'log.col.program', 96, (e) => <Text value={raw(e, 'program')} />)] : []),
    col('object', 'log.col.object', 120, (e) => <Text value={raw(e, 'object')} untrusted />),
    col('event', 'log.col.event', 110, (e) => <Text value={raw(e, 'event')} />),
    col('message', 'log.col.message', Math.max(260, width - (programs.size > 1 ? 760 : 664)), (e) => <Text value={[raw(e, 'message'), raw(e, 'fields')].filter(Boolean).join('  ')} untrusted />),
  ];
  const narrow: Record<string, (e: FwEvent) => Partial<LogState>> = {
    topic: (e) => ({ topic: [raw(e, 'topic')] }),
    severity: (e) => ({ severity: raw(e, 'severity') }),
    object: (e) => ({ object: raw(e, 'object') }),
    event: (e) => ({ event: raw(e, 'event') }),
    program: (e) => ({ text: raw(e, 'program') }),
  };
  const ruleNav = useRuleNav();
  // A value's menu: only lines with it (include), and the line's details (open). The log's own search has no
  // negation, so exclude is the Firewall window's, not this one's.
  const onContext = (ev: React.MouseEvent, s: Shown, c: FwCol | null) => {
    const items: CtxItem[] = [];
    const n = c ? narrow[c.id] : undefined;
    if (c && n && raw(s.e, c.id)) items.push({ key: 'narrow', label: t('log.ctx.only', { field: c.id, value: raw(s.e, c.id) }), onClick: () => put(n(s.e)) });
    items.push({ key: 'details', label: t('fw.ctx.details'), onClick: () => openLine(s.e) });
    // A firewall line names the rule that decided it: show it in the rules, or edit it.
    if (raw(s.e, 'topic') === 'firewall') items.push(...ruleNav.items(s.e.rule, s.e.from, s.e.to));
    openCtx(ev, [], { winId }, items);
  };
  const openLine = (e: FwEvent) => {
    // A firewall line is an event, with its own details; any other opens in a log line's window. Either way a window
    // of its own, beside the log, never a dialog over it (A-4487).
    if (raw(e, 'topic') === 'firewall') wm.open({ kind: 'event', path: '/firewall/event', arg: JSON.stringify({ source: 'log', raw: e.raw, list: winId }) });
    else wm.open({ kind: 'logline', path: '/log', arg: JSON.stringify({ raw: e.raw, list: winId }) });
  };
  const r = rangeTimes(st.range);
  const conn = CONNECTION_TOPICS.every((x) => st.topic.includes(x)) && st.topic.length === CONNECTION_TOPICS.length;
  const notes = [feed.error && t('fw.read-failed', { error: feed.error }), feed.gap && t('fw.gap'), feed.trimmed && t('fw.trimmed', { n: 5000 }), feed.withheld > 0 && t('log.withheld', { n: feed.withheld })].filter(Boolean);
  const mine = saved.list.filter((x) => x.window === 'log');

  return (
    <div className="fw-logwin" data-testid="log-window" data-seen={seen ? '1' : '0'}>
      <div className="fw-log-bars" ref={bars}>
      <div className="fw-toolbar fw-log-filters">
        <Select
          size="small"
          mode="multiple"
          allowClear
          placeholder={t('log.topic')}
          value={st.topic}
          onChange={(v) => put({ topic: v })}
          options={topicsSeen.map((x) => ({ value: x, label: x }))}
          className="fw-log-topics"
          aria-label={t('log.topic')} data-testid="log-topic"
          maxTagCount="responsive"
        />
        <Select size="small" allowClear placeholder={t('log.severity')} value={st.severity || undefined} onChange={(v) => put({ severity: v ?? '' })} options={severities.map((x) => ({ value: x, label: t('log.severity.at-least', { s: x }) }))} aria-label={t('log.severity')} data-testid="log-severity" popupMatchSelectWidth={false} />
        <Button size="small" icon={<ThunderboltOutlined />} type={conn ? 'primary' : 'default'} onClick={() => put({ topic: conn ? [] : CONNECTION_TOPICS })} data-testid="log-connection-events" title={t('log.connection-events.help')}>
          {t('log.connection-events')}
        </Button>
        <Input size="small" placeholder={t('log.object')} value={draft.object} onChange={(e) => setDraft({ ...draft, object: e.target.value })} onPressEnter={() => put(draft)} onBlur={() => put(draft)} aria-label={t('log.object')} data-testid="log-object" />
        <Input size="small" placeholder={t('log.event')} value={draft.event} onChange={(e) => setDraft({ ...draft, event: e.target.value })} onPressEnter={() => put(draft)} onBlur={() => put(draft)} aria-label={t('log.event')} data-testid="log-event" />
        <Input size="small" placeholder={t('log.text')} value={draft.text} onChange={(e) => setDraft({ ...draft, text: e.target.value })} onPressEnter={() => put(draft)} onBlur={() => put(draft)} aria-label={t('log.text')} data-testid="log-text" />
        <span className="fw-count" data-testid="log-count" data-n={feed.events.length}>
          {feed.loading ? t('list.loading') : t('log.count', { n: feed.events.length })}
          {feed.more ? ` ${t('fw.more', { total: '' })}` : ''}
        </span>
      </div>
      <div className="fw-toolbar fw-log-time">
        <Select size="small" value={st.range} onChange={(v) => put({ range: v })} options={[...Object.keys(SPANS).map((k) => ({ value: `last:${k}`, label: t('fw.range.last', { span: k }) })), { value: 'all', label: t('fw.range.all') }]} aria-label={t('fw.range')} data-testid="log-range" popupMatchSelectWidth={false} />
        <span className="fw-grow" />
        <span className={`fw-live${!paused && r.live && st.live ? ' fw-live-on' : ''}`} data-testid="log-live" data-state={!r.live ? 'fixed' : paused ? 'paused' : 'live'}>
          <span className="fw-dot" />
          {paused ? t('fw.live.paused') : t('fw.live.on')}
        </span>
        {feed.arrived > 0 && (
          <span className="fw-chip fw-chip-warn" data-testid="log-arrived" data-n={feed.arrived}>
            {t('fw.arrived', { n: feed.arrived })}
          </span>
        )}
        <Button size="small" icon={paused ? <CaretRightOutlined /> : <PauseOutlined />} onClick={() => (paused ? (setByHand(false), setAtTop(true)) : setByHand(true))} data-testid="log-pause">
          {paused ? t('fw.resume') : t('fw.pause')}
        </Button>
        <Select
          size="small"
          placeholder={t('fw.saved')}
          value={null}
          onChange={(name) => {
            const s = mine.find((x) => x.name === name);
            if (s) {
              try {
                put(JSON.parse(s.query) as Partial<LogState>);
              } catch {
                /* not ours */
              }
            }
          }}
          options={mine.map((x) => ({ value: x.name, label: x.name }))}
          notFoundContent={t('fw.saved.none')}
          popupMatchSelectWidth={false}
          aria-label={t('fw.saved')} data-testid="log-saved"
        />
        <Button size="small" onClick={() => setSaving('')} data-testid="log-save">
          {t('fw.save-view')}
        </Button>
      </div>
      </div>
      {notes.length > 0 && (
        <div className="fw-list-error" role="status" data-testid="log-notes">
          {notes.join(' · ')}
        </div>
      )}
      <EventTable
        rows={rows}
        cols={cols}
        ctx={{ geo: new Map(), nat: 'both', changed: () => undefined, now: Date.now() }}
        width={width}
        height={Math.max(80, height - barH - (notes.length ? 24 : 0))}
        onSort={() => undefined}
        widths={widths}
        onWidth={(id, w) => {
          const next = { ...widths };
          if (w === undefined) delete next[id];
          else next[id] = w;
          rememberColumnWidths('log', next);
          setWidths(next);
        }}
        selected={new Set()}
        onSelect={() => undefined}
        onOpen={(s) => openLine(s.e)}
        onOpenAddress={() => undefined}
        onContext={onContext}
        onAtTop={setAtTop}
        onVisible={() => undefined}
        testid="log-table"
      />
      {saving !== null && (
        <Modal
          open
          title={t('fw.save-view')}
          okButtonProps={{ disabled: !saving.trim() }}
          onCancel={() => setSaving(null)}
          onOk={() => {
            void putSavedSearch({ window: 'log', name: saving.trim(), query: JSON.stringify({ topic: st.topic, severity: st.severity, object: st.object, event: st.event, text: st.text, range: st.range }) });
            setSaving(null);
          }}
        >
          <Input value={saving} onChange={(e) => setSaving(e.target.value)} placeholder={t('fw.save-view.name')} />
        </Modal>
      )}
    </div>
  );
}

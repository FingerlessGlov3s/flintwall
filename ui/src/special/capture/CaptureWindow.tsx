import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { Alert, AutoComplete, Button, Checkbox, Input, InputNumber, Select, Space, Switch, Tooltip } from 'antd';
import { CaretRightOutlined, CopyOutlined, DownloadOutlined, StopOutlined } from '@ant-design/icons';
import { useVirtualizer } from '@tanstack/react-virtual';
import { csrfToken, get, post } from '../../api/client';
import { useSession } from '../../api/session';
import { problemText } from '../../api/statusreply';
import { t } from '../../i18n';
import { sanitise } from '../../text/sanitize';
import { Text } from '../../text/Text';
import { wm } from '../../wm/store';
import { keep } from '../keep';
import { DEFAULT_FORM, flagsOf, NDJSON, pcapName, runArgs, type CaptureForm, type StreamMsg } from './args';
import { pieces, Retransmits } from './highlight';
import { choice, rememberChoice } from '../../wm/viewopts';

// The tcpdump window (06-webui.md, tcpdump): real tcpdump through /tool/capture run, its text exactly as tcpdump
// wrote it in a monospace font, with optional colour that never changes the text, a pcap saved beside it for
// download, and the limits the core holds it to. Scrolling back pauses the view, not the capture.

/** Lines the window keeps; past it the oldest go, and the window says how many (the pcap has every packet). */
const KEEP_LINES = 20000;

type State = 'idle' | 'running' | 'ended' | 'failed';

interface Snap {
  state: State;
  lines: string[];
  retrans: boolean[];
  /** Lines the window let go of to stay under KEEP_LINES. */
  trimmed: number;
  /** Lines the core skipped because the page was slow, from its "skipped n lines" notices. */
  skipped: number;
  result: Record<string, unknown> | null;
  problem: { message?: string; code?: string; field?: string } | null;
  fileName: string;
  stoppedHere: boolean;
}

/** One capture run and its lines, kept while the window is open (keep.ts). */
class CaptureRun {
  private s: Snap = { state: 'idle', lines: [], retrans: [], trimmed: 0, skipped: 0, result: null, problem: null, fileName: '', stoppedHere: false };
  private listeners = new Set<() => void>();
  private abort: AbortController | null = null;
  private rt = new Retransmits();
  private pending: string[] = [];
  private frame = 0;

  subscribe = (l: () => void) => {
    this.listeners.add(l);
    return () => void this.listeners.delete(l);
  };
  get = () => this.s;
  private set(p: Partial<Snap>) {
    this.s = { ...this.s, ...p };
    this.listeners.forEach((l) => l());
  }

  /** Lines come faster than a browser draws: they are added once a frame. */
  private add(line: string) {
    this.pending.push(line);
    if (!this.frame) this.frame = requestAnimationFrame(() => this.flush());
  }
  private flush() {
    this.frame = 0;
    if (!this.pending.length) return;
    const more = this.pending;
    this.pending = [];
    let skipped = this.s.skipped;
    const marks = more.map((l) => {
      const m = /^skipped (\d+) lines$/.exec(l);
      if (m) skipped += Number(m[1]);
      return this.rt.check(l);
    });
    let lines = this.s.lines.concat(more);
    let retrans = this.s.retrans.concat(marks);
    let trimmed = this.s.trimmed;
    if (lines.length > KEEP_LINES) {
      const cut = lines.length - KEEP_LINES;
      lines = lines.slice(cut);
      retrans = retrans.slice(cut);
      trimmed += cut;
    }
    this.set({ lines, retrans, trimmed, skipped });
  }

  async start(f: CaptureForm) {
    this.stop();
    const fileName = pcapName(f.interface || 'any', new Date());
    this.rt = new Retransmits();
    this.set({ state: 'running', lines: [], retrans: [], trimmed: 0, skipped: 0, result: null, problem: null, fileName, stoppedHere: false });
    const ab = new AbortController();
    this.abort = ab;
    const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/x-ndjson' };
    const csrf = csrfToken();
    if (csrf) headers['X-Flintwall-CSRF'] = csrf;
    try {
      const r = await fetch('/rest/tool/capture/action/run?stream=1', { method: 'POST', body: JSON.stringify(runArgs(f, fileName)), headers, credentials: 'same-origin', signal: ab.signal, cache: 'no-store' });
      if (!r.ok || !r.body) {
        const text = await r.text();
        let p: Snap['problem'] = { message: text.slice(0, 300) || r.statusText };
        try {
          const j = JSON.parse(text);
          const first = (j.problems ?? j.errors ?? [])[0];
          if (first) p = first;
          else if (j.detail) p = { message: j.detail };
        } catch {
          /* text */
        }
        this.set({ state: 'failed', problem: p, fileName: '' });
        return;
      }
      const rd = r.body.getReader();
      const nd = new NDJSON();
      const take = (ms: StreamMsg[]) => {
        for (const m of ms) {
          if (typeof m.text === 'string') this.add(m.text);
          if (m.result) this.s.result = m.result;
          if (m.error) this.s.problem = m.error;
        }
      };
      for (;;) {
        const { value, done } = await rd.read();
        if (done) {
          take(nd.push(new Uint8Array(), true));
          break;
        }
        take(nd.push(value));
      }
      this.flush();
      const res = this.s.result;
      const failed = !!this.s.problem && !res;
      this.set({ state: failed ? 'failed' : 'ended', result: res, problem: this.s.problem, fileName: failed ? '' : this.s.fileName });
    } catch (e) {
      this.flush();
      if (ab.signal.aborted) this.set({ state: 'ended', stoppedHere: true });
      else this.set({ state: 'failed', problem: { message: e instanceof Error ? e.message : String(e) } });
    } finally {
      if (this.abort === ab) this.abort = null;
    }
  }

  /** Empties what the window holds; the run, if any, goes on and the pcap keeps every packet. */
  clear() {
    this.pending = [];
    this.rt = new Retransmits();
    this.set({ lines: [], retrans: [], trimmed: 0, skipped: 0 });
  }

  /**
   * Stop ends this window's run only: the page lets go of its stream and the core ends the run as its caller
   * gone, keeping the pcap. The action's own stop would end every run of the tool, other users' too.
   */
  stop() {
    this.abort?.abort();
    this.abort = null;
  }

  dispose() {
    this.stop();
    cancelAnimationFrame(this.frame);
    this.listeners.clear();
  }
}

function parseArg(arg?: string): { interface?: string; filter?: string; start?: boolean } {
  try {
    return arg ? JSON.parse(arg) : {};
  } catch {
    return {};
  }
}

/** Interfaces to offer: every one the kernel has, from /interface, and any; typing another name is allowed. */
function useInterfaces() {
  const [names, setNames] = useState<string[]>([]);
  useEffect(() => {
    get<{ rows?: { name?: string }[] }>('/rest/interface?limit=1000', { background: true })
      .then((o) => setNames([...new Set((o.rows ?? []).map((r) => String(r.name ?? '')).filter(Boolean))].sort()))
      .catch(() => setNames([]));
  }, []);
  return names;
}

export function CaptureWindow({ winId, arg, width }: { winId: number; arg?: string; width: number; height: number }) {
  const run = keep(winId, () => new CaptureRun());
  const snap = useSyncExternalStore(run.subscribe, run.get);
  const self = useSession().self;
  const allowed = !!self?.permissions?.includes('capture');
  const init = useMemo(() => parseArg(arg), [arg]);
  const [form, setForm] = useState<CaptureForm>(() => ({ ...DEFAULT_FORM, interface: init.interface || DEFAULT_FORM.interface, filter: init.filter ?? '' }));
  // The colour is the user's choice for the next capture too (A-4891).
  const [colour, setColourNow] = useState(() => choice<boolean>('capture', 'colour'));
  const setColour = (v: boolean) => (setColourNow(v), rememberChoice('capture', 'colour', v));
  const [follow, setFollow] = useState(true);
  const [dl, setDl] = useState<{ href: string; name: string; sha256?: string } | null>(null);
  const [dlErr, setDlErr] = useState('');
  const names = useInterfaces();
  const put = (p: Partial<CaptureForm>) => setForm((f) => ({ ...f, ...p }));

  // The interface and filter are kept with the layout; a capture put back with a layout waits for Start.
  useEffect(() => {
    wm.setArg(winId, JSON.stringify({ interface: form.interface, filter: form.filter }));
  }, [winId, form.interface, form.filter]);
  useEffect(() => {
    if (init.start && allowed && run.get().state === 'idle') void run.start(form);
    // Only on opening.
  }, []);

  const scroller = useRef<HTMLDivElement>(null);
  const rowPx = 18;
  const v = useVirtualizer({ count: snap.lines.length, getScrollElement: () => scroller.current, estimateSize: () => rowPx, overscan: 20 });
  const seenLines = useRef(0);
  useEffect(() => {
    if (follow && snap.lines.length) v.scrollToIndex(snap.lines.length - 1, { align: 'end' });
    if (follow) seenLines.current = snap.lines.length + snap.trimmed;
  }, [snap.lines.length, snap.trimmed, follow, v]);
  const onScroll = () => {
    const el = scroller.current;
    if (!el) return;
    const atEnd = el.scrollTop + el.clientHeight >= el.scrollHeight - rowPx * 2;
    if (atEnd !== follow) setFollow(atEnd);
  };
  const newSince = follow ? 0 : snap.lines.length + snap.trimmed - seenLines.current;

  const download = async () => {
    setDlErr('');
    setDl(null);
    try {
      const out = await post<{ file?: { href?: string; name?: string; sha256?: string } }>('/rest/tool/capture/action/download', { name: snap.fileName });
      const f = out.file;
      if (f?.href && f.href.startsWith('/rest/download/')) setDl({ href: f.href, name: String(f.name ?? snap.fileName + '.pcap'), sha256: f.sha256 });
      else setDlErr(t('cap.dl.none'));
    } catch (e) {
      setDlErr(e instanceof Error ? e.message : String(e));
    }
  };

  const running = snap.state === 'running';
  const filterProblem = snap.problem && (snap.problem.field === 'filter' || snap.problem.code === 'E-CAPTURE-1') ? snap.problem : null;
  const res = snap.result ?? {};
  return (
    <div className="fw-cap" data-testid="capture-window" data-state={snap.state}>
      {!allowed && <Alert type="warning" showIcon title={t('cap.no-permission')} data-testid="cap-no-permission" />}
      <div className="fw-toolbar fw-cap-bar">
        <label className="fw-cap-field">
          {t('cap.interface')}
          <AutoComplete size="small" className="fw-cap-if" value={form.interface} options={['any', ...names].map((n) => ({ value: n }))} onChange={(x) => put({ interface: String(x) })} disabled={running} data-testid="cap-interface" />
        </label>
        <label className="fw-cap-field fw-grow">
          {t('cap.filter')}
          <Input size="small" className="fw-mono" value={form.filter} onChange={(e) => put({ filter: e.target.value })} disabled={running} placeholder="host 192.0.2.10 and port 443" status={filterProblem ? 'error' : undefined} data-testid="cap-filter" onPressEnter={() => !running && allowed && void run.start(form)} />
        </label>
      </div>
      <div className="fw-toolbar fw-cap-bar">
        <Checkbox checked={form.nn} onChange={(e) => put({ nn: e.target.checked })} disabled={running} data-testid="cap-nn">
          -nn
        </Checkbox>
        <Checkbox checked={form.e} onChange={(e) => put({ e: e.target.checked })} disabled={running} data-testid="cap-e">
          -e
        </Checkbox>
        <Select size="small" value={form.verbosity} onChange={(x) => put({ verbosity: x })} disabled={running} aria-label={t('cap.verbosity')} data-testid="cap-v" popupMatchSelectWidth={false} options={[{ value: 0, label: t('cap.v.none') }, { value: 1, label: '-v' }, { value: 2, label: '-vv' }, { value: 3, label: '-vvv' }]} />
        <Checkbox checked={form.x} onChange={(e) => put({ x: e.target.checked })} disabled={running} data-testid="cap-x">
          -X
        </Checkbox>
        <span className="fw-cap-field">
          {t('cap.size')}
          <Select size="small" value={typeof form.snap === 'number' ? 'n' : form.snap} disabled={running} aria-label={t('cap.size')} data-testid="cap-snap" popupMatchSelectWidth={false} onChange={(x) => put({ snap: x === 'n' ? 1500 : (x as 'full' | 'headers') })} options={[{ value: 'full', label: t('cap.size.full') }, { value: 'headers', label: t('cap.size.headers') }, { value: 'n', label: t('cap.size.n') }]} />
          {typeof form.snap === 'number' && <InputNumber size="small" controls={false} min={64} max={262144} value={form.snap} onChange={(x) => put({ snap: Number(x ?? 1500) })} disabled={running} aria-label={t('cap.size.bytes')} data-testid="cap-snap-n" />}
        </span>
        <Tooltip title={t('cap.limits.help')}>
          <span className="fw-cap-field">
            {t('cap.limits')}
            <InputNumber size="small" controls={false} min={0} value={form.count} onChange={(x) => put({ count: Number(x ?? 0) })} disabled={running} addonAfter={t('cap.limit.packets')} aria-label={t('cap.limit.count')} data-testid="cap-count" />
            <InputNumber size="small" controls={false} min={1} max={3600} value={form.seconds} onChange={(x) => put({ seconds: Number(x ?? 300) })} disabled={running} addonAfter="s" aria-label={t('cap.limit.seconds')} data-testid="cap-seconds" />
            <InputNumber size="small" controls={false} min={1} max={1024} value={form.sizeMiB} onChange={(x) => put({ sizeMiB: Number(x ?? 100) })} disabled={running} addonAfter="MiB" aria-label={t('cap.limit.size')} data-testid="cap-size" />
          </span>
        </Tooltip>
        <span className="fw-grow" />
        <label className="fw-confirm">
          <Switch size="small" checked={colour} onChange={setColour} data-testid="cap-colour" />
          {t('cap.colour')}
        </label>
        {running ? (
          <Button size="small" danger icon={<StopOutlined />} onClick={() => run.stop()} data-testid="cap-stop">
            {t('cap.stop')}
          </Button>
        ) : (
          <Button size="small" type="primary" icon={<CaretRightOutlined />} disabled={!allowed} onClick={() => void run.start(form)} data-testid="cap-start">
            {t('cap.start')}
          </Button>
        )}
        <Button size="small" icon={<CopyOutlined />} disabled={!snap.lines.length} onClick={() => void navigator.clipboard?.writeText(snap.lines.join('\n')).catch(() => undefined)} data-testid="cap-copy" title={t('cap.copy.help')}>
          {t('cap.copy')}
        </Button>
        <Button size="small" onClick={() => run.clear()} disabled={!snap.lines.length && !snap.trimmed} data-testid="cap-clear" title={t('cap.clear.help')}>
          {t('cap.clear')}
        </Button>
        <span className="fw-note" data-testid="cap-linecount" data-n={snap.lines.length + snap.trimmed}>
          {t('cap.lines', { n: (snap.lines.length + snap.trimmed).toLocaleString('en') })}
        </span>
        <Button size="small" icon={<DownloadOutlined />} disabled={running || !snap.fileName || snap.state === 'idle'} onClick={() => void download()} data-testid="cap-pcap">
          pcap
        </Button>
      </div>
      <div className="fw-note fw-mono" data-testid="cap-command">
        {typeof res.command === 'string' ? <Text value={res.command} /> : `tcpdump ${flagsOf(form)} -i ${form.interface || 'any'}${form.filter ? ` -- ${form.filter}` : ''}`}
      </div>
      {snap.problem && (
        <Alert type="error" showIcon data-testid={filterProblem ? 'cap-filter-error' : 'cap-error'} title={problemText(snap.problem)} />
      )}
      {(snap.skipped > 0 || snap.trimmed > 0) && (
        <Alert type="warning" showIcon data-testid="cap-skipped" title={[snap.skipped > 0 ? t('cap.skipped', { n: snap.skipped }) : '', snap.trimmed > 0 ? t('cap.trimmed', { n: snap.trimmed }) : ''].filter(Boolean).join(' ')} />
      )}
      <div className="fw-cap-out-wrap">
        {newSince > 0 && (
          <button type="button" className="fw-chip fw-chip-warn fw-cap-new" onClick={() => setFollow(true)} data-testid="cap-paused">
            {t('cap.paused', { n: newSince })}
          </button>
        )}
        <div className="fw-cap-out fw-mono" ref={scroller} onScroll={onScroll} data-testid="cap-out" data-lines={snap.lines.length} data-width={width} tabIndex={0} role="region" aria-label={t('cap.output')}>
          <div style={{ height: v.getTotalSize(), position: 'relative' }}>
            {v.getVirtualItems().map((vi) => {
              const line = snap.lines[vi.index];
              const shown = sanitise(line).text;
              return (
                <div key={vi.key} className="fw-cap-line" data-testid="cap-line" style={{ transform: `translateY(${vi.start}px)`, height: rowPx }}>
                  {pieces(shown, colour, colour && !!snap.retrans[vi.index]).map((p, i) =>
                    p.mark ? (
                      <span key={i} className={`fw-cap-${p.mark}`} data-mark={p.mark}>
                        {p.text}
                      </span>
                    ) : (
                      <span key={i}>{p.text}</span>
                    ),
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>
      <div className="fw-cap-foot fw-note" data-testid="cap-summary">
        {snap.state === 'running' && t('cap.running', { name: snap.fileName })}
        {snap.state === 'ended' &&
          (snap.stoppedHere
            ? t('cap.stopped-here', { name: snap.fileName })
            : t('cap.ended', { why: String(res['stopped-by'] ?? ''), packets: String(res.packets ?? 0), kernel: String(res['dropped-by-kernel'] ?? 0), name: String(res['file-name'] ?? snap.fileName) }))}
        {dl && (
          <Space>
            <a href={dl.href} download={dl.name} data-testid="cap-pcap-link">
              {t('cap.dl.save', { name: dl.name })}
            </a>
            {dl.sha256 && (
              <span>
                sha256 <Text value={dl.sha256} mono />
              </span>
            )}
          </Space>
        )}
        {dlErr && <span className="fw-err" data-testid="cap-pcap-error">{dlErr}</span>}
      </div>
    </div>
  );
}

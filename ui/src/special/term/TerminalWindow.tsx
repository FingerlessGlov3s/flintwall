import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { Alert, Button, Modal, Space } from 'antd';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { candidateStore, refreshPending } from '../../api/stores';
import { t } from '../../i18n';
import { wm } from '../../wm/store';
import { keep } from '../keep';
import { installStyleShim } from './cspShim';
import { cleanPaste, keyRoute, pasteNeedsAsk, parseControl, PONG, resizeFrame, TERM, terminalURL } from './protocol';

// The Terminal window (06-webui.md, Special windows; session-auth.md, The terminal): the real CLI, run by the core
// as the user's own account under a child of the web session, with this session's candidate, over the terminal
// socket. xterm.js draws it, under the strict policy through the style shim (A-4323). What the CLI prints is
// terminal text and never HTML; links in it are not followed (no link is built from what the box sends), and the
// window's title is not taken from it.

installStyleShim(import.meta.url);

type State = 'idle' | 'connecting' | 'open' | 'exited' | 'failed';

// Scrollback: what a terminal keeps above the screen. 10,000 lines of 200 columns is about 16 MB in xterm.js.
const SCROLLBACK = 10000;

/** A terminal and its socket, kept while its window is open, minimised or not (keep.ts). */
class TermSession {
  readonly term: Terminal;
  readonly fit = new FitAddon();
  ws: WebSocket | null = null;
  state: State = 'idle';
  code: number | null = null;
  note = '';
  private host: HTMLDivElement;
  private listeners = new Set<() => void>();
  private snap = { state: this.state, code: this.code, note: this.note };
  pasteAsk: ((p: ReturnType<typeof cleanPaste>) => void) | null = null;

  constructor() {
    this.term = new Terminal({
      scrollback: SCROLLBACK,
      convertEol: false,
      cursorBlink: true,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace',
      fontSize: 13,
      // OSC 8 links are not followed: no link is built from a value the box sends (06-webui.md, Security).
      linkHandler: { activate: () => {}, allowNonHttpProtocols: false },
      allowProposedApi: false,
    });
    this.term.loadAddon(this.fit);
    this.host = document.createElement('div');
    this.host.className = 'fw-term-host';
    this.term.open(this.host);
    this.term.attachCustomKeyEventHandler((e) => {
      const r = keyRoute(e);
      if (r === 'terminal') return true;
      if (e.type === 'keydown' && r === 'copy') {
        const s = this.term.getSelection();
        if (s) void navigator.clipboard?.writeText(s).catch(() => undefined);
        e.preventDefault();
      }
      // paste: the browser's own paste event follows, which onPaste takes. webtop: left to the page.
      return false;
    });
    this.host.addEventListener('paste', (e) => this.onPaste(e), true);
    this.term.onData((d) => this.send(new TextEncoder().encode(d)));
    this.term.onBinary((d) => this.send(Uint8Array.from(d, (c) => c.charCodeAt(0) & 0xff)));
    this.term.onResize(({ rows, cols }) => this.ws?.readyState === WebSocket.OPEN && this.ws.send(resizeFrame(rows, cols)));
  }

  subscribe = (l: () => void) => {
    this.listeners.add(l);
    return () => void this.listeners.delete(l);
  };
  get = () => this.snap;
  private set(p: Partial<{ state: State; code: number | null; note: string }>) {
    Object.assign(this, p);
    this.snap = { state: this.state, code: this.code, note: this.note };
    this.listeners.forEach((l) => l());
  }

  private send(b: Uint8Array<ArrayBuffer>) {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(b);
  }

  private onPaste(e: ClipboardEvent) {
    e.preventDefault();
    e.stopPropagation();
    const raw = e.clipboardData?.getData('text/plain') ?? '';
    const p = cleanPaste(raw);
    if (!p.text) return;
    // Several lines are asked about unless the program asked for bracketed paste and so holds them (A-4324, A-4429).
    if (pasteNeedsAsk(p, this.term.modes.bracketedPasteMode)) this.pasteAsk?.(p);
    else this.term.paste(p.text);
  }

  pasteNow(text: string) {
    this.term.paste(text);
  }

  attach(el: HTMLElement) {
    el.appendChild(this.host);
    this.refit();
  }

  refit() {
    try {
      this.fit.fit();
    } catch {
      /* not laid out yet */
    }
  }

  connect() {
    this.ws?.close();
    this.refit();
    this.set({ state: 'connecting', code: null, note: '' });
    this.term.reset();
    const ws = new WebSocket(terminalURL(location, { rows: this.term.rows, cols: this.term.cols, term: TERM, candidate: candidateStore.get().id || undefined }));
    ws.binaryType = 'arraybuffer';
    this.ws = ws;
    let opened = false;
    ws.onopen = () => {
      opened = true;
      this.set({ state: 'open' });
      ws.send(resizeFrame(this.term.rows, this.term.cols));
      this.term.focus();
    };
    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        this.term.write(new Uint8Array(ev.data));
        return;
      }
      const c = parseControl(String(ev.data));
      if (c.type === 'ping') ws.send(PONG);
      else if (c.type === 'exit') this.set({ code: c.code });
    };
    ws.onclose = (ev) => {
      if (this.ws !== ws) return;
      this.ws = null;
      // A commit made in the CLI changes what the bottom bar counts.
      void refreshPending();
      if (!opened) this.set({ state: 'failed', note: ev.reason || t('term.refused') });
      else this.set({ state: 'exited' });
    };
  }

  /** Ends the CLI: the socket closes, and the core hangs it up. */
  end() {
    this.ws?.close();
  }

  dispose() {
    const ws = this.ws;
    this.ws = null;
    ws?.close();
    this.term.dispose();
    this.listeners.clear();
  }
}

export function TerminalWindow({ winId, arg, width, height }: { winId: number; arg?: string; width: number; height: number }) {
  const s = keep(winId, () => new TermSession());
  const snap = useSyncExternalStore(s.subscribe, s.get);
  const box = useRef<HTMLDivElement>(null);
  const [ask, setAsk] = useState<ReturnType<typeof cleanPaste> | null>(null);
  useEffect(() => {
    s.pasteAsk = setAsk;
    return () => {
      s.pasteAsk = null;
    };
  }, [s]);

  useEffect(() => {
    if (box.current) s.attach(box.current);
  }, [s]);
  useEffect(() => s.refit(), [s, width, height]);
  useEffect(() => {
    // Opened by hand: start at once. Put back with a saved layout: wait for Start, so a login does not open CLIs.
    let start = false;
    try {
      start = !!(arg && JSON.parse(arg).start);
    } catch {
      /* none */
    }
    if (start && s.state === 'idle') {
      wm.setArg(winId, '{}');
      s.connect();
    }
  }, [s, arg, winId]);

  const running = snap.state === 'open' || snap.state === 'connecting';
  return (
    <div className="fw-term" data-testid="terminal-window" data-state={snap.state}>
      <div className="fw-toolbar">
        <span className={`fw-live${snap.state === 'open' ? ' fw-live-on' : ''}`} data-testid="term-state">
          <span className="fw-dot" />
          {t(`term.state.${snap.state}` as 'term.state.idle')}
          {snap.state === 'exited' && snap.code !== null ? ` ${t('term.code', { code: snap.code })}` : ''}
        </span>
        <span className="fw-grow" />
        <span className="fw-note">{t('term.keys')}</span>
        {running ? (
          <Button size="small" onClick={() => s.end()} data-testid="term-end">
            {t('term.end')}
          </Button>
        ) : (
          <Button size="small" type="primary" onClick={() => s.connect()} data-testid="term-start">
            {snap.state === 'idle' ? t('term.start') : t('term.again')}
          </Button>
        )}
      </div>
      {snap.state === 'failed' && <Alert type="error" showIcon title={snap.note} data-testid="term-failed" />}
      <div className="fw-term-box" ref={box} data-testid="term-box" />
      {ask && (
        <Modal
          open
          title={t('term.paste.title')}
          onCancel={() => setAsk(null)}
          footer={
            <Space>
              <Button size="small" onClick={() => setAsk(null)}>
                {t('action.close')}
              </Button>
              <Button size="small" type="primary" data-testid="term-paste-ok" onClick={() => (s.pasteNow(ask.text), setAsk(null))}>
                {t('term.paste.ok')}
              </Button>
            </Space>
          }
        >
          <p data-testid="term-paste-ask">
            {ask.lines > 1 ? t('term.paste.lines', { n: ask.lines }) : ''} {ask.stripped > 0 ? t('term.paste.stripped', { n: ask.stripped }) : ''}
          </p>
        </Modal>
      )}
    </div>
  );
}

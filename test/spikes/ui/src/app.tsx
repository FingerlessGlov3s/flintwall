import { lazy, memo, Suspense, useEffect, useLayoutEffect, useRef, useState, type ComponentType, type FC, type FormEvent, type LazyExoticComponent, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { Rnd } from 'react-rnd';
import { setLive, setVisibleHint, store } from './data';
import { Ico, Icons, KindIcon } from './icons';
import { prefs, usePrefs, type Density, type Theme } from './prefs';
import { useSize } from './useSize';
import { useWindows, views, wm, type Win, type WinKind } from './wm';
import { setZoneColour } from './zones';
import './ui.css';

export interface GridProps {
  width: number;
  height: number;
}
export interface SegProps {
  testId: string;
  label: string;
  value: string;
  options: { label: string; value: string }[];
  onChange: (v: string) => void;
}
export interface Parts {
  /** Framework provider. Reads prefs itself so a switch needs no reload. */
  Wrap: FC<{ children: ReactNode }>;
  Menu: FC<{ onOpen: (k: WinKind) => void }>;
  Seg: FC<SegProps>;
  Grid: LazyExoticComponent<ComponentType<GridProps>>;
  Probe: LazyExoticComponent<ComponentType>;
}

const Graph = lazy(() => import('./graph'));
const Lists = lazy(() => import('./lists'));

function WindowBody({ win, parts }: { win: Win; parts: Parts }) {
  const [ref, size] = useSize<HTMLDivElement>();
  const { Grid, Probe } = parts;
  return (
    <div ref={ref} className="fw-win-body">
      <Suspense fallback={<div className="fw-loading">Loading</div>}>
        {size.width > 0 && size.height > 0 && win.kind === 'conn' && <Grid width={size.width} height={size.height} />}
        {win.kind === 'graph' && <Graph />}
        {win.kind === 'probe' && <Probe />}
        {(win.kind === 'interfaces' || win.kind === 'routes' || win.kind === 'log' || win.kind === 'zones') && <Lists kind={win.kind} />}
      </Suspense>
    </div>
  );
}

function TitleBar({ win }: { win: Win }) {
  return (
    <div className="fw-win-title" data-testid="win-title" onDoubleClick={() => wm.toggleMax(win.id)}>
      <KindIcon kind={win.kind} />
      <span className="fw-win-name">{win.title}</span>
      <span className="fw-win-btns">
        <button type="button" className="fw-win-btn" aria-label="Minimise" title="Minimise" data-testid="win-min" onClick={() => wm.setMin(win.id, true)}><Ico of={Icons.MinusOutlined} /></button>
        <button type="button" className="fw-win-btn" aria-label={win.max ? 'Restore' : 'Maximise'} title={win.max ? 'Restore' : 'Maximise'} data-testid="win-max" onClick={() => wm.toggleMax(win.id)}><Ico of={win.max ? Icons.SwitcherOutlined : Icons.BorderOutlined} /></button>
        <button type="button" className="fw-win-btn close" aria-label="Close" title="Close" data-testid="win-close" onClick={() => wm.close(win.id)}><Ico of={Icons.CloseOutlined} /></button>
      </span>
    </div>
  );
}

const Floating = memo(function Floating({ win, parts, isActive }: { win: Win; parts: Parts; isActive: boolean }) {
  return (
    <Rnd
      className={`fw-win${isActive ? ' active' : ''}`}
      data-testid="window"
      data-winid={win.id}
      data-kind={win.kind}
      style={{ zIndex: win.z, display: win.min ? 'none' : undefined }}
      size={win.max ? { width: '100%', height: '100%' } : { width: win.w, height: win.h }}
      position={win.max ? { x: 0, y: 0 } : { x: win.x, y: win.y }}
      bounds="parent"
      minWidth={240}
      minHeight={120}
      dragHandleClassName="fw-win-title"
      cancel=".fw-win-btn"
      disableDragging={win.max}
      enableResizing={!win.max}
      // Off, because the hack adds a <style> element, which the CSP refuses.
      enableUserSelectHack={false}
      onMouseDown={() => wm.focus(win.id)}
      // Rnd also fires these on a plain click, with the fitted position. Only a real
      // change may be stored, or a click would turn a clamp into the saved geometry.
      onDragStop={(_e, d) => {
        if (d.x !== win.x || d.y !== win.y) wm.move(win.id, d.x, d.y);
      }}
      onResizeStop={(_e, _dir, ref, _delta, pos) => {
        if (ref.offsetWidth !== win.w || ref.offsetHeight !== win.h || pos.x !== win.x || pos.y !== win.y) wm.resize(win.id, ref.offsetWidth, ref.offsetHeight, pos.x, pos.y);
      }}
    >
      <div className="fw-win-inner">
        <TitleBar win={win} />
        {/* Minimised windows unmount their content, which also drops their subscription. */}
        {!win.min && <WindowBody win={win} parts={parts} />}
      </div>
    </Rnd>
  );
});

function PhoneWindow({ win, parts }: { win: Win; parts: Parts }) {
  return (
    <div className="fw-win fw-win-phone active" data-testid="window" data-winid={win.id} data-kind={win.kind}>
      <div className="fw-win-inner">
        <TitleBar win={win} />
        <WindowBody key={win.id} win={win} parts={parts} />
      </div>
    </div>
  );
}

function Workspace({ parts }: { parts: Parts }) {
  const wins = useWindows();
  const { phone } = usePrefs();
  const ref = useRef<HTMLElement>(null);
  // Covers load and live browser resize alike.
  useLayoutEffect(() => {
    const el = ref.current!;
    const report = () => wm.setWorkspace({ width: el.clientWidth, height: el.clientHeight });
    report();
    const ro = new ResizeObserver(report);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const top = phone ? wins.filter((w) => !w.min).reduce<Win | null>((a, b) => (!a || b.z > a.z ? b : a), null) : null;
  return (
    <main ref={ref} className="fw-work" data-testid="workspace">
      {phone
        ? top && <PhoneWindow win={top} parts={parts} />
        : wins.map((w) => <Floating key={w.id} win={w} parts={parts} isActive={w.id === wm.active()} />)}
    </main>
  );
}

function useDismiss(open: boolean, close: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (!ref.current?.contains(e.target as Node)) close();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close();
    };
    document.addEventListener('pointerdown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open, close]);
  return ref;
}

function ViewsMenu() {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState('');
  const [list, setList] = useState<string[]>([]);
  const close = () => setOpen(false);
  const ref = useDismiss(open, close);
  useEffect(() => {
    if (open) setList(views.list());
  }, [open]);
  const save = (e: FormEvent) => {
    e.preventDefault();
    const n = name.trim();
    if (!n) return;
    views.save(n);
    setList(views.list());
    setName('');
  };
  return (
    <div className="fw-pop-anchor" ref={ref}>
      <button type="button" className="fw-bar-btn" data-testid="views-btn" aria-expanded={open} aria-haspopup="menu" onClick={() => setOpen((o) => !o)}>
        <Ico of={Icons.LayoutOutlined} /> <span className="fw-hide-phone">Views</span> <span className="fw-caret"><Ico of={Icons.DownOutlined} /></span>
      </button>
      {open && (
        <div className="fw-pop fw-pop-right" data-testid="views-pop">
          <form className="fw-pop-form" onSubmit={save}>
            <input data-testid="view-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Name this arrangement" aria-label="View name" maxLength={40} />
            <button type="submit" className="fw-bar-btn primary" data-testid="view-save" disabled={!name.trim()}><Ico of={Icons.SaveOutlined} /> Save</button>
          </form>
          <div className="fw-pop-section">Saved views</div>
          {list.length === 0 && <div className="fw-pop-empty">Nothing saved yet</div>}
          {list.map((v) => (
            <div key={v} className="fw-pop-row">
              <button type="button" className="fw-pop-item" data-testid={`view-open-${v}`} onClick={() => { views.open(v); close(); }}>
                <Ico of={Icons.LayoutOutlined} /> {v}
              </button>
              <button type="button" className="fw-win-btn close" aria-label={`Delete ${v}`} title={`Delete ${v}`} onClick={() => { views.remove(v); setList(views.list()); }}>
                <Ico of={Icons.DeleteOutlined} />
              </button>
            </div>
          ))}
          <div className="fw-pop-sep" />
          <button type="button" className="fw-pop-item" data-testid="reset-positions" onClick={() => { wm.resetPositions(); close(); }}>
            <Ico of={Icons.TableOutlined} /> Reset window positions
          </button>
        </div>
      )}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <span className="fw-stat" title={`${label} ${value}%`}>
      <span className="fw-stat-label">{label}</span>
      <span className="fw-meter" aria-hidden="true"><span style={{ width: `${value}%` }} /></span>
      <span className="fw-stat-value">{value}%</span>
    </span>
  );
}

function TopBar({ parts, onMenu }: { parts: Parts; onMenu: () => void }) {
  const { theme, chosen, phone } = usePrefs();
  const { Seg } = parts;
  return (
    <header className="fw-top">
      {phone && <button type="button" className="fw-bar-btn icon" aria-label="Menu" data-testid="phone-menu" onClick={onMenu}><Ico of={Icons.MenuOutlined} /></button>}
      <span className="fw-brand"><Ico of={Icons.SafetyOutlined} /><strong>fw1</strong></span>
      {!phone && (
        <span className="fw-health" aria-label="Health summary">
          <Stat label="CPU" value={12} />
          <Stat label="MEM" value={41} />
          <span className="fw-stat"><span className="fw-stat-label">Up</span><span className="fw-stat-value">4d</span></span>
          <span className="fw-alarm"><Ico of={Icons.BellOutlined} /> 2 alarms</span>
        </span>
      )}
      <span className="fw-grow" />
      <button type="button" className="fw-bar-btn" title="Safe mode is off"><Ico of={Icons.SafetyOutlined} /> <span className="fw-hide-phone">Safe mode:</span> off</button>
      <ViewsMenu />
      {!phone && <Seg testId="density" label="Density" value={chosen} onChange={(v) => prefs.setDensity(v as Density)} options={[{ label: 'Compact', value: 'compact' }, { label: 'Comfy', value: 'comfortable' }]} />}
      <Seg testId="theme" label="Theme" value={theme} onChange={(v) => prefs.setTheme(v as Theme)} options={[{ label: 'Light', value: 'light' }, { label: 'Dark', value: 'dark' }]} />
    </header>
  );
}

function Taskbar() {
  const wins = useWindows();
  const { phone } = usePrefs();
  const [menu, setMenu] = useState<{ id: number; left: number } | null>(null);
  const close = () => setMenu(null);
  const ref = useDismiss(!!menu, close);
  const active = wm.active();
  return (
    <footer className="fw-bottom">
      <span className="fw-pending">3 pending</span>
      {!phone && <button type="button" className="fw-bar-btn">Diff</button>}
      <button type="button" className="fw-bar-btn primary">Commit</button>
      {!phone && <button type="button" className="fw-bar-btn">Discard</button>}
      <span className="fw-sep" />
      <span className="fw-winlist" data-testid="window-list" role="toolbar" aria-label="Open windows">
        {wins.map((w) => (
          <button
            key={w.id}
            type="button"
            className={`fw-task${w.id === active && !w.min ? ' active' : ''}${w.min ? ' min' : ''}`}
            title={`${w.title}. Right-click for more.`}
            data-testid="task"
            data-task={w.id}
            aria-pressed={w.id === active && !w.min}
            onClick={() => wm.taskbarClick(w.id)}
            onContextMenu={(e) => {
              e.preventDefault();
              setMenu({ id: w.id, left: Math.min(e.clientX, window.innerWidth - 210) });
            }}
          >
            <KindIcon kind={w.kind} />
            <span className="fw-task-name">{w.title.split('/').pop()}</span>
          </button>
        ))}
      </span>
      {menu && (
        // eslint-disable-next-line jsx-a11y/no-static-element-interactions
        <div className="fw-pop fw-pop-up" ref={ref} data-testid="task-menu" style={{ left: menu.left }}>
          <button type="button" className="fw-pop-item" data-testid="task-bring-back" onClick={() => { wm.bringBack(menu.id); close(); }}>
            <Ico of={Icons.TableOutlined} /> Bring back to centre
          </button>
          <button type="button" className="fw-pop-item" data-testid="task-minimise" onClick={() => { wm.setMin(menu.id, true); close(); }}>
            <Ico of={Icons.MinusOutlined} /> Minimise
          </button>
          <button type="button" className="fw-pop-item" onClick={() => { wm.close(menu.id); close(); }}>
            <Ico of={Icons.CloseOutlined} /> Close
          </button>
        </div>
      )}
    </footer>
  );
}

function Shell({ parts }: { parts: Parts }) {
  const { phone } = usePrefs();
  const { Menu, Wrap } = parts;
  const [menuOpen, setMenuOpen] = useState(false);
  const open = (k: WinKind) => {
    wm.open(k);
    setMenuOpen(false);
  };
  useEffect(() => {
    if (!phone) setMenuOpen(false);
  }, [phone]);
  return (
    <Wrap>
      <div className={`fw-shell${phone ? ' phone' : ''}`} data-testid="shell">
        <TopBar parts={parts} onMenu={() => setMenuOpen((m) => !m)} />
        <div className="fw-middle">
          {(!phone || menuOpen) && (
            <nav className={`fw-menu${phone ? ' overlay' : ''}`} data-testid="menu" aria-label="Main menu">
              <Menu onOpen={open} />
            </nav>
          )}
          <Workspace parts={parts} />
        </div>
        <Taskbar />
      </div>
    </Wrap>
  );
}

declare const __VARIANT__: string;

function openDemo() {
  // The spec's point: Interfaces, Routes and the firewall log at the same time.
  const ws = wm.workspace();
  if (!ws) return;
  const s = prefs.get().density === 'comfortable' ? 1.34 : 1;
  const g = 10;
  const inner = ws.width - 4 * g;
  const w1 = Math.round(inner * 0.37);
  const w2 = Math.round(inner * 0.42);
  const w3 = inner - w1 - w2;
  const topH = Math.round(240 * s);
  const zonesH = Math.round(304 * s);
  const logH = Math.round(270 * s);
  const logW = Math.round((ws.width - 3 * g) * 0.6);
  const connY = g + topH + g + logH + g;
  wm.open('interfaces', { x: g, y: g, w: w1, h: topH });
  wm.open('routes', { x: g * 2 + w1, y: g, w: w2, h: topH });
  wm.open('zones', { x: g * 3 + w1 + w2, y: g, w: w3, h: zonesH });
  wm.open('log', { x: g, y: g * 2 + topH, w: logW, h: logH });
  wm.open('graph', { x: g * 2 + logW, y: g * 2 + zonesH, w: ws.width - logW - g * 3, h: logH - (zonesH - topH) });
  wm.open('conn', { x: g, y: connY, w: ws.width - g * 2, h: Math.max(200, ws.height - connY - g) });
}

export function mount(parts: Parts) {
  // Named so the harness can drive and read the app.
  (window as unknown as { __spike: unknown }).__spike = {
    variant: __VARIANT__,
    store,
    wm,
    views,
    prefs,
    setLive,
    setVisibleHint,
    setZoneColour,
    openDemo,
  };
  const params = new URLSearchParams(location.search);
  if (params.has('nofit')) wm.setFitEnabled(false);
  if (params.has('demo')) setTimeout(openDemo, 50);
  else if (!params.has('empty') && !wm.restoreSession()) {
    wm.open('conn', { x: 16, y: 12 });
    wm.open('graph', { x: 1200, y: 470 });
  }
  wm.enableSession();
  if (!params.has('still')) setLive(true);
  createRoot(document.getElementById('root')!).render(<Shell parts={parts} />);
}

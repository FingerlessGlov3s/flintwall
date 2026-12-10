import { lazy, memo, Suspense, useLayoutEffect, useRef, useState, type RefObject } from 'react';
import { Rnd } from 'react-rnd';
import { App, Button, Spin } from 'antd';
import { BorderOutlined, CloseOutlined, ExportOutlined, MinusOutlined, PushpinFilled, PushpinOutlined, SwitcherOutlined } from '@ant-design/icons';
import { useSchema } from '../api/stores';
import { t } from '../i18n';
import { MIN_H, MIN_W, PHONE_WIDTH, snapFor } from '../wm/geometry';
import { subtitleOf, titleOf, useWindows, wm, type Win } from '../wm/store';
import { kindSpec } from '../wm/kinds';
import { useTitlesVersion } from '../wm/titles';
import { WinIcon } from './icons';
import { DocsLink } from '../docs/DocsLink';
import { isPinned, pin, useFavs } from './favs';
import { keepHere, popOut, popStore, usePopVersion } from '../pop/main';
import { keyMove } from './winkeys';
import { useFocusFollow } from './focusfollow';

// Each window type is a chunk of its own, loaded when the first such window opens, so the login and the shell
// are what the first load carries (M8-1-STAGES, A-4270).
const ListWindow = lazy(() => import('../windows/ListWindow').then((m) => ({ default: m.ListWindow })));
const InterfacesWindow = lazy(() => import('../windows/InterfacesWindow').then((m) => ({ default: m.InterfacesWindow })));
const ObjectWindow = lazy(() => import('../windows/ObjectWindow').then((m) => ({ default: m.ObjectWindow })));
// The special windows of the firewall and the log: one chunk, as they share the search, the table and the details.
const FirewallWindow = lazy(() => import('../fw/FirewallWindow').then((m) => ({ default: m.FirewallWindow })));
const LogWindow = lazy(() => import('../fw/LogWindow').then((m) => ({ default: m.LogWindow })));
const EventWindow = lazy(() => import('../fw/EventWindow').then((m) => ({ default: m.EventWindow })));
const AddressWindow = lazy(() => import('../fw/AddressWindow').then((m) => ({ default: m.AddressWindow })));

/** An element's inner size, kept current by a ResizeObserver. Virtual tables need numbers (06-webui.md). */
export function useSize(ref: RefObject<HTMLElement | null>) {
  const [size, setSize] = useState({ width: 0, height: 0 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const report = () => setSize((s) => (s.width === el.clientWidth && s.height === el.clientHeight ? s : { width: el.clientWidth, height: el.clientHeight }));
    report();
    const ro = new ResizeObserver(report);
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);
  return size;
}

export function Body({ win }: { win: Win }) {
  const ref = useRef<HTMLDivElement>(null);
  const size = useSize(ref);
  const { byPath } = useSchema();
  const o = byPath.get(win.path);
  const spec = kindSpec(win.kind);
  return (
    <div className="fw-win-body" ref={ref}>
      <Suspense fallback={<Spin size="small" className="fw-win-loading" />}>
        {spec ? (
          (!spec.needsSize || size.height > 0) && <spec.body winId={win.id} arg={win.arg} row={win.row} path={win.path} width={size.width} height={size.height} />
        ) : win.kind === 'firewall' ? (
          size.height > 0 && <FirewallWindow winId={win.id} arg={win.arg} width={size.width} height={size.height} />
        ) : win.kind === 'log' ? (
          size.height > 0 && <LogWindow winId={win.id} arg={win.arg} width={size.width} height={size.height} />
        ) : win.kind === 'event' ? (
          <EventWindow winId={win.id} arg={win.arg} />
        ) : win.kind === 'address' ? (
          <AddressWindow winId={win.id} addr={win.row ?? ''} />
        ) : !o ? (
          <div className="fw-empty">{t('win.no-object', { path: win.path })}</div>
        ) : win.kind === 'list' ? (
          size.height > 0 &&
          (win.path === '/interface' ? <InterfacesWindow object={o} width={size.width} height={size.height} winId={win.id} arg={win.arg} /> : <ListWindow object={o} width={size.width} height={size.height} winId={win.id} />)
        ) : (
          <ObjectWindow object={o} row={win.row} winId={win.id} fill={win.arg} />
        )}
      </Suspense>
    </div>
  );
}

/** A window's docs page: its object's, for a window of a schema path. */
const docsPath = (w: Win) => (w.kind === 'list' || w.kind === 'object' ? w.path : '');

function TitleBar({ win, phone }: { win: Win; phone?: boolean }) {
  useTitlesVersion();
  const title = titleOf(win);
  const sub = subtitleOf(win);
  const { message } = App.useApp();
  const favs = useFavs();
  const pinned = isPinned(favs.favourites, win);
  const doPin = async () => {
    const r = await pin(win);
    if (!r.ok) message.warning(t(r.why === 'long' ? 'fav.long' : 'fav.full'));
  };
  const doPop = () => {
    if (popOut(win.id) === 'blocked') message.warning({ content: t('pop.blocked'), duration: 8 });
  };
  return (
    <div
      className="fw-win-title"
      data-testid="win-title"
      onDoubleClick={() => wm.toggleMax(win.id)}
      // The keyboard's way to move and size a window, for those who can't drag (WCAG 2.5.7): the arrows move it,
      // Shift and the arrows size it, from the title bar, which takes focus.
      tabIndex={0}
      role="group"
      aria-label={t('win.title', { title })}
      aria-keyshortcuts="ArrowLeft ArrowRight ArrowUp ArrowDown Shift+ArrowLeft Shift+ArrowRight Shift+ArrowUp Shift+ArrowDown"
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget || phone) return;
        if (keyMove(win.id, e.key, e.shiftKey, e.ctrlKey)) e.preventDefault();
      }}
    >
      <WinIcon kind={win.kind} path={win.path} />
      <span className="fw-win-name" title={sub ? `${title} (${sub})` : title}>
        {title}
        {sub && (
          <span className="fw-win-sub" data-testid="win-subtitle">
            {sub}
          </span>
        )}
      </span>
      {/* An object window's Enabled switch is drawn here by the window itself (A-4980). */}
      {win.kind === 'object' && <span className="fw-win-slot" id={`fw-slot-${win.id}`} data-testid="win-slot" />}
      <span className="fw-win-btns">
        {docsPath(win) && <DocsLink path={docsPath(win)} className="fw-win-btn fw-win-docs" />}
        <button type="button" className={`fw-win-btn${pinned ? ' fw-win-pinned' : ''}`} aria-label={pinned ? t('fav.unpin') : t('fav.pin')} aria-pressed={pinned} title={pinned ? t('fav.unpin') : t('fav.pin')} data-testid="win-pin" onClick={() => void doPin()}>
          {pinned ? <PushpinFilled /> : <PushpinOutlined />}
        </button>
        {!phone && typeof window.open === 'function' && (
          <button type="button" className="fw-win-btn" aria-label={t('pop.out')} title={t('pop.out.help')} data-testid="win-pop" onClick={doPop}>
            <ExportOutlined />
          </button>
        )}
        {!phone && (
          <>
            <button type="button" className="fw-win-btn" aria-label={t('win.minimise')} title={t('win.minimise')} data-testid="win-min" onClick={() => wm.minimise(win.id)}>
              <MinusOutlined />
            </button>
            <button type="button" className="fw-win-btn" aria-label={win.max ? t('win.restore') : t('win.maximise')} title={win.max ? t('win.restore') : t('win.maximise')} data-testid="win-max" onClick={() => wm.toggleMax(win.id)}>
              {win.max ? <SwitcherOutlined /> : <BorderOutlined />}
            </button>
          </>
        )}
        <button type="button" className="fw-win-btn fw-win-close" aria-label={t('win.close')} title={t('win.close')} data-testid="win-close" onClick={() => wm.close(win.id)}>
          <CloseOutlined />
        </button>
      </span>
    </div>
  );
}

/** A window a saved layout or view has popped out, with no browser window of its own yet: one click pops it. */
function PopWanted({ win }: { win: Win }) {
  const { message } = App.useApp();
  return (
    <div className="fw-pop-wanted" role="status" data-testid="pop-wanted">
      <span>{t('pop.wanted')}</span>
      <Button size="small" type="primary" onClick={() => popOut(win.id) === 'blocked' && message.warning({ content: t('pop.blocked'), duration: 8 })} data-testid="pop-again">
        {t('pop.out')}
      </Button>
      <Button size="small" onClick={() => keepHere(win.id)} data-testid="pop-keep">
        {t('pop.keep')}
      </Button>
    </div>
  );
}

const Floating = memo(function Floating({ win, active, workspace }: { win: Win; active: boolean; workspace: RefObject<HTMLElement | null> }) {
  // A window opened now (it is the one in front as it mounts) takes focus at its title bar, so the keyboard is
  // where the new window is (A-4374); a layout put back at login moves focus only to the window in front.
  const inner = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (active && !win.min && !document.activeElement?.closest('.fw-win, [role="dialog"], [role="menu"]')) inner.current?.querySelector<HTMLElement>('.fw-win-title')?.focus({ preventScroll: true });
    // on mount only
  }, []);
  return (
    <Rnd
      className={`fw-win${active ? ' fw-win-active' : ''}`}
      data-testid="window"
      data-winid={win.id}
      data-kind={win.kind}
      data-path={win.path}
      style={{ zIndex: win.z, display: win.min ? 'none' : undefined }}
      size={win.max ? { width: '100%', height: '100%' } : { width: win.w, height: win.h }}
      position={win.max ? { x: 0, y: 0 } : { x: win.x, y: win.y }}
      bounds="parent"
      minWidth={MIN_W}
      minHeight={MIN_H}
      dragHandleClassName="fw-win-title"
      cancel=".fw-win-btn, .fw-win-slot"
      disableDragging={win.max}
      enableResizing={!win.max}
      // Off: the hack writes a <style> element, which the policy refuses (the UI spike).
      enableUserSelectHack={false}
      onMouseDown={() => wm.focus(win.id)}
      onDragStop={(e, d) => {
        const ws = wm.workspace();
        const rect = workspace.current?.getBoundingClientRect();
        const pt = 'clientX' in e && rect ? { x: e.clientX - rect.left, y: e.clientY - rect.top } : null;
        const snap = ws && pt ? snapFor(pt, ws) : null;
        if (snap) wm.snap(win.id, snap);
        else wm.place(win.id, { x: d.x, y: d.y, w: win.w, h: win.h });
      }}
      onResizeStop={(_e, _dir, ref, _delta, pos) => wm.resized(win.id, { x: pos.x, y: pos.y, w: ref.offsetWidth, h: ref.offsetHeight })}
    >
      {/* Focus moved into a window from the keyboard brings it to the front, so what has focus is never covered by
          another window (WCAG 2.4.11, A-4374). */}
      <div className="fw-win-inner" ref={inner} onFocus={() => wm.active() !== win.id && wm.focus(win.id)}>
        <TitleBar win={win} />
        {win.pop && <PopWanted win={win} />}
        {/* A minimised window unmounts its content, which also stops its polling. */}
        {!win.min && <Body win={win} />}
      </div>
    </Rnd>
  );
});

// The workspace. Below the phone width, the window in front fills it and the taskbar switches between them
// (D-11); none of the geometry applies there.
export function Desktop() {
  const all = useWindows();
  usePopVersion();
  // A window whose browser window is open is drawn there, not here (it asks for nothing here either).
  const wins = all.filter((w) => !(w.pop && popStore.isLive(w.uid)));
  const ref = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    const el = ref.current!;
    const report = () => wm.setWorkspace({ width: el.clientWidth, height: el.clientHeight });
    report();
    const ro = new ResizeObserver(report);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  useFocusFollow(wm.active(), wm.focusSeq());
  const ws = wm.workspace();
  const phone = !!ws && ws.width < PHONE_WIDTH;
  const top = phone ? wins.filter((w) => !w.min).reduce<Win | null>((a, b) => (!a || b.z > a.z ? b : a), null) : null;
  const shownIds = wins.map((w) => w.id).join(',');
  return (
    <main ref={ref} className={`fw-work${phone ? ' fw-work-phone' : ''}`} data-testid="workspace" data-phone={phone ? '1' : '0'}>
      {phone
        ? top && (
            <div className="fw-win fw-win-phone fw-win-active" data-testid="window" data-winid={top.id} data-kind={top.kind} data-path={top.path}>
              <div className="fw-win-inner">
                <TitleBar win={top} phone />
                <Body key={top.id} win={top} />
              </div>
            </div>
          )
        : wins.map((w) => <Floating key={w.id} win={w} active={w.id === wm.active()} workspace={ref} />)}
      {wins.length === 0 && (
        <div className="fw-work-hint" data-shown={shownIds}>
          {all.length ? t('work.all-out') : t('work.empty')}
        </div>
      )}
    </main>
  );
}

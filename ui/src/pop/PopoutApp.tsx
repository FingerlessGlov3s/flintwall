import { useEffect, useRef, useState } from 'react';
import { Button, Spin } from 'antd';
import { CloseOutlined, ExportOutlined } from '@ant-design/icons';
import { boot, useSession } from '../api/session';
import { events } from '../api/events';
import { loadZone } from '../tz/zonepref';
import { candidateStore, findCandidate, loadPrefs, loadSchema, refreshPending, useCandidate } from '../api/stores';
import { t } from '../i18n';
import { setBuild } from '../docs/docs';
import { subtitleOf, titleOf, useWindows, wm, type SavedWin } from '../wm/store';
import { Body } from '../shell/Desktop';
import { WinIcon } from '../shell/icons';
import { ContextHost } from '../ctx/ContextHost';
import { CtxDialogs } from '../ctx/dialogs';
import { CHANNEL, isMsg, type Msg } from './protocol';

// A pop-out page (A-4362): one window, full page, in the same session. It finds its window by asking the main page
// over the channel, shows it with the same components and data, polls as any window does, and gets live events
// from the main page's socket. Its window's own state goes back to the main page, so the layout and saved views
// have it; a window opened from it opens in the main page. Put back returns it to the workspace; its close button
// closes it.

type Phase = 'booting' | 'asking' | 'shown' | 'missing' | 'ended';

export function PopoutApp({ uid }: { uid: string }) {
  const s = useSession();
  const cand = useCandidate();
  const wins = useWindows();
  const [phase, setPhase] = useState<Phase>('booting');
  const [mainGone, setMainGone] = useState(false);
  const ch = useRef<BroadcastChannel | null>(null);
  const owner = useRef('');
  const lastArg = useRef<string | undefined>(undefined);

  useEffect(() => {
    void boot();
  }, []);
  useEffect(() => {
    if (s.phase === 'ready' && phase === 'booting') {
      setPhase('asking');
      void Promise.all([loadSchema(), loadPrefs(), loadZone(), s.self ? findCandidate(s.self.user).catch(() => undefined) : undefined]);
    }
    if (s.phase !== 'ready' && s.phase !== 'loading' && phase !== 'booting') setPhase('ended');
  }, [s.phase, phase]);

  const active = phase === 'asking' || phase === 'shown';
  useEffect(() => {
    if (!active || ch.current) return;
    const c = new BroadcastChannel(CHANNEL);
    ch.current = c;
    const post = (m: Msg) => c.postMessage(m);
    c.onmessage = (ev) => {
      if (!isMsg(ev.data)) return;
      const m = ev.data;
      if (m.t === 'spec' && m.uid === uid) {
        owner.current = m.owner;
        show(m.win);
        setMainGone(false);
        setPhase('shown');
      } else if (m.t === 'who') {
        owner.current = m.owner;
        setMainGone(false);
        post({ t: 'here', uid });
      } else if ('owner' in m && m.owner === owner.current) {
        if (m.t === 'event') {
          if (m.m.type === 'hello') setBuild(m.m.build);
          events.inject(m.m);
        } else if (m.t === 'socket') events.setRemote(m.state);
        else if (m.t === 'logout') window.close();
        else if (m.t === 'cand') {
          // The main page's candidate is this one's: the same changes, the same count.
          candidateStore.set({ id: m.id, ...(m.id ? {} : { pending: 0 }) });
          if (m.id) void refreshPending();
        }
        else if (m.t === 'main-gone') {
          setMainGone(true);
          events.setRemote('down');
        }
      }
    };
    // The window this page shows, without its pop mark: here it is the whole page.
    const show = (win: SavedWin) => {
      lastArg.current = win.arg;
      wm.onSave = null;
      wm.load({ version: 1, windows: [{ ...win, pop: undefined, x: 0, y: 0, min: false, max: true }] });
      wm.restored = true;
      wm.onSave = (l) => {
        const a = l.windows[0]?.arg;
        if (a !== lastArg.current) {
          lastArg.current = a;
          post({ t: 'arg', uid, arg: a });
        }
      };
      wm.redirect = (spec) => post({ t: 'open', uid, spec });
      let mine = candidateStore.get().id;
      candidateStore.subscribe(() => {
        const id = candidateStore.get().id;
        if (id && id !== mine && owner.current) post({ t: 'cand', owner: `pop-${uid}`, id });
        mine = id;
      });
      document.title = `${titleOf(win)} - Flintwall`;
    };
    post({ t: 'want', uid });
    let tries = 0;
    const ask = setInterval(() => {
      if (wm.get().length) return clearInterval(ask);
      if (++tries >= 6) {
        clearInterval(ask);
        setPhase((p) => (p === 'asking' ? 'missing' : p));
        return;
      }
      post({ t: 'want', uid });
    }, 700);
    // Where this browser window is, for the layout: told when it changes, checked every 2 s (moving a window has no event).
    let last = '';
    const geom = setInterval(() => {
      const box = { x: window.screenX, y: window.screenY, w: window.outerWidth, h: window.outerHeight };
      const k = JSON.stringify(box);
      if (k !== last && wm.get().length) {
        last = k;
        post({ t: 'geom', uid, box });
      }
    }, 2000);
    const gone = () => post({ t: 'gone', uid });
    window.addEventListener('pagehide', gone);
    return () => {
      clearInterval(ask);
      clearInterval(geom);
      window.removeEventListener('pagehide', gone);
      c.close();
      ch.current = null;
    };
  }, [active, uid]);

  const win = wins[0];
  const back = () => {
    ch.current?.postMessage({ t: 'back', uid } satisfies Msg);
    setTimeout(() => window.close(), 100);
  };
  const close = () => {
    ch.current?.postMessage({ t: 'close', uid } satisfies Msg);
    setTimeout(() => window.close(), 100);
  };

  if (phase === 'booting' || (phase === 'asking' && !win))
    return (
      <div className="fw-center" data-testid="popout-loading">
        <Spin /> <span>{t('app.loading')}</span>
      </div>
    );
  if (phase === 'missing' || phase === 'ended')
    return (
      <div className="fw-center fw-popout-msg" data-testid="popout-missing" role="alert">
        <p>{phase === 'ended' ? t('pop.ended') : t('pop.missing')}</p>
        <Button size="small" onClick={() => window.close()}>
          {t('win.close')}
        </Button>
      </div>
    );
  return (
    <div className="fw-popout" data-testid="popout" data-uid={uid}>
      <header className="fw-popout-head">
        {win && <WinIcon kind={win.kind} path={win.path} />}
        <span className="fw-win-name">
          {win ? titleOf(win) : ''}
          {win && subtitleOf(win) && <span className="fw-win-sub">{subtitleOf(win)}</span>}
        </span>
        {win?.kind === 'object' && <span className="fw-win-slot" id={`fw-slot-${win.id}`} />}
        <span className="fw-pending" data-testid="pending" data-count={cand.pending}>
          {t('bar.pending', { n: cand.pending })}
        </span>
        <Button size="small" icon={<ExportOutlined rotate={180} />} onClick={back} data-testid="pop-back">
          {t('pop.back')}
        </Button>
        <Button size="small" icon={<CloseOutlined />} aria-label={t('win.close')} title={t('win.close')} onClick={close} data-testid="pop-close" />
      </header>
      {mainGone && (
        <div className="fw-popout-note" role="status" data-testid="pop-main-gone">
          {t('pop.main-gone')}
        </div>
      )}
      {win && (
        <div className="fw-popout-body fw-win fw-win-active" data-testid="window" data-winid={win.id} data-kind={win.kind} data-path={win.path}>
          <div className="fw-win-inner">
            <Body win={win} />
          </div>
        </div>
      )}
      <ContextHost />
      <CtxDialogs />
    </div>
  );
}

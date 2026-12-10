import { useEffect, useState, type ReactNode } from 'react';
import { App as AntApp, ConfigProvider, Spin } from 'antd';
import { boot, logout, noteSkew, refresh, session, useSession } from './api/session';
import { events } from './api/events';
import { BOX, setZoneState } from './tz/time';
import { loadZone } from './tz/zonepref';
import { findCandidate, loadLayout, loadPrefs, loadSchema, onSizesLoaded, saveLayoutSoon, saveSizesSoon, useOptions, usePrefs } from './api/stores';
import { setLanguage, t } from './i18n';
import { useAppliedTheme, useNarrow } from './theme/theme';
import { wm } from './wm/store';
import { listRowsPref } from './wm/viewopts';
import { Mark } from './login/Mark';
import { LoginFlow } from './login/LoginFlow';
import { CoreDown } from './login/CoreDown';
import { Shell } from './shell/Shell';
import { debugHooks } from './debug';
import { loadFavs, noteOpened } from './shell/favs';
import { loadViews, openView, startView, viewsStore } from './views/views';
import { startPopMain, stopPopMain } from './pop/main';
import { installKeys } from './ctx/keys';
import { palette } from './search/Palette';
import { setBuild } from './docs/docs';


// Popups, Modal and Drawer go into this element, not document.body: in body, Modal and Drawer write a <style>
// to lock the page's scroll, which the policy refuses (the strict policy's step 4). The webtop never scrolls.
const overlayRoot = () => document.getElementById('fw-overlays') ?? document.body;

/** What the UI does once a session is whole: everything it needs, then the last layout. */
async function enterSession() {
  const self = session.get().self;
  // The socket's ping carries the box's clock: the clock check on each reconnect, and every 10 s after.
  events.start(noteSkew);
  await Promise.all([loadSchema(), loadPrefs(), loadZone(), loadViews(), loadFavs(), self ? findCandidate(self.user).catch(() => undefined) : undefined]);
  // The default view, when one is set and still there; else the last layout (06-webui.md: After login). A default
  // that names a view since deleted is said, not passed over quietly.
  const v = viewsStore.get();
  const start = startView(v.raw, v.def);
  let last: unknown = null;
  // Each kind's remembered size comes with the rest of ui-state (A-4540).
  onSizesLoaded((entries) => wm.setSizes(entries));
  try {
    last = await loadLayout();
  } catch {
    /* no layout yet, or none readable: an empty workspace */
  }
  if (start.view) {
    // The last layout is still read, for the columns it loads; the view is what opens.
    openView(start.view, 'replace');
  } else {
    wm.load(last);
    viewsStore.set({ missing: start.missing });
  }
  wm.restored = true;
  wm.onSave = (l) => saveLayoutSoon(l);
  wm.onOpen = (spec) => noteOpened(spec);
  wm.onSizes = (entries) => saveSizesSoon(entries);
  // Pop-outs of this layout that are still open (a reload of this page) say so and stay out.
  startPopMain();
}

function leaveSession(loggedOut: boolean) {
  stopPopMain(loggedOut);
  wm.restored = false;
  wm.onSave = null;
  wm.onOpen = null;
  wm.onSizes = null;
  wm.setSizes([]);
  wm.closeAll();
  setZoneState({ pref: BOX, box: '' });
  events.stop();
}

/** The theme and density every page has, live, from the user's preferences once they are known. */
export function Frame({ children }: { children: ReactNode }) {
  const s = useSession();
  const prefs = usePrefs();
  const ready = s.phase === 'ready';
  const narrow = useNarrow();
  const rows = listRowsPref(useOptions().entries);
  useEffect(() => {
    const h = document.documentElement;
    if (ready && rows !== 'normal') h.dataset.rows = rows;
    else delete h.dataset.rows;
  }, [ready, rows]);
  const theme = useAppliedTheme(ready ? prefs.theme : 'system', narrow ? 'comfortable' : ready ? prefs.density : 'compact');
  return (
    <ConfigProvider theme={theme} getPopupContainer={overlayRoot}>
      <AntApp className="fw-app">{children}</AntApp>
    </ConfigProvider>
  );
}

export function App() {
  const s = useSession();
  const ready = s.phase === 'ready';
  const [entered, setEntered] = useState(false);

  useEffect(() => {
    setLanguage('en');
    debugHooks();
    void boot();
  }, []);

  useEffect(() => {
    if (ready && !entered) {
      setEntered(true);
      void enterSession();
    }
    if (!ready && entered) {
      setEntered(false);
      leaveSession(s.phase === 'login');
    }
  }, [ready, entered]);

  // Ctrl+K and the menu key, while the shell is up.
  useEffect(() => (ready ? installKeys(() => palette.open()) : undefined), [ready]);

  // The session's own messages: a warning before the idle limit, and its end.
  useEffect(
    () =>
      events.on((m) => {
        if (m.type === 'session' && m.op === 'ended') void logout(String(m.reason ?? '').startsWith('idle') ? 'idle' : 'ended');
        if (m.type === 'session' && m.op === 'ending') window.dispatchEvent(new CustomEvent('fw-idle-warning', { detail: m.in }));
        if (m.type === 'hello' && events.get().restarted) void refresh();
        if (m.type === 'hello') setBuild(m.build);
      }),
    [],
  );

  let body;
  switch (s.phase) {
    case 'loading':
      body = (
        <main className="fw-login" data-testid="loading">
          <div className="fw-login-card">
            <Mark />
            <h1 className="fw-login-box">Flintwall</h1>
            <div className="fw-login-wait" role="status">
              <Spin size="small" /> <span>{t('app.loading')}</span>
            </div>
          </div>
        </main>
      );
      break;
    case 'core-down':
      body = <CoreDown />;
      break;
    case 'ready':
      body = <Shell />;
      break;
    default:
      body = <LoginFlow />;
  }
  return <Frame>{body}</Frame>;
}

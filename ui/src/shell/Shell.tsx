import { useEffect, useState } from 'react';
import { installScrollFocus } from './scrollfocus';
import { TopBar } from './TopBar';
import { LeftMenu } from './LeftMenu';
import { BottomBar } from './BottomBar';
import { Desktop } from './Desktop';
import { IdleWarning } from './IdleWarning';
import { Toasts } from './Alerts';
import { ContextHost } from '../ctx/ContextHost';
import { CtxDialogs } from '../ctx/dialogs';
import { Palette } from '../search/Palette';
import { EscClose } from './esc';
import { useZone } from '../tz/zonepref';

// The webtop: the top bar, the menu on the left, the windows, and the bottom bar (06-webui.md, Layout).
// On a phone the menu is hidden behind the top bar's menu button, and closes when something is opened from it.
export function Shell() {
  const [menu, setMenu] = useState(false);
  useEffect(() => installScrollFocus(), []);
  // A change of the display zone redraws every open window, so no time is left in the old zone (A-5300).
  const zone = useZone();
  return (
    <div className={`fw-shell${menu ? ' fw-menu-shown' : ''}`} data-testid="shell">
      <TopBar onMenu={() => setMenu((m) => !m)} />
      <div className="fw-middle">
        <LeftMenu onOpened={() => setMenu(false)} />
        <Desktop key={zone.rev} />
      </div>
      <BottomBar />
      <IdleWarning />
      <Toasts />
      <ContextHost />
      <CtxDialogs />
      <Palette />
      <EscClose />
    </div>
  );
}

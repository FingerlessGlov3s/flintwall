import { useSyncExternalStore } from 'react';
import { Button, Dropdown, Segmented, Tooltip } from 'antd';
import { AppstoreOutlined, KeyOutlined, SettingOutlined, BlockOutlined, LogoutOutlined, MenuFoldOutlined, MenuOutlined, MenuUnfoldOutlined, PauseOutlined, CaretRightOutlined, SearchOutlined, UserOutlined } from '@ant-design/icons';
import { logout, useSession } from '../api/session';
import { setPref, usePrefs, type Density } from '../api/stores';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { wm } from '../wm/store';
import { ClockWarning } from './ClockWarning';
import { ZoneChip } from '../tz/ZoneChip';
import { SafeModeToggle } from '../special/safe/SafeModeToggle';
import { ViewsMenu } from '../views/ViewsMenu';
import { AlarmCount } from './Alerts';
import { palette } from '../search/Palette';
import { livePause } from '../windows/live';
import { setMenuShown, useFavs } from './favs';
import { titleOf, useWindows } from '../wm/store';
import { WinIcon } from './icons';
import { TopStatus } from '../topbar/Status';
import { openChangePassword, openPreferences } from '../special/register-g3';

/** On a phone: the open windows, to switch between, as the taskbar does on a desk (06-webui.md, Phones). */
function Switcher() {
  const wins = useWindows();
  return (
    <Dropdown
      trigger={['click']}
      menu={{
        items: wins.length
          ? [...wins].sort((a, b) => a.seq - b.seq).map((w) => ({ key: String(w.id), icon: <WinIcon kind={w.kind} path={w.path} />, label: titleOf(w), onClick: () => wm.restore(w.id) }))
          : [{ key: 'none', label: t('switch.none'), disabled: true }],
      }}
    >
      <Button size="small" className="fw-phone-only" icon={<BlockOutlined />} aria-label={`${wins.length} ${t('switch.label')}`} data-testid="switcher">
        {wins.length}
      </Button>
    </Dropdown>
  );
}

// Always visible, whatever is open: the box, its version and uptime, the load, memory, temperature and WAN readings
// (topbar/, which fill the free room and give way to a popover when it is narrow), the clock check, the alarm count,
// safe mode, views, pause, reset window positions, the density toggle, and the user's menu with logout.
export function TopBar({ onMenu }: { onMenu: () => void }) {
  const s = useSession();
  const p = usePrefs();
  const favs = useFavs();
  const paused = useSyncExternalStore(livePause.subscribe, livePause.get);
  return (
    <header className="fw-top" data-testid="top-bar">
      <Button size="small" className="fw-phone-only" icon={<MenuOutlined />} aria-label={t('menu.label')} onClick={onMenu} data-testid="menu-button" />
      <Tooltip placement="bottomLeft" title={favs.menuShown ? t('menu.hide') : t('menu.show')}>
        <Button
          size="small"
          className="fw-desk-only"
          icon={favs.menuShown ? <MenuFoldOutlined /> : <MenuUnfoldOutlined />}
          aria-label={favs.menuShown ? t('menu.hide') : t('menu.show')}
          aria-expanded={favs.menuShown}
          aria-controls="fw-left-menu"
          onClick={() => setMenuShown(!favs.menuShown)}
          data-testid="menu-toggle"
        />
      </Tooltip>
      <Switcher />
      <span className="fw-box-name" data-testid="box-name">
        <Text value={s.info?.box || 'Flintwall'} />
      </span>
      <ClockWarning compact />
      <ZoneChip />
      {p.error && (
        <span className="fw-chip fw-chip-warn" role="status" title={p.error}>
          {t('prefs.failed')}
        </span>
      )}
      <TopStatus />
      <Tooltip title={t('search.button.help')}>
        <Button size="small" icon={<SearchOutlined />} onClick={() => palette.open()} aria-label={t('search.button')} aria-keyshortcuts="Control+K" data-testid="search-button">
          <span className="fw-hide-narrow">{t('search.button')}</span>
        </Button>
      </Tooltip>
      <AlarmCount />
      <SafeModeToggle />
      <ViewsMenu />
      <Tooltip title={paused ? t('live.resume.help') : t('live.pause.help')}>
        <Button size="small" icon={paused ? <CaretRightOutlined /> : <PauseOutlined />} aria-pressed={paused} onClick={() => livePause.set(!paused)} data-testid="live-pause" className={paused ? 'fw-paused' : undefined}>
          <span className="fw-hide-narrow">{paused ? t('live.paused') : t('live.pause')}</span>
        </Button>
      </Tooltip>
      <Tooltip title={t('top.reset.help')}>
        <Button size="small" icon={<AppstoreOutlined />} aria-label={t('top.reset')} onClick={() => wm.resetPositions()} data-testid="reset-positions">
          <span className="fw-hide-narrow">{t('top.reset')}</span>
        </Button>
      </Tooltip>
      <Segmented
        size="small"
        aria-label={t('top.density')}
        data-testid="density"
        value={p.density}
        options={[
          { value: 'compact', label: t('top.density.compact') },
          { value: 'comfortable', label: t('top.density.comfortable') },
        ]}
        onChange={(v) => void setPref({ density: v as Density })}
      />
      <Dropdown
        trigger={['click']}
        menu={{
          items: [
            { key: 'who', label: <Text value={`${s.self?.user ?? ''} (${s.self?.group ?? ''})`} />, disabled: true },
            { type: 'divider' },
            { key: 'password', icon: <KeyOutlined />, label: t('user.password'), onClick: () => void openChangePassword() },
            { key: 'prefs', icon: <SettingOutlined />, label: t('user.prefs'), onClick: () => void openPreferences() },
            { type: 'divider' },
            { key: 'logout', icon: <LogoutOutlined />, label: t('top.logout'), onClick: () => void logout() },
          ],
        }}
      >
        <Button size="small" icon={<UserOutlined />} aria-label={s.self?.user ?? undefined} data-testid="user-menu">
          <span className="fw-hide-narrow">
            <Text value={s.self?.user ?? ''} />
          </span>
        </Button>
      </Dropdown>
    </header>
  );
}

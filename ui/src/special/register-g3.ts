import { lazy } from 'react';
import { KeyOutlined, ToolOutlined } from '@ant-design/icons';
import { registerKind } from '../wm/kinds';
import { wm } from '../wm/store';
import { t } from '../i18n';

// Preferences and Change my password, both from the user menu. Chunks of their own.
const PrefsWindow = lazy(() => import('./prefs/PrefsWindow').then((m) => ({ default: m.PrefsWindow })));
const PasswordWindow = lazy(() => import('./prefs/PasswordWindow').then((m) => ({ default: m.PasswordWindow })));

export const PREFS_PATH = '/system/user/preferences';
export const PASSWORD_PATH = '/system/user/password';

export function registerG3() {
  registerKind({ kind: 'prefs', size: [600, 640], title: () => t('prefs.title'), icon: ToolOutlined, body: PrefsWindow, single: true });
  registerKind({ kind: 'mypassword', size: [480, 440], title: () => t('pw.title'), icon: KeyOutlined, body: PasswordWindow, single: true });
}

export const openPreferences = () => wm.open({ kind: 'prefs', path: PREFS_PATH, row: '' });
export const openChangePassword = () => wm.open({ kind: 'mypassword', path: PASSWORD_PATH, row: '' });

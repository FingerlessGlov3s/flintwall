import { lazy } from 'react';
import { SettingOutlined } from '@ant-design/icons';
import { registerKind } from '../wm/kinds';
import { wm } from '../wm/store';
import { t } from '../i18n';

// The window kinds: the web UI settings window, which /system/user/ui-state's menu entry and
// search hit open in place of the generated form (A-4670). A chunk of its own, loaded when it first opens.
const UiStateWindow = lazy(() => import('./uistate/UiStateWindow').then((m) => ({ default: m.UiStateWindow })));

export const UI_STATE_PATH = '/system/user/ui-state';

export function registerD1() {
  registerKind({ kind: 'uistate', size: [980, 640], title: () => t('uis.title'), icon: SettingOutlined, body: UiStateWindow, single: true });
}

export const openUiSettings = () => wm.open({ kind: 'uistate', path: UI_STATE_PATH, arg: '{}' });

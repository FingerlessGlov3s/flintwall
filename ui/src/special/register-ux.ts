import { lazy } from 'react';
import { EyeInvisibleOutlined, FileTextOutlined, TagsOutlined } from '@ant-design/icons';
import { registerKind } from '../wm/kinds';
import { t } from '../i18n';
import { AddToAliasWindow } from '../ctx/dialogs';
import { SensorIgnoreWindow } from '../ctx/sensorignore';

// The window kinds: a log line's own window, which the Log window opens as the Firewall window opens
// event details (A-4487). It shares the firewall chunk's model, so it loads with the Log window's code.
const LogLineWindow = lazy(() => import('../fw/LogLineWindow').then((m) => ({ default: m.LogLineWindow })));

// The address menu's Add to alias and a sensor's Ignore: small windows of their own, never dialogs (A-4854).
// Both are small and already in the main chunk, with the menus that open them.

export function registerUx() {
  registerKind({ kind: 'add-alias', size: [520, 260], title: (w) => t('ctx.add-alias.window', { v: w.arg ?? '' }), icon: TagsOutlined, body: AddToAliasWindow });
  registerKind({ kind: 'ignore-sensor', size: [520, 300], title: (w) => t('sensor.ignore.window', { v: w.arg ?? '' }), icon: EyeInvisibleOutlined, body: SensorIgnoreWindow });
  registerKind({ kind: 'logline', size: [720, 460], title: () => t('log.line.title'), icon: FileTextOutlined, body: LogLineWindow });
}

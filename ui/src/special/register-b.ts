import { lazy } from 'react';
import { ApiOutlined, AreaChartOutlined, CodeOutlined, DashboardOutlined, WifiOutlined } from '@ant-design/icons';
import { registerKind } from '../wm/kinds';
import { SPECIAL_SIZE, specialTitle } from './kinds';

// M8 step 4b's windows (06-webui.md, Special windows), registered with the window manager as step 4a's are
// (ui/src/wm/kinds.ts): the terminal, tcpdump, the traffic graph, the dashboard and the network map. Each is a
// chunk of its own, loaded when its first window opens (A-4270), so xterm.js and uPlot are not in the first load.
const TerminalWindow = lazy(() => import('./term/TerminalWindow').then((m) => ({ default: m.TerminalWindow })));
const CaptureWindow = lazy(() => import('./capture/CaptureWindow').then((m) => ({ default: m.CaptureWindow })));
const TrafficWindow = lazy(() => import('./traffic/TrafficWindow').then((m) => ({ default: m.TrafficWindow })));
const Dashboard = lazy(() => import('./dash/Dashboard').then((m) => ({ default: m.Dashboard })));
const NetMap = lazy(() => import('./net/NetMap').then((m) => ({ default: m.NetMap })));

const title = (kind: string) => (w: { arg?: string }) => specialTitle({ kind, arg: w.arg }) ?? kind;

export function registerSpecialB() {
  registerKind({ kind: 'terminal', size: SPECIAL_SIZE.terminal, title: title('terminal'), icon: CodeOutlined, body: TerminalWindow, needsSize: true });
  registerKind({ kind: 'capture', size: SPECIAL_SIZE.capture, title: title('capture'), icon: WifiOutlined, body: CaptureWindow, needsSize: true });
  registerKind({ kind: 'traffic', size: SPECIAL_SIZE.traffic, title: title('traffic'), icon: AreaChartOutlined, body: TrafficWindow, needsSize: true });
  // One dashboard and one map: opening either again brings the open one forward (open.ts does too).
  registerKind({ kind: 'dashboard', size: SPECIAL_SIZE.dashboard, title: title('dashboard'), icon: DashboardOutlined, body: Dashboard, needsSize: true });
  registerKind({ kind: 'netmap', size: SPECIAL_SIZE.netmap, title: title('netmap'), icon: ApiOutlined, body: NetMap, needsSize: true });
}
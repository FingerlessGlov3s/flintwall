import { lazy } from 'react';
import { AppstoreOutlined, BranchesOutlined, DiffOutlined, ExperimentOutlined, HistoryOutlined, TagsOutlined } from '@ant-design/icons';
import { registerKind } from '../wm/kinds';
import { t } from '../i18n';
import { rulesTitle } from './rules/title';
import { startSessionWatch } from './sessionwatch';

// M8 step 4a's special windows (06-webui.md, Special windows): Diff and commit, History, Firewall rules, the zone
// matrix, the simulator and the alias lookup. Each is a chunk of its own, loaded when its first window opens.

const CommitWindow = lazy(() => import('./commit/CommitWindow').then((m) => ({ default: m.CommitWindow })));
const HistoryWindow = lazy(() => import('./history/HistoryWindow').then((m) => ({ default: m.HistoryWindow })));
const RulesWindow = lazy(() => import('./rules/RulesWindow').then((m) => ({ default: m.RulesWindow })));
const MatrixWindow = lazy(() => import('./rules/MatrixWindow').then((m) => ({ default: m.MatrixWindow })));
const SimulatorWindow = lazy(() => import('./sim/SimulatorWindow').then((m) => ({ default: m.SimulatorWindow })));
const AliasLookupWindow = lazy(() => import('./aliases/AliasLookupWindow').then((m) => ({ default: m.AliasLookupWindow })));

export function registerSpecialA() {
  startSessionWatch();
  // A window is titled by the menu's name for it, with the CLI's path as its small subtitle (A-4981).
  registerKind({ kind: 'commit', size: [900, 620], title: () => t('commit.changes'), subtitle: () => '/diff', icon: DiffOutlined, body: CommitWindow, single: true });
  registerKind({ kind: 'history', size: [960, 560], title: () => t('menu.history'), icon: HistoryOutlined, body: HistoryWindow, single: true });
  registerKind({ kind: 'rules', size: [1100, 600], title: (w) => rulesTitle(w.arg), subtitle: () => '/firewall/rule', icon: BranchesOutlined, body: RulesWindow });
  registerKind({ kind: 'matrix', size: [900, 520], title: () => t('menu.matrix'), subtitle: () => '/firewall/policy matrix', icon: AppstoreOutlined, body: MatrixWindow, single: true });
  registerKind({ kind: 'simulator', size: [900, 600], title: () => t('menu.simulator'), subtitle: () => '/firewall/simulate', icon: ExperimentOutlined, body: SimulatorWindow });
  registerKind({ kind: 'aliases', size: [640, 520], title: () => t('menu.aliases'), subtitle: () => '/firewall/alias-list lookup', icon: TagsOutlined, body: AliasLookupWindow });
}

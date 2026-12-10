import type { ComponentType } from 'react';
import {
  ApiOutlined, BellOutlined, BorderOutlined, BranchesOutlined, CheckOutlined, ClusterOutlined, CloseOutlined, DeleteOutlined, DownOutlined,
  ExperimentOutlined, FireOutlined, GlobalOutlined, LayoutOutlined, LineChartOutlined, MenuOutlined, MinusOutlined, ProfileOutlined,
  SafetyOutlined, SaveOutlined, SwitcherOutlined, TableOutlined,
} from '@ant-design/icons';
import type { WinKind } from './wm';

// One icon set, bundled as inline SVG, so nothing is fetched from anywhere.
export const KIND_ICONS: Record<WinKind, ComponentType> = {
  conn: FireOutlined,
  graph: LineChartOutlined,
  interfaces: ApiOutlined,
  routes: BranchesOutlined,
  log: ProfileOutlined,
  zones: ClusterOutlined,
  probe: ExperimentOutlined,
};

export function KindIcon({ kind }: { kind: WinKind }) {
  const I = KIND_ICONS[kind];
  return <span className="fw-ico" data-kind-icon={kind} aria-hidden="true"><I /></span>;
}

export function Ico({ of: I }: { of: ComponentType }) {
  return <span className="fw-ico" aria-hidden="true"><I /></span>;
}

export const Icons = { BellOutlined, BorderOutlined, CheckOutlined, CloseOutlined, DeleteOutlined, DownOutlined, GlobalOutlined, LayoutOutlined, MenuOutlined, MinusOutlined, SafetyOutlined, SaveOutlined, SwitcherOutlined, TableOutlined };

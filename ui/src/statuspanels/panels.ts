import { lazy, type ComponentType } from 'react';
import type { StatusMeta } from '../schema/types';

// A status tab drawn by hand for an object whose status is better read as cards and tables than as a list of fields
// (A-4667, A-4668): the disk window and the processor window. Every other object's status tab is generated. The
// generated list stays one click away under the panel, so nothing the box reports is out of sight.

export interface PanelProps {
  st: Record<string, unknown>;
  status: StatusMeta[];
}

const DiskStatus = lazy(() => import('./DiskStatus'));
const CpuStatus = lazy(() => import('./CpuStatus'));
const ResourceStatus = lazy(() => import('./ResourceStatus'));

export const IfaceStatus = lazy(() => import('./IfaceStatus'));

const PANELS: Record<string, ComponentType<PanelProps>> = {
  '/system/disk': DiskStatus,
  '/system/cpu': CpuStatus,
  '/system/resource': ResourceStatus,
};

export const statusPanel = (path: string): ComponentType<PanelProps> | undefined => PANELS[path];

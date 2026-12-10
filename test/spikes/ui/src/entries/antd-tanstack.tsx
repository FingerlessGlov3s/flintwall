// Hardened Ant Design for everything except the grid, which is TanStack Table and Virtual.
import { lazy, type ReactNode } from 'react';
import { StyleProvider } from '@ant-design/cssinjs';
import '../generated/antd-base.css';
import '../generated/antd-themes.css';
import { mount } from '../app';
import { AntdMenu, AntdSeg, AntdWrap } from '../parts-antd';

const detached = document.createElement('div');

mount({
  Wrap: ({ children }: { children: ReactNode }) => (
    <StyleProvider container={detached}>
      <AntdWrap mode="hardened">{children}</AntdWrap>
    </StyleProvider>
  ),
  Menu: AntdMenu,
  Seg: AntdSeg,
  Grid: lazy(() => import('../grid-tanstack')),
  Probe: lazy(() => import('../probe-antd')),
});

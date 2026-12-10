// Control: Ant Design's default runtime CSS-in-JS. Under the strict CSP this
// must produce violations. If it doesn't, the violation counter is broken.
import { lazy, type ReactNode } from 'react';
import { mount } from '../app';
import { AntdMenu, AntdSeg, AntdWrap } from '../parts-antd';

mount({
  Wrap: ({ children }: { children: ReactNode }) => <AntdWrap mode="runtime">{children}</AntdWrap>,
  Menu: AntdMenu,
  Seg: AntdSeg,
  Grid: lazy(() => import('../grid-antd')),
  Probe: lazy(() => import('../probe-antd')),
});

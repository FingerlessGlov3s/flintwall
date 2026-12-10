// The documented recipe, exactly: zeroRuntime plus antd/dist/antd.css. Nothing else.
import { lazy, type ReactNode } from 'react';
import 'antd/dist/antd.css';
import { mount } from '../app';
import { AntdMenu, AntdSeg, AntdWrap } from '../parts-antd';

mount({
  Wrap: ({ children }: { children: ReactNode }) => <AntdWrap mode="documented">{children}</AntdWrap>,
  Menu: AntdMenu,
  Seg: AntdSeg,
  Grid: lazy(() => import('../grid-antd')),
  Probe: lazy(() => import('../probe-antd')),
});

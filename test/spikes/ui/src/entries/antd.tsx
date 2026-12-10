// Hardened Ant Design: zeroRuntime, generated static CSS, no <style> reaches the document.
import { lazy, type ReactNode } from 'react';
import { StyleProvider } from '@ant-design/cssinjs';
import '../generated/antd-base.css';
import '../generated/antd-themes.css';
import { mount } from '../app';
import { AntdMenu, AntdSeg, AntdWrap } from '../parts-antd';

// Ant Design still writes its token variables to a <style> element in
// zeroRuntime mode. A detached container is public API, and a <style> outside
// the document never reaches the CSP check. The real values come from
// antd-themes.css.
const detached = document.createElement('div');

mount({
  Wrap: ({ children }: { children: ReactNode }) => (
    <StyleProvider container={detached}>
      <AntdWrap mode="hardened">{children}</AntdWrap>
    </StyleProvider>
  ),
  Menu: AntdMenu,
  Seg: AntdSeg,
  Grid: lazy(() => import('../grid-antd')),
  Probe: lazy(() => import('../probe-antd')),
});

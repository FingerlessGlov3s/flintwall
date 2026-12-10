import { lazy, Suspense } from 'react';
import { createRoot } from 'react-dom/client';
import { StyleProvider } from '@ant-design/cssinjs';
import '../build/generated/antd-base.css';
import '../build/generated/antd-themes.css';
import './styles/shell.css';
import './styles/special-a.css';
import './styles/special-b.css';
import './styles/layout.css';
import './styles/ux-b.css';
import './styles/topbar.css';
import './styles/ux-c.css';
import './styles/ux-e.css';
import './styles/ux-d1.css';
import './styles/ux-d2.css';
import './styles/history.css';
import './styles/ux-f1.css';
import './styles/ux-a1.css';
import './styles/ux-r1.css';
import './styles/ux-u7.css';
import './styles/ux-g3.css';
import './styles/ux-h3.css';
import './styles/ux-h2.css';
import './styles/ux-g2a.css';
import './styles/ux-u6.css';
import { App, Frame } from './App';
import { PopoutApp } from './pop/PopoutApp';
import { popUidOf } from './pop/protocol';
import { registerBuiltinCtx } from './ctx/providers';
import { registerSpecialA } from './special/register-a';
import { registerSpecialB } from './special/register-b';
import { registerUx } from './special/register-ux';
import { registerD1 } from './special/register-d1';
import { registerG3 } from './special/register-g3';
import { registerSizeWant } from './windows/sizewant';

registerSpecialA();
registerSpecialB();
registerUx();
registerD1();
registerG3();
registerSizeWant();

// The strict policy's step 3: Ant Design's run-time token styles go to an element outside the document, which
// never reaches the policy check. Every style the page uses is one of the files above.
const detached = document.createElement('div');

// A pop-out is this page at /#pop=<uid>: one window, in the same session (A-4362).
const popUid = popUidOf(location.hash);
// A help link's reference page, drawn by the box from its own schema while the docs site is not published (A-4373).
const RefPage = lazy(() => import('./docs/RefPage').then((m) => ({ default: m.RefPage })));
const refPage = location.pathname.startsWith('/docs/');
// What right-click offers on an address, a rule, an interface, a zone, a row or a value, in every window (A-4363).
registerBuiltinCtx();

createRoot(document.getElementById('root')!).render(
  <StyleProvider container={detached}>
    {popUid ? (
      <Frame>
        <PopoutApp uid={popUid} />
      </Frame>
    ) : refPage ? (
      <Frame>
        <Suspense fallback={null}>
          <RefPage />
        </Suspense>
      </Frame>
    ) : (
      <App />
    )}
  </StyleProvider>,
);

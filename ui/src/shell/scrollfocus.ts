// A box that scrolls can be scrolled by keyboard only if it can take focus (WCAG 2.1.1; axe's
// scrollable-region-focusable): the shell gives every one of the interface's scrolling boxes a tab stop and a name while
// it scrolls, and takes both away when it stops. A box that holds a control of its own is left alone (its controls are
// the stops). One pass is a read of about twenty boxes, run once the page has been still for a moment, and when a
// window is sized or dropped, never on a timer (INT-DASH-SCROLL).

/** Every class of the interface that sets overflow auto or scroll on a box of text or rows (the stylesheets' list; a repo test keeps it so). */
export const SCROLLERS = [
  '.fw-logline-body', '.fw-addr-body', '.fw-menu-scroll', '.fw-ref', '.fw-hits', '.fw-grid-body', '.fw-object-tabs > .ant-tabs-content-holder', '.fw-object-tabs > .ant-tabs-body-holder',
  '.fw-answer-table', '.fw-groups', '.fw-address > .fw-dl', '.fw-places', '.fw-commit-body', '.fw-hist-body', '.fw-rules-list', '.fw-matrix-scroll', '.fw-aliases-body',
  '.fw-rules-body', '.fw-sim-out', '.fw-cap-out', '.fw-dash-grid', '.fw-dash-body', '.fw-netmap-scroll', '.fw-palette-list', '.fw-lines', '.fw-data-table', '.fw-uis', '.fw-prefs',
  '.fw-list-action', '.fw-ev-action', '.fw-tool-table-wrap', '.fw-tool-raw .fw-lines',
] as const;
const SEL = SCROLLERS.join(',');
const MARK = 'data-fw-scroll';
const ROLE_MARK = 'data-fw-scroll-role';
const STRUCTURE = '[role="grid"], [role="table"], [role="treegrid"], [role="list"], [role="listbox"], [role="menu"], [role="tablist"], [role="row"]';

function nameOf(e: Element): string {
  const win = e.closest('[data-testid="window"]');
  const title = win?.querySelector('.fw-win-name')?.textContent?.trim();
  return `${title ?? e.closest('[aria-label]')?.getAttribute('aria-label') ?? 'Content'}: scrollable content`;
}

/** One pass over root: a scrolling box with no control inside it gets tabindex 0, a region role and a name; one that no longer scrolls loses what this gave it. */
export function scanScrollers(root: ParentNode = document) {
  for (const e of root.querySelectorAll<HTMLElement>(`${SEL},[${MARK}]`)) {
    const scrolls = e.scrollHeight > e.clientHeight + 1 || e.scrollWidth > e.clientWidth + 1;
    const has = e.hasAttribute(MARK);
    if (scrolls && !has) {
      if (e.hasAttribute('tabindex')) continue;
      // A box that says its controls do not stand for it (the dashboard's cards: a row of buttons does not make the box reachable when the rows between them are not) is a stop all the same.
      if (!e.hasAttribute('data-fw-scroll-stop') && e.querySelector('button, a[href], input, select, textarea, [tabindex]')) continue;
      e.setAttribute(MARK, '');
      e.setAttribute('tabindex', '0');
      if (e.hasAttribute('role') || e.matches('ul, ol, dl, table')) continue;
      // The body of a grid or a table is its rows' group: it says so, as a tab stop on a plain box between a grid and its rows
      // breaks the grid's structure. Inside any other structure (a list, a menu) a tab stop only.
      const host = e.parentElement?.closest('[role]');
      if (host && /^(grid|table|treegrid)$/.test(host.getAttribute('role') ?? '') && e.parentElement === host) {
        e.setAttribute('role', 'rowgroup');
        e.setAttribute(ROLE_MARK, '');
        continue;
      }
      if (e.closest(STRUCTURE)) continue;
      e.setAttribute('role', 'region');
      e.setAttribute(ROLE_MARK, '');
      if (!e.hasAttribute('aria-label') && !e.hasAttribute('aria-labelledby')) e.setAttribute('aria-label', nameOf(e));
    } else if (!scrolls && has) {
      e.removeAttribute('tabindex');
      if (e.hasAttribute(ROLE_MARK)) {
        e.removeAttribute('role');
        e.removeAttribute('aria-label');
        e.removeAttribute(ROLE_MARK);
      }
      e.removeAttribute(MARK);
    }
  }
}

let installed = false;
/** Watches the page: a pass after the page has been still for 400 ms, at most one in a second, and after a window is sized. */
export function installScrollFocus() {
  if (installed || typeof document === 'undefined') return;
  installed = true;
  let timer = 0;
  let last = 0;
  const later = (ms = 400) => {
    if (timer) return;
    timer = window.setTimeout(() => {
      timer = 0;
      if (document.hidden) return;
      last = Date.now();
      scanScrollers();
    }, Math.max(ms, 1000 - (Date.now() - last)));
  };
  new MutationObserver(() => later()).observe(document.body, { childList: true, subtree: true });
  window.addEventListener('resize', () => later(100));
  window.addEventListener('pointerup', () => later(100));
  window.addEventListener('keyup', () => later(100));
  later(100);
}

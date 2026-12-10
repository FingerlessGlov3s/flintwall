import { wm } from './wm/store';
import { events } from './api/events';
import { missing } from './i18n';
import { scanScrollers } from './shell/scrollfocus';
import { pushSubs, setPushOff } from './api/push';

// What the browser tour reads and drives: the window manager, the event socket's drop, the catalogue's missing keys,
// and the status push's subscriptions with the switch that makes the page poll instead (the fallback's own checks). Nothing here can do what the page itself cannot.
declare global {
  interface Window {
    __fw?: { wm: typeof wm; events: typeof events; missing: Set<string>; scrollScan: () => void; push: { off: typeof setPushOff; subs: typeof pushSubs } };
  }
}

export function debugHooks() {
  window.__fw = { wm, events, missing, scrollScan: () => scanScrollers(), push: { off: setPushOff, subs: pushSubs } };
}

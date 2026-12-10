import { useSyncExternalStore } from 'react';
import { events } from '../api/events';
import { adoptCandidate, candidateStore, refreshPending } from '../api/stores';
import { newUid, wm, type PopBox } from '../wm/store';
import { CHANNEL, isMsg, popFeatures, popName, popURL, type Msg } from './protocol';

// The main page's side of pop out (A-4362): opening a window's browser window, knowing which are alive, taking
// their state back into the layout (so saved views remember them, and where they were on the screen), handing on
// the event socket's messages, and putting a window back into the workspace when its browser window goes.

/** This page's id among the main pages of the session (several tabs can each have pop-outs). */
export const tabId = newUid();

let ch: BroadcastChannel | null = null;
const live = new Set<string>();
const handles = new Map<string, Window>();
const goneTimers = new Map<string, ReturnType<typeof setTimeout>>();
const ls = new Set<() => void>();
let version = 0;
const notify = () => {
  version++;
  ls.forEach((l) => l());
};

export const popStore = {
  isLive: (uid: string) => live.has(uid),
  subscribe(l: () => void) {
    ls.add(l);
    return () => void ls.delete(l);
  },
};
/** Re-renders on any change of which windows are out. */
export const usePopVersion = () => useSyncExternalStore(popStore.subscribe, () => version);

/** How long a pop-out that said it is going has to come back (a reload) before its window comes home. */
export const GONE_GRACE_MS = 2500;

function post(m: Msg) {
  ch?.postMessage(m);
}

function setLive(uid: string, on: boolean) {
  if (on === live.has(uid)) return;
  if (on) live.add(uid);
  else live.delete(uid);
  notify();
}

function cancelGone(uid: string) {
  clearTimeout(goneTimers.get(uid));
  goneTimers.delete(uid);
}

/** The pop-out went for good: its window comes back into the workspace, in front, as it was. */
function cameHome(uid: string) {
  cancelGone(uid);
  handles.delete(uid);
  setLive(uid, false);
  const w = wm.byUid(uid);
  if (w?.pop) wm.setPop(w.id, undefined);
}

function handle(m: Msg) {
  // A candidate a pop-out made (its first change, before it knew the main page's): this session's from now on.
  if (m.t === 'cand' && m.owner !== tabId && m.id) {
    adoptCandidate(m.id);
    void refreshPending();
    return;
  }
  if (!('uid' in m)) return;
  const w = wm.byUid(m.uid);
  switch (m.t) {
    case 'want':
    case 'here':
      if (!w?.pop) return;
      cancelGone(m.uid);
      setLive(m.uid, true);
      if (m.t === 'want') {
        const { id: _id, seq: _seq, ...win } = w;
        post({ t: 'spec', uid: m.uid, owner: tabId, win });
      }
      post({ t: 'cand', owner: tabId, id: candidateStore.get().id });
      return;
    case 'arg':
      if (w?.pop) wm.setArg(w.id, m.arg ?? '');
      return;
    case 'geom':
      if (w?.pop) wm.setPop(w.id, m.box);
      return;
    case 'open':
      if (w?.pop) {
        wm.open(m.spec);
        window.focus();
      }
      return;
    case 'back':
      if (!w) return;
      handles.get(m.uid)?.close();
      cameHome(m.uid);
      return;
    case 'close':
      if (!w) return;
      cancelGone(m.uid);
      handles.delete(m.uid);
      setLive(m.uid, false);
      wm.close(w.id);
      return;
    case 'gone':
      if (!w?.pop) return;
      cancelGone(m.uid);
      goneTimers.set(m.uid, setTimeout(() => cameHome(m.uid), GONE_GRACE_MS));
      return;
  }
}

let offEv: (() => void) | null = null;
let offSock: (() => void) | null = null;
let offCand: (() => void) | null = null;
let lastCand = '';
let poll: ReturnType<typeof setInterval> | undefined;
const onHide = () => post({ t: 'main-gone', owner: tabId });

/** Starts the main page's side: asks which pop-outs are alive (a reload finds its own again). */
export function startPopMain() {
  if (ch || typeof BroadcastChannel === 'undefined') return;
  ch = new BroadcastChannel(CHANNEL);
  ch.onmessage = (ev) => isMsg(ev.data) && handle(ev.data);
  offEv = events.on((m) => post({ t: 'event', owner: tabId, m }));
  offSock = events.subscribe(() => post({ t: 'socket', owner: tabId, state: events.get().state }));
  // The session's candidate, as it changes (made at the first change, gone at a commit or discard).
  offCand = candidateStore.subscribe(() => {
    const id = candidateStore.get().id;
    if (id === lastCand) return;
    lastCand = id;
    post({ t: 'cand', owner: tabId, id });
  });
  window.addEventListener('pagehide', onHide);
  // A pop-out closed by its browser window's own close, whose page could not say so: its handle tells.
  poll = setInterval(() => {
    for (const [uid, h] of handles) if (h.closed && !goneTimers.has(uid)) cameHome(uid);
  }, 1000);
  post({ t: 'who', owner: tabId });
}

/** At logout: the pop-outs close. At any other stop, they carry on without live events. */
export function stopPopMain(loggedOut: boolean) {
  if (!ch) return;
  post(loggedOut ? { t: 'logout', owner: tabId } : { t: 'main-gone', owner: tabId });
  offEv?.();
  offSock?.();
  offCand?.();
  clearInterval(poll);
  window.removeEventListener('pagehide', onHide);
  ch.close();
  ch = null;
  live.clear();
  handles.clear();
  goneTimers.forEach((x) => clearTimeout(x));
  goneTimers.clear();
  notify();
}

export type PopResult = 'ok' | 'blocked';

/**
 * Moves a window to a browser window of its own. A browser that blocks the pop-up gives no window: the window stays
 * in the workspace, and the caller says how to allow pop-ups (06-webui.md: "The browser may ask to allow pop-ups
 * once"). Called from a click, which is what lets the browser open it.
 */
export function popOut(id: number): PopResult {
  const w = wm.spec(id);
  if (!w) return 'blocked';
  let h: Window | null = null;
  try {
    h = window.open(popURL(w.uid), popName(w.uid), popFeatures(w.pop, w.w, w.h));
  } catch {
    h = null;
  }
  if (!h) return 'blocked';
  handles.set(w.uid, h);
  setLive(w.uid, true);
  const box: PopBox = w.pop ?? { x: Math.round(window.screenX + 60), y: Math.round(window.screenY + 60), w: Math.max(480, w.w), h: Math.max(320, w.h + 40) };
  wm.setPop(id, box);
  return 'ok';
}

/** Brings a popped-out window's browser window forward: by its handle, or by asking it (after a reload). */
export function focusPop(uid: string) {
  const h = handles.get(uid);
  if (h && !h.closed) h.focus();
  else post({ t: 'who', owner: tabId });
}

/** Back into the workspace, from the main page: the pop-out closes. */
export function popIn(id: number) {
  const w = wm.spec(id);
  if (!w) return;
  handles.get(w.uid)?.close();
  cameHome(w.uid);
}

/** Forgets a window that is popped out in the saved layout but has no browser window: it is drawn here again. */
export function keepHere(id: number) {
  const w = wm.spec(id);
  if (w?.pop) wm.setPop(id, undefined);
}

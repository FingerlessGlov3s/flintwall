import type { EventMsg, SocketState } from '../api/events';
import type { PopBox, SavedWin, WinSpec } from '../wm/store';

// Pop out (06-webui.md, How it behaves): a window moves to a browser window of its own, live, in the same session,
// for a second monitor. The pop-out is the same page at /#pop=<uid>: the same origin, the same HttpOnly cookie, so
// it is the same session, and the URL carries nothing but the window's uid, which is no secret. The pages talk over
// a BroadcastChannel, same origin only, which the policy does not govern: the pop-out asks for its window, and
// tells the main page of its state, its place on the screen, windows it opens and when it goes; the main page
// forwards the event socket's messages, as a session holds one socket however many pages show it (A-4362).

export const CHANNEL = 'fw-popout';

export type Msg =
  /** pop-out to any main page: which window am I? */
  | { t: 'want'; uid: string }
  /** main page to a pop-out: your window, and the main page's id, which owns you now */
  | { t: 'spec'; uid: string; owner: string; win: SavedWin }
  /** main page: no such window is popped out here */
  | { t: 'none'; uid: string; owner: string }
  /** pop-out: the window's own state changed (filter, tab, search) */
  | { t: 'arg'; uid: string; arg: string | undefined }
  /** pop-out: where its browser window is now */
  | { t: 'geom'; uid: string; box: PopBox }
  /** pop-out: open this window in the main page */
  | { t: 'open'; uid: string; spec: WinSpec }
  /** pop-out: put me back into the main page's workspace (and the pop-out closes) */
  | { t: 'back'; uid: string }
  /** pop-out: the window was closed with its own close button */
  | { t: 'close'; uid: string }
  /** pop-out: its page is going (closed, or reloading) */
  | { t: 'gone'; uid: string }
  /** pop-out, answering who: I am alive */
  | { t: 'here'; uid: string }
  /** main page started: pop-outs say who they are */
  | { t: 'who'; owner: string }
  /** main page: an event socket message, and the socket's state */
  | { t: 'event'; owner: string; m: EventMsg }
  | { t: 'socket'; owner: string; state: SocketState }
  /** either way: the session's candidate, so a pop-out stages into the one the main page uses, and back */
  | { t: 'cand'; owner: string; id: string }
  /** main page: the user logged out; pop-outs close */
  | { t: 'logout'; owner: string }
  /** main page: it is going; pop-outs carry on, without live events, until one comes back */
  | { t: 'main-gone'; owner: string };

const UID = /^[a-z0-9]{8,24}$/;

/** The uid of a pop-out page, from its URL's fragment, or null for the main page. */
export function popUidOf(hash: string): string | null {
  const m = /^#pop=([a-z0-9]+)$/.exec(hash);
  return m && UID.test(m[1]) ? m[1] : null;
}

/** The URL a pop-out is opened at: the page's own, with the uid. Nothing else, never a token. */
export const popURL = (uid: string) => `/#pop=${uid}`;

/** The window name, so a second Pop out of the same window finds its browser window rather than a new one. */
export const popName = (uid: string) => `fw-pop-${uid}`;

/** The features a pop-out is opened with: a popup at the size and place it had, or the window's own size. */
export function popFeatures(b: PopBox | undefined, w: number, h: number): string {
  const box = b ?? { x: 0, y: 0, w: Math.max(480, w), h: Math.max(320, h + 40) };
  const f = [`popup=yes`, `width=${Math.round(box.w)}`, `height=${Math.round(box.h)}`];
  if (b) f.push(`left=${Math.round(b.x)}`, `top=${Math.round(b.y)}`);
  return f.join(',');
}

/** Checks a message from the channel: anything not of ours, or with a bad uid, is dropped. */
export function isMsg(x: unknown): x is Msg {
  if (!x || typeof x !== 'object') return false;
  const m = x as { t?: unknown; uid?: unknown };
  if (typeof m.t !== 'string') return false;
  if ('uid' in m && (typeof m.uid !== 'string' || !UID.test(m.uid))) return false;
  return true;
}

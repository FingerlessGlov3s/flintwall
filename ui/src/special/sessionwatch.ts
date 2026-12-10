import { events } from '../api/events';
import { HEADER_BACKGROUND } from '../api/client';
import { logout, session } from '../api/session';

// The page goes to the login when the core ends its session, whatever told it: the
// session's end on the event socket can be lost with the socket the core closes at the same moment, and the page's
// own read at the idle limit can come just before the core's tick ends it. So the page also asks, in the background
// (not activity), whenever its event socket is lost and every few seconds once its idle time is up; an answer that
// there is no session takes it to the login, saying it was for being idle when the idle time was up (A-4319).

/** Whether the idle limit has been reached by this tab's count, with a second's allowance either way. */
export function idleUp(limitS: number | undefined, policy: string | undefined, activeAt: number, now: number): boolean {
  if (!limitS || policy === 'none') return false;
  return now - activeAt >= limitS * 1000 - 1000;
}

let probing = false;

async function probe() {
  if (probing || session.get().phase !== 'ready') return;
  probing = true;
  try {
    const r = await fetch('/rest/session', { headers: { Accept: 'application/json', [HEADER_BACKGROUND]: '1' }, credentials: 'same-origin', cache: 'no-store' });
    if (r.status === 401 && session.get().phase === 'ready') {
      const s = session.get();
      void logout(idleUp(s.self?.['idle-limit'], s.self?.['idle-policy'], s.activeAt, Date.now()) ? 'idle' : 'ended');
    }
  } catch {
    /* no answer at all: the core-down page and the socket's own state say so */
  } finally {
    probing = false;
  }
}

let wasOpen = false;
let timer: ReturnType<typeof setInterval> | undefined;

export function startSessionWatch() {
  events.subscribe(() => {
    const st = events.get().state;
    if (st === 'open') wasOpen = true;
    else if (wasOpen) {
      wasOpen = false;
      void probe();
    }
  });
  clearInterval(timer);
  timer = setInterval(() => {
    const s = session.get();
    if (s.phase === 'ready' && idleUp(s.self?.['idle-limit'], s.self?.['idle-policy'], s.activeAt, Date.now())) void probe();
  }, 3000);
}

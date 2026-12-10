import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { get } from './client';
import { canPush, pushState, retime, watchStatus, type StatusListener } from './push';

// A live read for a window (06-webui.md, Live data): pushed over the event socket while it can be, polled otherwise,
// with the same answer either way (the push is the REST read, computed in the core). `on` is the window's own rule
// (seen, not paused, not hidden): off, nothing is asked of the box at all. everyMs is the window's polling interval
// as before; pushed, it is the most often the core computes it for this window.

export interface Live<T> {
  v: T | null;
  err: string;
  /** Pushed over the socket now (false: polled). */
  pushed: boolean;
}

/** Whether a read is pushed now; re-rendered when that changes. */
export function usePushed(url: string | null, kind: 'status' | 'log' | 'history' = 'status'): boolean {
  useSyncExternalStore(pushState.subscribe, pushState.get);
  return !!url && canPush(kind, url);
}

export function useLive<T>(url: string | null, on: boolean, everyMs: number): Live<T> {
  const pushed = usePushed(url);
  const [v, setV] = useState<T | null>(null);
  const [err, setErr] = useState('');
  const listener = useRef<StatusListener | null>(null);
  useEffect(() => {
    if (!on || !url) return;
    let stop = false;
    if (pushed) {
      const l: StatusListener = {
        every: everyMs / 1000,
        value: (x) => {
          if (stop) return;
          setV(x as T);
          setErr('');
        },
        error: (msg) => {
          if (!stop) setErr(msg);
        },
      };
      listener.current = l;
      const off = watchStatus(url, l);
      return () => {
        stop = true;
        listener.current = null;
        off();
      };
    }
    let busy = false;
    const tick = async () => {
      // A read slower than the interval is not asked again on top of itself.
      if (busy) return;
      busy = true;
      try {
        const x = await get<T>(url, { background: true });
        if (!stop) {
          setV(x);
          setErr('');
        }
      } catch (e) {
        if (!stop) setErr(e instanceof Error ? e.message : String(e));
      } finally {
        busy = false;
      }
    };
    void tick();
    const id = setInterval(() => void tick(), everyMs);
    return () => {
      stop = true;
      clearInterval(id);
    };
    // everyMs while pushed is handled below, without ending the subscription
  }, [on, url, pushed, pushed ? 0 : everyMs]);
  useEffect(() => {
    if (listener.current && url) {
      listener.current.every = everyMs / 1000;
      retime(url);
    }
  }, [everyMs, url]);
  return { v, err, pushed };
}

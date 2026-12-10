import { useSyncExternalStore } from 'react';
import { get } from '../api/client';
import { events } from '../api/events';
import { forgetRecent, readRecent } from '../api/recent';
import { statusReply } from '../api/statusreply';
import { livePause } from '../windows/live';
import { canPush, pushState, watchStatus } from '../api/push';
import { IFACE_LIVE } from '../special/net/model';
import { resourceOf, tempOf, wansOf, type Resource, type Temp, type Wan, type ZoneRow } from './model';

// The top bar's own feed (06-webui.md, Top bar; A-4570 to A-4579). Nothing here polls once a second. The bar asks
// the box for ONE thing every 5 seconds, taking the things in turn: the interfaces (for the WANs' state and rates)
// every second turn, the resource status (version, uptime, load, memory) and the sensors' last readings in between.
// That is 12 reads a minute for the whole bar, however many parts it shows and however many windows are open, each
// marked background, and none while the page is hidden, the user paused live updates, or the bar shows nothing (a
// phone with the overflow closed). The sensors' view and the zones are answered from what the core already holds,
// and the zones are read again only when a commit changes them. The rates are the core's own once-a-second sample,
// read at the time, so a slower read is a slower picture, not a different number.

export const SLOT_MS = 5000;

/** The oldest reading the bar takes from another part of the page: its own interval for a part, two turns. */
export const RECENT_MS = 2 * SLOT_MS;

/** The order the turns come in: the interfaces' rates twice as often as the others. */
export const CYCLE = ['iface', 'res', 'iface', 'res', 'iface', 'sensors'] as const;
export type Slot = (typeof CYCLE)[number];

export interface TopData {
  res: Resource | null;
  temp: Temp | null;
  wans: Wan[] | null;
  /** When the last read of anything answered, by this browser's clock, or 0. */
  at: number;
}

let data: TopData = { res: null, temp: null, wans: null, at: 0 };
const ls = new Set<() => void>();
function set(p: Partial<TopData>) {
  data = { ...data, ...p };
  ls.forEach((l) => l());
}
export const topFeed = {
  get: () => data,
  subscribe(l: () => void) {
    ls.add(l);
    return () => void ls.delete(l);
  },
  /** For the tests: back to nothing. */
  reset() {
    data = { res: null, temp: null, wans: null, at: 0 };
    ifaceRows = [];
    forgetRecent();
  },
};
export const useTopFeed = () => useSyncExternalStore(topFeed.subscribe, topFeed.get);

/** The slots the box can answer, in the cycle's order: a slot whose object the schema lacks is not asked. */
export function slotsFor(have: { iface: boolean; res: boolean; sensors: boolean }): Slot[] {
  return CYCLE.filter((s) => have[s]);
}

let zones: ZoneRow[] = [];
let zonesRead = false;
let ifaceRows: Record<string, unknown>[] = [];

async function rd<T>(path: string): Promise<T> {
  return get<T>(path, { background: true });
}

async function readZones() {
  try {
    const o = await rd<{ rows?: Record<string, unknown>[] }>('/rest/firewall/zone');
    zones = (o.rows ?? []).map((r) => ({ role: typeof r.role === 'string' ? r.role : undefined, interfaces: Array.isArray(r.interfaces) ? r.interfaces.map(String) : [] }));
    zonesRead = true;
  } catch {
    zones = [];
    zonesRead = false;
  }
}

async function readSlot(s: Slot) {
  try {
    if (s === 'iface') {
      if (!zonesRead) await readZones();
      // A reading another part of the page made in the bar's own interval is as fresh as the bar's would be (A-4641).
      const o = await readRecent<{ rows?: Record<string, unknown>[] }>(IFACE_LIVE, RECENT_MS);
      ifaceRows = o.rows ?? [];
      set({ wans: zonesRead ? wansOf(zones, ifaceRows) : null, at: Date.now() });
    } else if (s === 'res') {
      set({ res: resourceOf(statusReply(await readRecent<Record<string, unknown>>('/rest/system/resource/status', RECENT_MS))), at: Date.now() });
    } else {
      const o = await rd<{ rows?: Record<string, unknown>[] }>('/rest/system/health/sensor-reading?limit=1000');
      set({ temp: tempOf(o.rows ?? []) ?? null, at: Date.now() });
    }
  } catch {
    // A read that failed leaves that part out until the next one answers, so a number is never shown that the box
    // did not give; the alarm count and the bottom bar already say when the core is not answering.
    set(s === 'iface' ? { wans: null } : s === 'res' ? { res: null } : { temp: null });
  }
}

let users = 0;
let timer: ReturnType<typeof setTimeout> | undefined;
let slots: Slot[] = [];
let turn = 0;
let offEvents: (() => void) | undefined;
let offPause: (() => void) | undefined;
let offPush: (() => void) | undefined;
let offVis: (() => void) | undefined;
let first = true;

const pageVisible = () => typeof document === 'undefined' || document.visibilityState === 'visible';
const canRead = () => pageVisible() && !livePause.get();

// Pushed over the event socket while it is open (A-4737): the bar subscribes to its three reads, each at the bar's
// own interval for it, and the core sends them as they change; it asks for nothing by itself then. While the socket is
// down it reads in turns as above.
export const PUSH_EVERY: Record<Slot, number> = { iface: 2 * SLOT_MS / 1000, res: 3 * SLOT_MS / 1000, sensors: 6 * SLOT_MS / 1000 };
const URLS: Record<Slot, string> = { iface: IFACE_LIVE, res: '/rest/system/resource/status', sensors: '/rest/system/health/sensor-reading?limit=1000' };
let offs: (() => void)[] | null = null;

function pushOn() {
  if (offs) return;
  offs = [...new Set(slots)].map((s) =>
    watchStatus(URLS[s], {
      every: PUSH_EVERY[s],
      value: (v) => {
        const o = v as { rows?: Record<string, unknown>[] } & Record<string, unknown>;
        if (s === 'iface') {
          ifaceRows = o.rows ?? [];
          const show = () => set({ wans: zonesRead ? wansOf(zones, ifaceRows) : null, at: Date.now() });
          if (!zonesRead) void readZones().then(show);
          else show();
        } else if (s === 'res') set({ res: resourceOf(statusReply(o)), at: Date.now() });
        else set({ temp: tempOf(o.rows ?? []) ?? null, at: Date.now() });
      },
      // As a failed poll does: that part is left out until a value comes, never shown stale.
      error: () => set(s === 'iface' ? { wans: null } : s === 'res' ? { res: null } : { temp: null }),
    }),
  );
}

function pushOff() {
  offs?.forEach((f) => f());
  offs = null;
}

async function tick() {
  timer = undefined;
  if (users > 0 && slots.length > 0 && canRead() && canPush('status')) {
    pushOn();
  } else if (users > 0 && slots.length > 0 && canRead()) {
    pushOff();
    if (first) {
      // At the start every part gets a reading at once, so the bar is not empty for half a minute: one read each.
      first = false;
      await Promise.all([...new Set(slots)].map((s) => readSlot(s)));
    } else {
      await readSlot(slots[turn % slots.length]);
      turn++;
    }
  }
  if (users > 0 && !canRead()) pushOff();
  if (users > 0 && !timer) timer = setTimeout(() => void tick(), SLOT_MS);
}

/** Start reading for a bar that shows something. Every caller shares the one timer; the returned function lets go. */
export function acquireFeed(have: { iface: boolean; res: boolean; sensors: boolean }): () => void {
  users++;
  slots = slotsFor(have);
  if (users === 1) {
    first = true;
    turn = 0;
    offEvents = events.on((m) => {
      // The zones change only with a commit: read them again then (and when the socket starts over), not on a timer.
      if (m.type === 'commit' || m.type === 'hello' || m.type === 'gap') zonesRead = false;
    });
    const onVis = () => {
      // Hidden: the subscriptions end at once, not at the next turn; shown again: read at once.
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => void tick(), 0);
    };
    if (typeof document !== 'undefined') document.addEventListener('visibilitychange', onVis);
    offVis = () => typeof document !== 'undefined' && document.removeEventListener('visibilitychange', onVis);
    offPush = pushState.subscribe(() => {
      // The socket opened or closed: change over at once rather than at the next turn.
      if (users === 0) return;
      if (!canPush('status')) {
        pushOff();
        first = true;
      }
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => void tick(), 0);
    });
    offPause = livePause.subscribe(() => {
      if (livePause.get()) pushOff();
      // Live updates resumed: read every part at once, so what is shown is current rather than as of the pause.
      if (livePause.get() || users === 0) return;
      first = true;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => void tick(), 0);
    });
    timer = setTimeout(() => void tick(), 0);
  }
  return () => {
    users--;
    if (users === 0) {
      if (timer) clearTimeout(timer);
      timer = undefined;
      offEvents?.();
      offPause?.();
      offPush?.();
      offVis?.();
      pushOff();
    }
  };
}

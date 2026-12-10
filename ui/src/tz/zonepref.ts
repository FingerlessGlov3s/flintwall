import { useSyncExternalStore } from 'react';
import { get } from '../api/client';
import { events } from '../api/events';
import { optionOf, optionsStore, setOption } from '../api/stores';
import { BOX, setZoneState, zoneState, zoneSubscribe } from './time';

// The user's display time zone (A-5301): kept for the user in ui-state's options as "time-zone=<choice>", where the
// choice is "browser" or a zone name, and no entry means the box's own zone. The box's zone is read from the clock
// (/system/clock time-zone-name) and read again after each commit, as a commit may move it.

export const ZONE_OPTION = 'time-zone';

/** What the user's choice and the box's zone are, read from the core. */
export async function loadZone(): Promise<void> {
  const [ui, clock] = await Promise.all([
    get<{ options?: string[] }>('/rest/system/user/ui-state', { background: true }).catch(() => ({}) as { options?: string[] }),
    get<Record<string, unknown>>('/rest/system/clock', { background: true }).catch(() => ({}) as Record<string, unknown>),
  ]);
  const entries = Array.isArray(ui.options) ? ui.options.filter((x): x is string => typeof x === 'string') : [];
  setZoneState({ pref: optionOf(entries, ZONE_OPTION) || BOX, box: typeof clock['time-zone-name'] === 'string' ? (clock['time-zone-name'] as string) : '' });
}

/** Follows the options the rest of the interface loaded, so the choice is the same wherever it is read. */
optionsStore.subscribe(() => {
  const o = optionsStore.get();
  if (o.loaded) setZoneState({ pref: optionOf(o.entries, ZONE_OPTION) || BOX });
});

events.on((m) => {
  if (m.type === 'commit') void get<Record<string, unknown>>('/rest/system/clock', { background: true }).then((c) => setZoneState({ box: typeof c['time-zone-name'] === 'string' ? (c['time-zone-name'] as string) : '' }), () => {});
});

/** Chooses the zone times are shown in: 'box', 'browser' or a zone name. Shown at once, and kept for the user. */
export function setZonePref(choice: string) {
  setZoneState({ pref: choice || BOX });
  setOption(ZONE_OPTION, !choice || choice === BOX ? undefined : choice);
}

/** The zone state, and a re-draw when it changes. */
export const useZone = () => useSyncExternalStore(zoneSubscribe, zoneState);

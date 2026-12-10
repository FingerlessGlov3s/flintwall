import { readJson, writeJson } from './storage';

// Zone colours: the operator picks from this palette. Each colour is tuned per theme
// in ui.css, and test/zones.mjs measures its contrast. The name is always shown, and
// the colour only helps you scan.
export const PALETTE = ['red', 'orange', 'amber', 'green', 'teal', 'cyan', 'blue', 'violet', 'magenta', 'slate'] as const;
export type ZoneColour = (typeof PALETTE)[number];

const DEFAULTS: Record<string, ZoneColour> = {
  INTERNET: 'red',
  LAN: 'green',
  TRUST: 'teal',
  DMZ: 'orange',
  IOT: 'violet',
  GUEST: 'amber',
  VPN: 'blue',
  MGMT: 'magenta',
  SERVERS: 'cyan',
  LAB: 'slate',
};
export const ZONE_NAMES = Object.keys(DEFAULTS);

const assigned: Record<string, ZoneColour> = { ...DEFAULTS, ...(readJson<Record<string, ZoneColour>>('zones') ?? {}) };

export const zoneColour = (name: string): ZoneColour => assigned[name] ?? 'slate';

/**
 * Chips have no subscription of their own: a table on screen has about 100 of them,
 * and virtual rows mount constantly. So an assignment updates the DOM attribute
 * directly, and any chip rendered later reads the new value.
 */
export function setZoneColour(name: string, colour: ZoneColour) {
  assigned[name] = colour;
  writeJson('zones', assigned);
  document.querySelectorAll<HTMLElement>(`.fw-zone[data-zone="${CSS.escape(name)}"]`).forEach((el) => {
    el.dataset.c = colour;
  });
}

export function ZoneChip({ name }: { name: string }) {
  return (
    <span className="fw-zone" data-zone={name} data-c={zoneColour(name)}>
      {name}
    </span>
  );
}

/** A from > to pair, with both colours, and words for a screen reader. */
export function ZonePair({ pair }: { pair: string }) {
  const [from, to] = pair.split('>');
  return (
    <span className="fw-zones" aria-label={`${from} to ${to}`}>
      <ZoneChip name={from} />
      <span className="fw-zone-arrow" aria-hidden="true" />
      <ZoneChip name={to} />
    </span>
  );
}

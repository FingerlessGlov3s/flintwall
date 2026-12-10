// Fake firewall connections. Documentation addresses only.
export interface Row {
  id: number;
  flags: string;
  zones: string;
  rule: string;
  src: string;
  cc: string;
  dst: string;
  svc: string;
  state: string;
  started: number;
  timeout: number;
  rx: number;
  tx: number;
  total: number;
}

export const ROW_COUNT = 10_000;
export const UPDATES_PER_TICK = 500;
export const HISTORY = 24;

const NETS = ['192.0.2', '198.51.100', '203.0.113'];
const ZONES = ['LAN>INTERNET', 'TRUST>INTERNET', 'INTERNET>DMZ', 'IOT>INTERNET', 'TRUST>DMZ', 'GUEST>INTERNET', 'DMZ>INTERNET', 'VPN>LAN', 'LAN>SERVERS', 'MGMT>DMZ', 'INTERNET>VPN', 'LAB>SERVERS'];
const RULES = ['web-out', 'web-from-uk', 'dns-out', 'ntp-out', 'iot-updates', 'guest-web', 'mail-relay', 'default'];
const SVCS = ['https', 'http', 'dns', 'ntp', 'ssh', 'smtp', 'imaps', 'quic', 'wireguard'];
const STATES = ['estab', 'estab', 'estab', 'estab', 'syn-sent', 'fin-wait', 'time-wait', 'close-wait'];
const FLAGS = ['AR', 'ARs', 'ARd', 'ARO s', 'ARH s', 'AR T', 'E', 'D'];
const CCS = ['GB', 'US', 'FR', 'DE', 'NL', 'SE', 'JP', 'CA'];

// A seeded generator, so every run sees the same data and the same updates.
function prng(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rnd = prng(42);
const pick = <T,>(a: T[]): T => a[Math.floor(rnd() * a.length)];
const addr = () => `${pick(NETS)}.${1 + Math.floor(rnd() * 254)}`;
const hex4 = () => (0x1000 + Math.floor(rnd() * 0xefff)).toString(16);
// Documentation prefix only. Most are full length, as a privacy address would be.
function addr6() {
  const shape = rnd();
  if (shape < 0.6) return `2001:db8:${hex4()}:${hex4()}:${hex4()}:${hex4()}:${hex4()}:${hex4()}`;
  if (shape < 0.8) return `2001:db8:${hex4()}:${hex4()}::${hex4()}`;
  return `2001:db8:${(1 + Math.floor(rnd() * 255)).toString(16)}::${(1 + Math.floor(rnd() * 4095)).toString(16)}`;
}
export const IPV6_SHARE = 0.4;

let rows: Row[] = [];
// One flat ring per row, so history creates no per-row garbage.
const history = new Float32Array(ROW_COUNT * HISTORY);
let tickNo = 0;
let lastTickMs = 0;
let visibleHint = 0;
const listeners = new Set<() => void>();

for (let i = 0; i < ROW_COUNT; i++) {
  const v6 = rnd() < IPV6_SHARE;
  const port = 1024 + Math.floor(rnd() * 60000);
  rows.push({
    id: i,
    flags: pick(FLAGS),
    zones: pick(ZONES),
    rule: pick(RULES),
    src: v6 ? `[${addr6()}]:${port}` : `${addr()}:${port}`,
    cc: pick(CCS),
    dst: v6 ? addr6() : addr(),
    svc: pick(SVCS),
    state: pick(STATES),
    started: -Math.floor(rnd() * 86400),
    timeout: Math.floor(rnd() * 86400),
    rx: rnd() * 1e8,
    tx: rnd() * 1e7,
    total: rnd() * 5e9,
  });
  for (let h = 0; h < HISTORY; h++) history[i * HISTORY + h] = rnd();
}

export const store = {
  subscribe(fn: () => void) {
    listeners.add(fn);
    return () => void listeners.delete(fn);
  },
  getRows: () => rows,
  getTick: () => tickNo,
  getLastTickMs: () => lastTickMs,
  /** Sparkline history for one row, oldest first, values 0..1. */
  history(id: number, out: Float32Array) {
    const base = id * HISTORY;
    const head = (tickNo + 1) % HISTORY;
    for (let i = 0; i < HISTORY; i++) out[i] = history[base + (head + i) % HISTORY];
    return out;
  },
  /** One batch from the "WebSocket": about 500 rows change, in one update. */
  tick() {
    const t0 = performance.now();
    tickNo++;
    const next = rows.slice();
    const slot = tickNo % HISTORY;
    const change = (i: number) => {
      const r = next[i];
      const rx = Math.max(0, r.rx * (0.7 + rnd() * 0.6));
      const tx = Math.max(0, r.tx * (0.7 + rnd() * 0.6));
      next[i] = { ...r, rx, tx, total: r.total + rx / 8 + tx / 8, state: rnd() < 0.02 ? pick(STATES) : r.state };
      history[i * HISTORY + slot] = rnd();
    };
    // 60 of the 500 land on screen, where a user would see them. Purely random
    // picks would touch only about 2 visible rows a second, which flatters a grid.
    for (let n = 0; n < 60; n++) change(Math.min(ROW_COUNT - 1, visibleHint + n));
    for (let n = 60; n < UPDATES_PER_TICK; n++) change(Math.floor(rnd() * ROW_COUNT));
    rows = next;
    listeners.forEach((l) => l());
    lastTickMs = performance.now() - t0;
  },
};

export const setVisibleHint = (i: number) => void (visibleHint = i);

let timer: ReturnType<typeof setInterval> | undefined;
export function setLive(on: boolean) {
  clearInterval(timer);
  timer = on ? setInterval(store.tick, 1000) : undefined;
}

// Formatting
export function fmtRate(bps: number) {
  if (bps >= 1e9) return `${(bps / 1e9).toFixed(1)} Gb/s`;
  if (bps >= 1e6) return `${(bps / 1e6).toFixed(1)} Mb/s`;
  if (bps >= 1e3) return `${(bps / 1e3).toFixed(0)} kb/s`;
  return `${bps.toFixed(0)} b/s`;
}
export function fmtBytes(b: number) {
  if (b >= 1e9) return `${(b / 1e9).toFixed(1)}G`;
  if (b >= 1e6) return `${(b / 1e6).toFixed(0)}M`;
  return `${(b / 1e3).toFixed(0)}k`;
}
export function fmtAge(sec: number) {
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h`;
  return `${Math.floor(sec / 86400)}d`;
}

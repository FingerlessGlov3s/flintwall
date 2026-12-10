import { useEffect, useMemo } from 'react';
import { Alert } from 'antd';
import { useSchema } from '../../api/stores';
import { scaled } from '../../schema/status';
import { t } from '../../i18n';
import { sanitise } from '../../text/sanitize';
import { wm } from '../../wm/store';
import { useSeen, useCadence } from '../../windows/live';
import { openTraffic } from '../open';
import { isTunnel, layoutMap, useLiveNet, windowPathOf, type Iface } from './model';

// The Network map (06-webui.md, Special windows): zones in their colours as columns, WAN zones first, each with
// its interfaces; tunnels and sessions dashed; each interface's state in words and a mark, and its rates now. A
// click opens the interface's or the zone's window; a double click on an interface opens its traffic graph.
// It reads the /interface view and the zones once a second while seen. Drawn as SVG: its colours are attributes
// and classes, not style text, so the policy has nothing to refuse.

const COL_W = 270;
const GAP = 24;
const HEAD = 34;
const NODE_H = 46;
const PAD = 12;

const cardH = (n: number) => HEAD + PAD + n * (NODE_H + 8) + PAD;

/** Where each card goes: perRow to a row, each row as tall as its tallest card (A-5004). */
export function placeCards(heights: number[], perRow: number): { out: { x: number; y: number }[]; bottom: number } {
  const out: { x: number; y: number }[] = [];
  let y = 8;
  for (let r = 0; r * perRow < heights.length; r++) {
    const row = heights.slice(r * perRow, (r + 1) * perRow);
    row.forEach((_, i) => out.push({ x: GAP + i * (COL_W + GAP), y }));
    y += Math.max(...row) + GAP;
  }
  return { out, bottom: y };
}

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

export function NetMap({ winId, width, height }: { winId: number; width: number; height: number }) {
  const seen = useSeen(winId);
  const cadence = useCadence(winId);
  const { byPath } = useSchema();
  const net = useLiveNet(seen, 1000 * cadence);
  const data = net.v;
  const err = net.err;
  const cols = useMemo(() => (data ? layoutMap(data.zones, data.ifaces) : []), [data]);
  // The zones are cards in a row; when the window is not wide enough for all of them the row wraps, so no card is
  // cut at the edge with nothing to say there is more (A-5004).
  const room = Math.max(width - 26, COL_W + GAP * 2);
  const perRow = Math.max(1, Math.floor((room - GAP) / (COL_W + GAP)));
  const placed = useMemo(() => placeCards(cols.map((c) => cardH(c.nodes.length)), perRow), [cols, perRow]);
  // The window opens wide enough for every zone and tall enough for the longest one, up to the screen (A-5001).
  const tallest = Math.max(1, ...cols.map((c) => c.nodes.length));
  useEffect(() => {
    if (cols.length) wm.fitContent(winId, { w: cols.length * (COL_W + GAP) + GAP + 24, h: cardH(tallest) + 110 });
  }, [winId, cols.length, tallest]);
  const svgW = Math.max(room, Math.min(cols.length, perRow) * (COL_W + GAP) + GAP);
  const svgH = Math.max(height - 40, placed.bottom + 12);
  const openIface = (i: Iface) => wm.open({ kind: 'object', path: windowPathOf(i, (p) => byPath.has(p)), row: i.name });
  return (
    <div className="fw-netmap" data-testid="netmap">
      {err && <Alert type="warning" showIcon title={err} />}
      {data?.zoneErr && <Alert type="info" showIcon title={t('map.no-zones', { error: data.zoneErr })} />}
      <div className="fw-netmap-scroll" tabIndex={0} role="region" aria-label={t('menu.netmap')}>
        <svg width={svgW} height={svgH} role="img" aria-label={t('map.label', { zones: cols.filter((c) => c.zone).length, ifaces: data?.ifaces.length ?? 0 })} data-testid="netmap-svg">
          {cols.map((c, ci) => {
            const { x, y: top } = placed.out[ci] ?? { x: GAP, y: 8 };
            const h = cardH(c.nodes.length);
            const zoneName = c.zone ? sanitise(c.zone.name).text : t('map.no-zone');
            return (
              <g key={c.zone?.name ?? '-'} data-testid="netmap-zone" data-zone={c.zone?.name ?? ''} data-wan={c.wan ? '1' : '0'}>
                <rect x={x} y={top} width={COL_W} height={h} rx={6} className={`fw-map-zone fw-zc-${c.zone?.color ?? 'none'}`} />
                <text
                  x={x + 10}
                  y={top + 22}
                  className={`fw-map-zone-name${c.zone ? ' fw-map-click' : ''}`}
                  onClick={() => c.zone && wm.open({ kind: 'object', path: '/firewall/zone', row: c.zone.name })}
                >
                  {clip(zoneName, 22)}
                  {c.wan ? ` · ${t('map.wan')}` : ''}
                </text>
                {c.nodes.map((n, ni) => {
                  const y = top + HEAD + PAD + ni * (NODE_H + 8);
                  const state = n.disabled ? 'disabled' : n.running ? 'up' : 'down';
                  return (
                    <g key={n.name} className="fw-map-click" onClick={() => openIface(n)} onDoubleClick={() => openTraffic({ path: '/interface', name: n.name, sel: n.name })} data-testid="netmap-node" data-name={n.name} data-state={state}>
                      <title>{`${n.name} (${n.type || '?'}): ${t(`map.state.${state}` as 'map.state.up')}`}</title>
                      <rect x={x + 8} y={y} width={COL_W - 16} height={NODE_H} rx={4} className={`fw-map-node fw-map-${state}${isTunnel(n) ? ' fw-map-tunnel' : ''}`} />
                      <circle cx={x + 20} cy={y + 15} r={5} className={`fw-map-dot fw-map-dot-${state}`} />
                      <text x={x + 32} y={y + 19} className="fw-map-name">
                        {clip(sanitise(n.name).text, 16)}
                        <tspan className="fw-map-type">{` ${clip(n.type, 10)}`}</tspan>
                      </text>
                      <text x={x + 16} y={y + 37} className="fw-map-rate">
                        {`${t(`map.state.${state}` as 'map.state.up')}  RX ${scaled('bit/s', n.rx, 1)}  TX ${scaled('bit/s', n.tx, 1)}`}
                      </text>
                    </g>
                  );
                })}
              </g>
            );
          })}
        </svg>
      </div>
      <p className="fw-note fw-map-help">{t('map.help')}</p>
    </div>
  );
}

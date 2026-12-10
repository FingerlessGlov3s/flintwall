import { useSyncExternalStore, type ReactNode } from 'react';
import { Addr } from './addr';
import { fmtRate, store, type Row } from './data';
import { Spark } from './spark';
import { PALETTE, setZoneColour, ZONE_NAMES, ZoneChip, zoneColour, ZonePair, type ZoneColour } from './zones';
import { useState } from 'react';
import type { WinKind } from './wm';

// Small hand-written windows, so the webtop looks like the spec's layout and zone
// colours can be judged in more than one place. Fake data, documentation ranges only.
function Table({ head, children, right = [] }: { head: string[]; children: ReactNode; right?: number[] }) {
  return (
    <div className="fw-list">
      <table>
        <thead>
          <tr>{head.map((h, i) => <th key={h} className={right.includes(i) ? 'right' : undefined}>{h}</th>)}</tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

const IFACES: { name: string; type: string; mtu: number; zone: string; link: string }[] = [
  { name: 'ether1', type: 'eth', mtu: 1508, zone: 'INTERNET', link: '1G full' },
  { name: 'wan0', type: 'pppoe', mtu: 1500, zone: 'INTERNET', link: 'up 4d2h' },
  { name: 'vlan10', type: 'vlan', mtu: 1500, zone: 'LAN', link: '' },
  { name: 'vlan20', type: 'vlan', mtu: 1500, zone: 'IOT', link: '' },
  { name: 'vlan30', type: 'vlan', mtu: 1500, zone: 'GUEST', link: '' },
  { name: 'vlan40', type: 'vlan', mtu: 1500, zone: 'DMZ', link: '' },
  { name: 'vpn0', type: 'wg', mtu: 1380, zone: 'VPN', link: 'managed' },
];

function Interfaces() {
  const rows = useSyncExternalStore(store.subscribe, store.getRows);
  return (
    <Table head={['NAME', 'TYPE', 'MTU', 'ZONE', 'RX', 'TX', 'TRAFFIC', 'LINK']} right={[2, 4, 5]}>
      {IFACES.map((f, i) => {
        const r: Row = rows[i];
        return (
          <tr key={f.name}>
            <td className="fw-mono">{f.name}</td>
            <td>{f.type}</td>
            <td className="right">{f.mtu}</td>
            <td><ZoneChip name={f.zone} /></td>
            <td className="right">{fmtRate(r.rx)}</td>
            <td className="right">{fmtRate(r.tx)}</td>
            <td><Spark row={r} /></td>
            <td className="dim">{f.link}</td>
          </tr>
        );
      })}
    </Table>
  );
}

const ROUTES = [
  ['0.0.0.0/0', '198.51.100.1', 'wan0', 'INTERNET', 'bgp', '20'],
  ['::/0', '2001:db8:ffff:1:a1b2:c3d4:e5f6:1234', 'wan0', 'INTERNET', 'bgp', '20'],
  ['2001:db8:1234:5678::/64', 'connected', 'vlan10', 'LAN', 'connected', '0'],
  ['192.0.2.0/25', 'connected', 'vlan10', 'LAN', 'connected', '0'],
  ['192.0.2.128/25', 'connected', 'vlan20', 'IOT', 'connected', '0'],
  ['198.51.100.0/24', 'connected', 'wan0', 'INTERNET', 'connected', '0'],
  ['203.0.113.0/26', 'connected', 'vlan40', 'DMZ', 'connected', '0'],
  ['203.0.113.64/26', '203.0.113.65', 'vpn0', 'VPN', 'static', '1'],
];

function Routes() {
  return (
    <Table head={['DST', 'VIA', 'ZONE', 'PROTOCOL', 'DIST', 'GATEWAY']} right={[4]}>
      {ROUTES.map((r) => (
        <tr key={r[0]}>
          <td><Addr value={r[0]} /></td>
          <td className="fw-mono">{r[2]}</td>
          <td><ZoneChip name={r[3]} /></td>
          <td className="dim">{r[4]}</td>
          <td className="right">{r[5]}</td>
          <td><Addr value={r[1]} /></td>
        </tr>
      ))}
    </Table>
  );
}

function FirewallLog() {
  const rows = useSyncExternalStore(store.subscribe, store.getRows);
  return (
    <Table head={['TIME', 'ACTION', 'ZONES', 'RULE', 'SRC', 'DST', 'SVC']}>
      {rows.slice(100, 124).map((r, i) => {
        const drop = r.id % 3 === 0;
        return (
          <tr key={r.id}>
            <td className="fw-mono dim">12:01:{String(59 - i).padStart(2, '0')}</td>
            <td><span className={`fw-state ${drop ? 'bad' : 'ok'}`}>{drop ? 'drop' : 'accept'}</span></td>
            <td><ZonePair pair={r.zones} /></td>
            <td>{drop ? 'default' : r.rule}</td>
            <td><Addr value={r.src} /></td>
            <td><Addr value={r.dst} /></td>
            <td>{r.svc}</td>
          </tr>
        );
      })}
    </Table>
  );
}

function Zones() {
  const [, redraw] = useState(0);
  return (
    <Table head={['ZONE', 'COLOUR']}>
      {ZONE_NAMES.map((z) => (
        <tr key={z} data-testid={`zone-row-${z}`}>
          <td><ZoneChip name={z} /></td>
          <td>
            <span className="fw-swatches" role="radiogroup" aria-label={`Colour for ${z}`}>
              {PALETTE.map((c: ZoneColour) => (
                <button
                  key={c}
                  type="button"
                  role="radio"
                  aria-checked={zoneColour(z) === c}
                  aria-label={c}
                  title={c}
                  className="fw-swatch"
                  data-c={c}
                  onClick={() => {
                    setZoneColour(z, c);
                    redraw((n) => n + 1);
                  }}
                />
              ))}
            </span>
          </td>
        </tr>
      ))}
    </Table>
  );
}

export default function ListWindow({ kind }: { kind: WinKind }) {
  return (
    <div className="fw-fill" data-testid={`list-${kind}`}>
      {kind === 'interfaces' && <Interfaces />}
      {kind === 'routes' && <Routes />}
      {kind === 'log' && <FirewallLog />}
      {kind === 'zones' && <Zones />}
    </div>
  );
}

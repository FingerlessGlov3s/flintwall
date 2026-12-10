import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Button } from 'antd';
import { get } from '../api/client';
import { onDataChanged } from './bus';
import { events } from '../api/events';
import { useLive } from '../api/useLive';
import { useSize } from '../shell/Desktop';
import { wm } from '../wm/store';
import { PHONE_WIDTH } from '../wm/geometry';
import { duration, scaled } from '../schema/status';
import type { ColumnDef } from '../schema/columns';
import type { ObjectMeta, Row } from '../schema/types';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { ListWindow, type Line, type ListExtras } from './ListWindow';

// A WireGuard tunnel's peers: a table of them in the tunnel's own window (the Peers tab), the same table for every
// tunnel in the Interfaces window, and a small summary on the tunnel's Status tab. The peers are the list window's own
// rows, so adding, editing, removing and the confirmations are those of every other list; this file only says which
// columns open, how a few of them read, and counts a tunnel's peers for the summary.

export const PEER_PATH = '/interface/wireguard/peer';
export const TUNNEL_PATH = '/interface/wireguard';

/** A handshake this many seconds old or less is recent; older is stale. Three minutes is the peer's own default for stale. */
export const RECENT_S = 180;

const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);

/** A public key short enough for a column: its first eight characters and its last, the whole key a hover away. */
export function shortKey(k: string): string {
  return k.length > 14 ? `${k.slice(0, 8)}…${k.slice(-4)}` : k;
}

export type Tone = 'ok' | 'warning' | 'error';

/** The latest handshake as words and a tone: how long ago, from the box's own age; never when it has had none. */
export function handshakeOf(st: Record<string, unknown> | undefined): { text: string; tone: Tone; secs?: number } | undefined {
  if (!st) return undefined;
  const secs = num(st['last-handshake-age']);
  if (!st['last-handshake'] || secs === undefined) return { text: t('peers.never'), tone: 'warning' };
  const text = secs < 5 ? t('peers.just-now') : t('peers.ago', { v: duration(secs < 600 ? Math.floor(secs) : secs < 86400 ? Math.floor(secs / 60) * 60 : Math.floor(secs / 3600) * 3600) });
  return { text, tone: secs <= RECENT_S ? 'ok' : 'warning', secs };
}

/** The endpoint as one value: address and port, an IPv6 address in brackets. */
export function endpointOf(row: Row): string {
  const a = typeof row['endpoint-address'] === 'string' ? row['endpoint-address'] : '';
  if (!a) return '';
  const p = num(row['endpoint-port']);
  const host = a.includes(':') && !a.startsWith('[') ? `[${a}]` : a;
  return p === undefined ? host : `${host}:${p}`;
}

/** Whether a peer row belongs to a tunnel: its interface is the tunnel's id or its name. */
export const belongsTo = (row: Row, id: string, name: string) => row.interface === id || (!!name && row.interface === name);

/** The columns the peers table opens with. The global table has the tunnel first. */
export const peerColumns = (global: boolean): string[] => [...(global ? ['interface'] : []), 'name', 'public-key', 'endpoint-address', 'allowed-address', 'status:last-handshake', 'status:rx', 'status:tx', 'disabled'];

/**
 * The columns for a width. A window on the desktop has every column of its own, whatever its size, the identifying
 * ones first (the name, the key, the endpoint, the allowed addresses), then the handshake, the traffic and the state,
 * with a horizontal scroll bar at the bottom of the tab for what does not fit (A-5266: a default-sized
 * window on a smaller screen folded to little but the handshake and the state). Only on a phone (the workspace under
 * its phone width, where the window fills the screen) do the columns still fold by priority under 640 px (A-5266): the
 * name and whether the peer is enabled always, then the tunnel in the all-peers table, the handshake, the endpoint,
 * the traffic, the allowed addresses and last the key, the rest said under the name.
 */
export function peerLayout(width: number | undefined, global: boolean, phone: boolean = onPhone()): { columns: string[]; folded: string[]; nameW: number } {
  const all = peerColumns(global);
  if (!width || !phone || width >= NARROW_BELOW) return { columns: all, folded: [], nameW: WIDTHS.name };
  const order = ['name', 'disabled', ...(global ? ['interface'] : []), 'status:last-handshake', 'endpoint-address', 'status:rx', 'status:tx', 'allowed-address', 'public-key'];
  let room = width - FLAGS_W;
  const keep = new Set<string>();
  for (const c of order) {
    if (room < WIDTHS[c]) break;
    keep.add(c);
    room -= WIDTHS[c];
  }
  // The traffic is one line of the fold, so one of its two columns kept alone is not kept.
  if (keep.has('status:rx') !== keep.has('status:tx')) {
    keep.delete('status:rx');
    keep.delete('status:tx');
  }
  // A key does not fold: it is a column when there is room and a hover on the name otherwise.
  const folded = ['endpoint-address', 'status:last-handshake', 'status:rx', 'allowed-address'].filter((c) => !keep.has(c) && !(c === 'status:rx' && keep.has('status:tx')));
  const columns = all.filter((c) => keep.has(c));
  // The name takes the room the other columns leave, so what is said under it is read, not cut.
  const others = columns.filter((c) => c !== 'name').reduce((n, c) => n + WIDTHS[c], 0);
  const nameW = folded.length ? Math.max(WIDTHS.name, width - others - 28) : WIDTHS.name;
  return { columns, folded: folded.map((c) => (c === 'status:rx' ? 'traffic' : c)), nameW };
}

const HEADERS: Record<string, string> = {
  interface: 'tunnel',
  'public-key': 'public key',
  'endpoint-address': 'endpoint',
  'allowed-address': 'allowed addresses',
  'status:last-handshake': 'latest handshake',
  'status:rx': 'received',
  'status:tx': 'sent',
  disabled: 'enabled',
};

// Narrower than the generic defaults, so a tunnel's window of ordinary size shows the columns that matter first.
const FLAGS_W = 56;
/** On a phone, a table this wide or wider keeps every column of its own; below it columns fold. */
const NARROW_BELOW = 640;

/** Whether the workspace is a phone's, where the window in front fills it. */
function onPhone(): boolean {
  const ws = wm.workspace();
  return !!ws && ws.width < PHONE_WIDTH;
}
const WIDTHS: Record<string, number> = { interface: 90, name: 90, 'public-key': 120, 'endpoint-address': 170, 'allowed-address': 190, 'status:last-handshake': 110, 'status:rx': 80, 'status:tx': 80, disabled: 80 };

/** What is said under a peer's name when its columns do not fit: the endpoint, the handshake, the traffic and the allowed addresses. */
function foldLine(l: Line, folded: string[]): string {
  const parts: string[] = [];
  for (const f of folded) {
    if (f === 'endpoint-address') parts.push(endpointOf(l.row) || t('peers.learned'));
    else if (f === 'status:last-handshake') {
      const h = handshakeOf(l.status);
      if (h) parts.push(h.text);
    } else if (f === 'traffic') {
      const rx = num(l.status?.rx);
      const tx = num(l.status?.tx);
      if (rx !== undefined || tx !== undefined) parts.push(t('peers.fold.traffic', { rx: scaled('bytes', rx ?? 0), tx: scaled('bytes', tx ?? 0) }));
    } else if (f === 'allowed-address') {
      const a = Array.isArray(l.row['allowed-address']) ? (l.row['allowed-address'] as unknown[]).map(String) : [];
      if (a.length) parts.push(a.join(', '));
    }
  }
  return parts.join(' \u00b7 ');
}

function cell(c: ColumnDef, l: Line, folded: string[] = []): ReactNode | undefined {
  switch (c.id) {
    case 'name': {
      if (!folded.length) return undefined;
      const name = typeof l.row.name === 'string' ? l.row.name : '';
      const more = foldLine(l, folded);
      const k = typeof l.row['public-key'] === 'string' ? l.row['public-key'] : '';
      return (
        <span className="fw-fold" title={[k, more].filter(Boolean).join('\n')} data-testid="peer-fold">
          <span className="fw-fold-main">
            <Text value={name} />
          </span>
          <span className="fw-fold-more" data-testid="peer-fold-more">
            <Text value={more} />
          </span>
        </span>
      );
    }
    case 'public-key': {
      const k = typeof l.row['public-key'] === 'string' ? l.row['public-key'] : '';
      return k ? (
        <span title={k} data-testid="peer-key">
          <Text value={shortKey(k)} mono />
        </span>
      ) : undefined;
    }
    case 'endpoint-address': {
      const e = endpointOf(l.row);
      // A peer with no endpoint is learned from its first packet: say so, never a blank.
      return e ? <Text value={e} mono /> : <span className="fw-unset">{t('peers.learned')}</span>;
    }
    case 'status:last-handshake': {
      const h = handshakeOf(l.status);
      if (!h) return <span className="fw-unset">{'–'}</span>;
      return (
        <span className={`fw-tone fw-tone-${h.tone}`} data-testid="peer-handshake" data-tone={h.tone} data-state={h.secs === undefined ? 'never' : h.tone === 'ok' ? 'recent' : 'stale'}>
          <span className="fw-tone-dot" aria-hidden="true" />
          {h.text}
        </span>
      );
    }
    case 'disabled': {
      const off = l.row.disabled === true;
      return (
        <span className={`fw-tone ${off ? 'fw-tone-off' : 'fw-tone-ok'}`} data-testid="peer-enabled" data-enabled={off ? '0' : '1'}>
          <span className="fw-tone-dot" aria-hidden="true" />
          {off ? t('peers.no') : t('peers.yes')}
        </span>
      );
    }
  }
  return undefined;
}

/** What the list window is given to draw peers: by tunnel (a tab) or all of them (the Interfaces window). */
export function peerExtras(base: ListExtras, tunnel?: { id: string; name: string }, width?: number): ListExtras {
  const { columns, folded, nameW } = peerLayout(width, !tunnel);
  return {
    ...base,
    columns,
    headers: HEADERS,
    widths: { ...WIDTHS, name: nameW },
    cell: (c, l) => cell(c, l, folded),
    ...(folded.length ? { tall: true, statusWith: [...(folded.includes('status:last-handshake') ? ['last-handshake'] : []), ...(folded.includes('traffic') ? ['rx', 'tx'] : [])] } : {}),
    ...(tunnel ? { scopedTotal: true, rowFilter: (row: Row) => belongsTo(row, tunnel.id, tunnel.name), addFill: { interface: tunnel.id } } : {}),
  };
}

/** The Peers tab: the peers of one tunnel, in a table that fills the tab. */
export function PeersTab({ peers, tunnel }: { peers: ObjectMeta; tunnel: { id: string; name: string } }) {
  const box = useRef<HTMLDivElement>(null);
  const size = useSize(box);
  const layout = peerLayout(size.width, false);
  const key = layout.columns.join(',');
  const extras = useMemo(() => peerExtras({ scope: 'peers-tab' }, tunnel, size.width), [tunnel.id, tunnel.name, key]);
  return (
    <div className="fw-peers fw-fill" ref={box} data-testid="peers-tab">
      {size.height > 0 && <ListWindow key={key} object={peers} width={size.width} height={size.height} extras={extras} />}
    </div>
  );
}

export interface PeerStats {
  n: number;
  recent: number;
  rx: number;
  tx: number;
}

/** Counts a tunnel's peers: how many, how many shook hands lately, and their traffic. Read while the tab that shows it is open. */
export function statsOf(rows: { id: string; status?: Record<string, unknown> }[], mine: Set<string>): PeerStats {
  const out: PeerStats = { n: 0, recent: 0, rx: 0, tx: 0 };
  for (const r of rows) {
    if (!mine.has(r.id)) continue;
    out.n++;
    const h = handshakeOf(r.status);
    if (h && h.secs !== undefined && h.secs <= RECENT_S) out.recent++;
    out.rx += num(r.status?.rx) ?? 0;
    out.tx += num(r.status?.tx) ?? 0;
  }
  return out;
}

/** The peers of one tunnel as the box has them now: their ids from the stored rows, their state from the status read. */
/** A row of the peers' effective view: a dynamic one has an owner and its values under fields. */
export interface PeerEffRow {
  id: string;
  owner?: string;
  fields?: Record<string, { value: unknown }>;
}

/** The ids of one tunnel's peers: the config's rows and the dynamic layer's, each once. */
export function tunnelPeerIds(rows: Row[], eff: PeerEffRow[], tunnel: { id: string; name: string }): Set<string> {
  const out = new Set(rows.filter((r) => belongsTo(r, tunnel.id, tunnel.name)).map((r) => String(r.id)));
  for (const e of eff) {
    if (!e.owner) continue;
    const row: Row = { id: e.id, interface: e.fields?.interface?.value as Row['interface'] };
    if (belongsTo(row, tunnel.id, tunnel.name)) out.add(String(e.id));
  }
  return out;
}

export function usePeerStats(tunnel: { id: string; name: string }, on: boolean): PeerStats | null {
  const [ids, setIds] = useState<Set<string> | null>(null);
  useEffect(() => {
    if (!on || !tunnel.id) return;
    let stop = false;
    // The config's peers and the dynamic layer's (an addon's managed peer), as the tab's table lists them (A-5484).
    const read = () =>
      Promise.all([
        get<{ rows?: Row[] }>(`/rest${PEER_PATH}`, { background: true }),
        get<{ rows?: PeerEffRow[] }>(`/rest${PEER_PATH}?view=effective`, { background: true }).catch(() => ({ rows: [] as PeerEffRow[] })),
      ])
        .then(([o, eff]) => !stop && setIds(tunnelPeerIds(o.rows ?? [], eff.rows ?? [], tunnel)))
        .catch(() => {});
    void read();
    const off1 = onDataChanged((p) => p === PEER_PATH && void read());
    const off2 = events.on((m) => (m.type === 'commit' || m.type === 'hello') && void read());
    return () => {
      stop = true;
      off1();
      off2();
    };
  }, [on, tunnel.id, tunnel.name]);
  const live = useLive<{ rows?: { id: string; status?: Record<string, unknown> }[] }>(on && ids ? `/rest${PEER_PATH}?view=status&fields=last-handshake,last-handshake-age,rx,tx` : null, on && !!ids, 2000);
  return useMemo(() => (ids && live.v ? statsOf(live.v.rows ?? [], ids) : null), [ids, live.v]);
}

/** The line on a tunnel's Status tab where the peer count was: how many peers, how many shook hands lately, their traffic. */
export function PeersSummary({ stats, onOpen }: { stats: PeerStats | null; onOpen: () => void }) {
  return (
    <div className="fw-peers-summary" data-testid="peers-summary" data-peers={stats?.n ?? ''} data-recent={stats?.recent ?? ''}>
      <span className="fw-peers-summary-text">
        {stats === null
          ? t('peers.summary.loading')
          : stats.n === 0
            ? t('peers.summary.none')
            : t('peers.summary', { n: stats.n, peers: stats.n === 1 ? t('peers.peer') : t('peers.peers'), recent: stats.recent, rx: scaled('bytes', stats.rx), tx: scaled('bytes', stats.tx) })}
      </span>
      <Button size="small" type="link" onClick={onOpen} data-testid="peers-open">
        {t('peers.open')}
      </Button>
    </div>
  );
}

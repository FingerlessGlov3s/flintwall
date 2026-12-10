import { Button } from 'antd';
import { useSchema } from '../api/stores';
import { useSession } from '../api/session';
import type { ObjectMeta } from '../schema/types';
import { t } from '../i18n';
import { flowFilter, hostTerm, type Flow } from './capture/filters';
import { linkName } from './traffic/history';
import { openCapture, openTraffic } from './open';

// Where the step's windows are opened from other windows (06-webui.md: "From anywhere"): the menu's entries, an
// interface window's Capture and Traffic graph, and Capture on an address or a connection. Each is one call from
// the window that offers it, so those windows change by a line.

export const canCapture = (perms?: string[]) => !!perms?.includes('capture');

/** An interface window's own tools: tcpdump on it, and its traffic graph. */
export function InterfaceTools({ o, sel, row }: { o: ObjectMeta; sel: string; row: Record<string, unknown> }) {
  const { byPath } = useSchema();
  const perms = useSession().self?.permissions;
  // A type's row, or a row of /interface, every interface the kernel has, one no config row names among them (A-4352).
  if (!(o.path.startsWith('/interface/') && !o.view) && o.path !== '/interface') return null;
  const rates = (o.status ?? []).some((s) => s.name === 'rate-history');
  const name = linkName(o.path, row, sel);
  return (
    <span className="fw-btn-row">
      {byPath.has('/tool/capture') && canCapture(perms) && name && (
        <Button size="small" onClick={() => openCapture({ interface: name })} data-testid="object-capture">
          {t('cap.open')}
        </Button>
      )}
      {rates && name && (
        <Button size="small" onClick={() => openTraffic({ path: o.path, name, sel })} data-testid="object-traffic">
          {t('traffic.open')}
        </Button>
      )}
    </span>
  );
}

/** A capture of one address, both ways, on any interface. */
export function captureAddress(addr: string) {
  return openCapture({ interface: 'any', filter: hostTerm(addr) });
}

/** A capture of one connection: its two hosts and ports, on the interface it came in by when known. */
export function captureFlow(f: Flow & { inIf?: string }) {
  return openCapture({ interface: f.inIf || 'any', filter: flowFilter(f) });
}

/** The right-click menu's Capture item for a connection or log row, when the user may capture. */
export function captureItems(perms: string[] | undefined, f: Flow & { inIf?: string }) {
  if (!canCapture(perms) || (!f.src && !f.dst)) return [];
  return [{ key: 'capture', label: t('cap.ctx'), onClick: () => captureFlow(f) }];
}

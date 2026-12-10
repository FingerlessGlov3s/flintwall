import { useMemo } from 'react';
import { Alert } from 'antd';
import { t } from '../../i18n';
import { wm } from '../../wm/store';
import { useSeen } from '../../windows/live';
import type { RangeName } from './history';
import { RANGES } from './history';
import { TrafficPanel } from './TrafficPanel';

// The Traffic graph window (06-webui.md, Special windows): one interface's graph from the on-box history, opened
// from its window or the network map, several side by side. Its interface and range are kept with the layout.

export function TrafficWindow({ winId, arg, width, height }: { winId: number; arg?: string; width: number; height: number }) {
  const a = useMemo(() => {
    try {
      return (arg ? JSON.parse(arg) : {}) as { path?: string; name?: string; sel?: string; range?: string };
    } catch {
      return {};
    }
  }, [arg]);
  const seen = useSeen(winId);
  if (!a.path || !a.name) return <Alert type="info" showIcon title={t('traffic.pick')} />;
  const range = (RANGES as readonly string[]).includes(a.range ?? '') ? (a.range as RangeName) : '1h';
  return (
    <div className="fw-traffic-win" data-testid="traffic-window" data-name={a.name}>
      <TrafficPanel
        path={a.path}
        sel={a.sel ?? a.name}
        name={a.name}
        on={seen}
        width={width - 16}
        height={height - 16}
        range={range}
        onRange={(r) => wm.setArg(winId, JSON.stringify({ ...a, range: r }))}
      />
    </div>
  );
}

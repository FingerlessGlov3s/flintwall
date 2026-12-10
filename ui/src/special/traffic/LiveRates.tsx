import { useRef } from 'react';
import { scaled } from '../../schema/status';
import type { ObjectMeta } from '../../schema/types';
import { t } from '../../i18n';
import { useSize } from '../../shell/Desktop';
import { Text } from '../../text/Text';
import { pairOf, Spark2 } from './Spark2';

// The live view at the top of an interface's Status tab (06-webui.md, Live throughput): RX and TX now, with
// utilisation, packet rate and the 5 minutes' peak, and a graph of the last 5 minutes that is already full when the
// window opens, as the core samples every interface each second whether or not anyone looks. Errors and drops
// turn into a warning when their rate rises, not when an old total is above zero.

const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);

export function hasRates(o: ObjectMeta): boolean {
  const n = new Set((o.status ?? []).map((s) => s.name));
  return n.has('rx-rate') && n.has('tx-rate');
}

/** Utilisation is "rx%/tx%" or similar text from the core, or empty with no real speed: its two halves, or none. */
function utilOf(u: unknown): [string, string] {
  if (typeof u !== 'string' || !u) return ['', ''];
  const m = u.match(/[\d.]+\s*%/g);
  return [m?.[0] ?? '', m?.[1] ?? ''];
}

export function LiveRates({ st }: { st: Record<string, unknown> | null }) {
  const box = useRef<HTMLDivElement>(null);
  const { width } = useSize(box);
  if (!st) return <div ref={box} className="fw-live-rates" />;
  const [ur, ut] = utilOf(st.utilisation);
  const errRate = num(st['rx-error-rate']) + num(st['tx-error-rate']);
  const dropRate = num(st['rx-drop-rate']) + num(st['tx-drop-rate']);
  const line = (dir: 'rx' | 'tx', util: string) => (
    <div className="fw-live-rate" data-testid={`live-${dir}`}>
      <span className="fw-live-dir">{dir.toUpperCase()}</span>
      <span className="fw-mono fw-live-now" data-testid={`live-${dir}-rate`}>
        {scaled('bit/s', num(st[`${dir}-rate`]), 1)}
      </span>
      {util && <span className="fw-mono">{util}</span>}
      <span className="fw-mono">{scaled('packet/s', num(st[`${dir}-packet-rate`]), 1)}</span>
      <span className="fw-note">{t('live.peak', { v: scaled('bit/s', num(st[`peak-${dir}-rate`]), 1) })}</span>
    </div>
  );
  return (
    <div ref={box} className="fw-live-rates" data-testid="live-rates">
      {line('rx', ur)}
      {line('tx', ut)}
      <div className="fw-live-graph">
        <Spark2 pair={pairOf(st['rate-history'])} width={Math.max(160, Math.min(900, width - 70))} height={44} testid="live-graph" />
        <span className="fw-note">{t('live.5min')}</span>
      </div>
      {errRate > 0 || dropRate > 0 ? (
        <div className="fw-chip fw-chip-warn" role="status" data-testid="live-errors">
          <Text value={t('live.errors', { e: scaled('packet/s', errRate, 1), d: scaled('packet/s', dropRate, 1) })} />
        </div>
      ) : (
        <div className="fw-note" data-testid="live-no-errors">
          {t('live.no-errors')}
        </div>
      )}
    </div>
  );
}

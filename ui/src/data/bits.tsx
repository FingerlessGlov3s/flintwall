import { localTime } from '../schema/status';
import { t } from '../i18n';

// Small parts of the status windows (A-4667): a bar against a whole with its number written, a size in binary units
// to one decimal, and a time relative to now with the exact time on hover.

/** Bytes in binary units, one decimal: 50.3 MiB, 117.8 GiB; under 1 KiB whole bytes. */
export function bytes1(n: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let i = 0;
  let a = Math.abs(n);
  while (a >= 1024 && i < units.length - 1) {
    a /= 1024;
    i++;
  }
  return `${n < 0 ? '-' : ''}${i === 0 ? a.toFixed(0) : a.toFixed(1)} ${units[i]}`;
}

/** A time from now in words: "in 3d4h" or "2h ago", to the minute. */
export function relative(iso: string, now = Date.now()): string {
  const at = Date.parse(iso);
  if (Number.isNaN(at)) return iso;
  const d = Math.round((at - now) / 60_000);
  if (d === 0) return t('time.now');
  const words = span(Math.abs(d));
  return d > 0 ? t('time.in', { d: words }) : t('time.ago', { d: words });
}

function span(min: number): string {
  const d = Math.floor(min / 1440);
  const h = Math.floor((min % 1440) / 60);
  const m = min % 60;
  if (d > 0) return h ? `${d}d${h}h` : `${d}d`;
  if (h > 0) return m ? `${h}h${m}m` : `${h}h`;
  return `${m}m`;
}

/** A time, relative, with the exact local time on hover and for a screen reader. */
export function When({ iso }: { iso?: unknown }) {
  if (typeof iso !== 'string' || !iso) return <span className="fw-unset">{'–'}</span>;
  const exact = localTime(iso);
  return (
    <time dateTime={iso} title={exact} aria-label={`${relative(iso)}, ${exact}`} data-testid="when">
      {relative(iso)}
    </time>
  );
}

/** A bar of part over whole, its words always beside it, never the colour alone. */
export function Meter({ part, whole, text, warn, bad, testid }: { part: number; whole: number; text: string; warn?: number; bad?: number; testid?: string }) {
  const pct = whole > 0 ? Math.max(0, Math.min(100, (part / whole) * 100)) : 0;
  const level = bad !== undefined && pct >= bad ? 'error' : warn !== undefined && pct >= warn ? 'warning' : 'ok';
  return (
    <span className="fw-meter" data-testid={testid ?? 'meter'} data-pct={pct.toFixed(1)}>
      <span className="fw-meter-bar" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)} aria-label={text}>
        <span className="fw-meter-fill" data-level={level} style={{ width: `${pct}%` }} />
      </span>
      <span className="fw-meter-text">{text}</span>
    </span>
  );
}


import { t } from '../i18n';
import { formatStatus, localTime } from '../schema/status';

// A rule's last hit (A-4722, A-4807): when its counter was last seen to move, which is noticed when the counters are
// read for a status, so it is "about": to within the time between two reads, said in the hover. A counter never seen
// to move says since when it has been watched (the core's start, or its last reset), and one that had packets
// already when the watch began says it was hit before then. Nothing is shown as a time it is not.

export interface HitFields {
  'last-hit'?: string;
  'last-hit-within'?: number;
  'last-hit-since'?: string;
  'last-hit-before'?: boolean;
}

export type HitState = 'hit' | 'before' | 'never' | 'unknown';

/** What a row's fields say, with prefix for a pair's default ("default-"). */
export function hitState(s: Record<string, unknown> | undefined, prefix = ''): HitState {
  if (!s) return 'unknown';
  if (typeof s[`${prefix}last-hit`] === 'string') return 'hit';
  if (s[`${prefix}last-hit-before`] === true) return 'before';
  if (typeof s[`${prefix}last-hit-since`] === 'string') return 'never';
  return 'unknown';
}

export function LastHit({ s, prefix = '' }: { s?: Record<string, unknown>; prefix?: string }) {
  const st = hitState(s, prefix);
  const at = s?.[`${prefix}last-hit`] as string | undefined;
  const since = s?.[`${prefix}last-hit-since`] as string | undefined;
  const within = s?.[`${prefix}last-hit-within`] as number | undefined;
  if (st === 'unknown') return <span className="fw-unset" data-testid="last-hit" data-state="unknown" />;
  const sinceText = since ? localTime(since) : '';
  const text = st === 'hit' ? t('hit.at', { at: formatStatus({ kind: 'time', precision: 's' }, at, true)?.text ?? at ?? '' }) : st === 'before' ? t('hit.before', { since: sinceText }) : t('hit.never', { since: sinceText });
  const help = st === 'never' ? t('hit.help.never', { since: sinceText }) : t('hit.help', { s: within ?? 0 });
  return (
    <span className={`fw-last-hit fw-last-hit-${st}`} title={`${st === 'hit' && at ? `${localTime(at)}. ` : ''}${help}`} data-testid="last-hit" data-state={st} data-at={at ?? ''}>
      {text}
    </span>
  );
}

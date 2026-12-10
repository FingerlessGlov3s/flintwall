import { t } from '../i18n';
import { isBoxZone, effectiveZone, zoneTag } from './time';
import { useZone } from './zonepref';
import { openPreferences } from '../special/register-g3';

// Where the times on screen are not in the box's own zone, a small chip says which zone they are in (A-5302): the zone
// and its offset now, and a click opens Preferences. In the box's zone (the default) there is no chip.
export function ZoneChip() {
  useZone();
  if (isBoxZone()) return null;
  const zone = effectiveZone();
  const tag = zoneTag(zone);
  const text = `${tag.abbr || tag.offset}`;
  return (
    <button type="button" className="fw-chip fw-chip-zone" title={t('tz.chip.help', { zone, offset: tag.offset })} aria-label={t('tz.chip.label', { zone, offset: tag.offset })} onClick={() => void openPreferences()} data-testid="zone-chip" data-zone={zone}>
      {text}
    </button>
  );
}

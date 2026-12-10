import { useEffect, useMemo, useState } from 'react';
import { AutoComplete } from 'antd';
import { t } from '../i18n';
import { clockIn as localTime } from './time';
import { findZone, loadZones, searchZones, zoneNow, zonesLoaded } from './zones';

// The time zone field's control (A-4680): a search over the zones by city, country, abbreviation or name, debounced,
// each choice with the clock in it now. What is stored is the zone's name; a name typed in full is kept, as the box
// accepts every zone in its database.

const DEBOUNCE_MS = 150;

export function TimezonePicker({ id, value, onChange, disabled }: { id: string; value: unknown; onChange: (v: unknown) => void; disabled?: boolean }) {
  const text = typeof value === 'string' ? value : '';
  const [ready, setReady] = useState(zonesLoaded());
  useEffect(() => {
    if (!ready) void loadZones().then(() => setReady(true));
  }, [ready]);
  const [typed, setTyped] = useState<string | null>(null);
  // What is in the box while it is being edited: kept as typed, spaces and all ("new york"); the field gets it trimmed.
  const [draft, setDraft] = useState<string | null>(null);
  const [q, setQ] = useState('');
  // What is searched follows what is typed after a pause, so a run of keys is one search.
  useEffect(() => {
    if (typed === null) return;
    const h = setTimeout(() => setQ(typed), DEBOUNCE_MS);
    return () => clearTimeout(h);
  }, [typed]);
  const now = new Date();
  const options = useMemo(
    () =>
      searchZones(q, new Date()).map((z) => ({
        value: z.id,
        label: (
          <span className="fw-tz-opt" data-testid="tz-option" data-value={z.id}>
            <span className="fw-tz-label">{z.label}</span>
            <span className="fw-note fw-tz-time">{localTime(z.id)}</span>
          </span>
        ),
      })),
    [q, ready],
  );
  const known = text && ready ? findZone(text) : null;
  return (
    <div className="fw-tz" data-testid="tz-picker">
      <AutoComplete
        id={id}
        size="small"
        allowClear
        disabled={disabled}
        value={draft ?? text}
        options={options}
        placeholder={t('tz.placeholder')}
        notFoundContent={t('tz.empty')}
        onSearch={(s) => setTyped(s)}
        onSelect={() => setDraft(null)}
        onChange={(v) => {
          setDraft(typeof v === 'string' ? v : null);
          onChange(typeof v === 'string' && v.trim() !== '' ? v.trim() : null);
        }}
        onBlur={() => {
          setDraft(null);
          setTyped(null);
          setQ('');
        }}
        onFocus={() => setQ('')}
        popupMatchSelectWidth={false}
        data-testid="tz-input"
      />
      {text && (
        <div className="fw-note fw-tz-now" data-testid="tz-now">
          {known ? zoneNow(known, now).label : ready ? t('tz.unlisted') : text}
          {localTime(text) && ` · ${t('tz.now', { time: localTime(text, now) })}`}
        </div>
      )}
    </div>
  );
}

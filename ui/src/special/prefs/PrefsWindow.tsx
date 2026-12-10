import { useEffect, useState } from 'react';
import { Alert, Button, Segmented } from 'antd';
import { get } from '../../api/client';
import { setPref, useOptions, usePrefs, type ThemeChoice } from '../../api/stores';
import { t } from '../../i18n';
import { Text } from '../../text/Text';
import { wm } from '../../wm/store';
import { effectiveZone, isZoneName, zoneTag } from '../../tz/time';
import { TimezonePicker } from '../../tz/TimezonePicker';
import { setZonePref, useZone } from '../../tz/zonepref';
import { listRowsPref, setListRowsPref, setWindowSizePref, windowSizePref } from '../../wm/viewopts';
import type { KindProps } from '../../wm/kinds';
import { openUiSettings } from '../register-d1';
import { ROW_PREFS, rowLabel, SIZE_PREFS, sizeLabel } from './model';

// Preferences (the user menu): how the interface looks and behaves for this user, in sections that each hold real
// settings and nothing else. Windows: the default size and the remembered sizes. Lists: row height. Appearance: the
// theme (which is here and nowhere else). Time zone: the box's zone, with the way to its own window. Choices of the
// first two are kept in ui-state's options, the theme in the user's preferences, as they were.

function Section({ title, testid, children }: { title: string; testid: string; children: React.ReactNode }) {
  return (
    <section className="fw-card" data-testid={testid}>
      <header className="fw-card-head">
        <h3>{title}</h3>
      </header>
      <div className="fw-card-body fw-prefs-body">{children}</div>
    </section>
  );
}

function Row({ label, help, children, id }: { label: string; help?: string; children: React.ReactNode; id: string }) {
  return (
    <div className="fw-prefs-row">
      <div className="fw-prefs-label">
        <span id={id}>{label}</span>
        {help && <span className="fw-note">{help}</span>}
      </div>
      <div className="fw-prefs-control">{children}</div>
    </div>
  );
}

export function PrefsWindow(_p: KindProps) {
  const opts = useOptions();
  const prefs = usePrefs();
  const size = windowSizePref(opts.entries);
  const rows = listRowsPref(opts.entries);
  const [, bump] = useState(0);
  const [zone, setZone] = useState<string | null>(null);
  const [zerr, setZerr] = useState(false);
  useEffect(() => {
    get<Record<string, unknown>>('/rest/system/clock', { background: true })
      .then((c) => setZone(typeof c['time-zone-name'] === 'string' ? (c['time-zone-name'] as string) : ''))
      .catch(() => setZerr(true));
  }, []);
  const zs = useZone();
  const [picking, setPicking] = useState(false);
  const mode = zs.pref === 'box' ? (picking ? 'other' : 'box') : zs.pref === 'browser' ? 'browser' : 'other';
  const remembered = wm.sizeEntries().length;
  return (
    <div className="fw-pane fw-prefs" data-testid="prefs-window">
      <p className="fw-note">{t('prefs.about')}</p>
      {prefs.error && <Alert type="error" showIcon title={t('prefs.saved.failed', { why: prefs.error })} data-testid="prefs-error" />}
      <div className="fw-cards">
        <Section title={t('prefs.windows')} testid="prefs-windows">
          <Row id="prefs-size" label={t('prefs.windows.size')} help={t('prefs.windows.size.help')}>
            <Segmented size="small" aria-labelledby="prefs-size" data-testid="prefs-size" value={size} options={SIZE_PREFS.map((p) => ({ value: p, label: sizeLabel(p) }))} onChange={(v) => setWindowSizePref(v as (typeof SIZE_PREFS)[number])} />
          </Row>
          <Row id="prefs-forget" label={t('prefs.windows.forget')} help={t('prefs.windows.forget.help')}>
            <Button size="small" disabled={remembered === 0} onClick={() => (wm.forgetSize(), bump((n) => n + 1))} data-testid="prefs-forget-sizes">
              {t('prefs.windows.forget')}
            </Button>
            <span className="fw-note" data-testid="prefs-remembered" data-count={remembered}>
              {remembered === 0 ? t('prefs.windows.forget.none') : t('prefs.windows.forget.some', { n: remembered })}
            </span>
          </Row>
        </Section>
        <Section title={t('prefs.lists')} testid="prefs-lists">
          <Row id="prefs-rows" label={t('prefs.lists.rows')} help={t('prefs.lists.rows.help')}>
            <Segmented size="small" aria-labelledby="prefs-rows" data-testid="prefs-rows" value={rows} options={ROW_PREFS.map((p) => ({ value: p, label: rowLabel(p) }))} onChange={(v) => setListRowsPref(v as (typeof ROW_PREFS)[number])} />
          </Row>
        </Section>
        <Section title={t('prefs.appearance')} testid="prefs-appearance">
          <Row id="prefs-theme" label={t('prefs.appearance.theme')} help={t('prefs.appearance.theme.help')}>
            <Segmented
              size="small"
              aria-labelledby="prefs-theme"
              data-testid="theme"
              value={prefs.theme}
              options={[
                { value: 'light', label: t('top.theme.light') },
                { value: 'dark', label: t('top.theme.dark') },
                { value: 'system', label: t('top.theme.system') },
              ]}
              onChange={(v) => void setPref({ theme: v as ThemeChoice })}
            />
          </Row>
        </Section>
        <Section title={t('prefs.timezone')} testid="prefs-timezone">
          <p className="fw-note">{t('prefs.timezone.about')}</p>
          <Row id="prefs-tz-mode" label={t('prefs.timezone.show')} help={t('prefs.timezone.show.help')}>
            <Segmented
              size="small"
              aria-labelledby="prefs-tz-mode"
              data-testid="prefs-tz-mode"
              value={mode}
              options={[
                { value: 'box', label: t('prefs.timezone.box') },
                { value: 'browser', label: t('prefs.timezone.browser') },
                { value: 'other', label: t('prefs.timezone.other') },
              ]}
              onChange={(v) => {
                setPicking(v === 'other');
                if (v === 'box') setZonePref('box');
                else if (v === 'browser') setZonePref('browser');
              }}
            />
          </Row>
          {mode === 'other' && (
            <div className="fw-prefs-zone-pick" data-testid="prefs-tz-pick">
              <TimezonePicker id="prefs-tz-input" value={zs.pref !== 'box' && zs.pref !== 'browser' ? zs.pref : ''} onChange={(v) => typeof v === 'string' && isZoneName(v) && setZonePref(v)} />
            </div>
          )}
          <p className="fw-note" data-testid="prefs-tz-now" data-zone={effectiveZone()}>
            {t('prefs.timezone.showing', { zone: effectiveZone(), offset: zoneTag().offset })}
          </p>
          <p data-testid="prefs-zone">{zone ? <Text value={t('prefs.timezone.now', { zone })} /> : zerr || zone === '' ? t('prefs.timezone.unknown') : ''}</p>
          <Button size="small" onClick={() => wm.open({ kind: 'object', path: '/system/clock', row: '' })} data-testid="prefs-open-clock">
            {t('prefs.timezone.open')}
          </Button>
        </Section>
        <Section title={t('prefs.remembered')} testid="prefs-remembered-settings">
          <p className="fw-note">{t('prefs.remembered.about')}</p>
          <Button size="small" onClick={() => openUiSettings()} data-testid="prefs-open-remembered">
            {t('prefs.remembered.open')}
          </Button>
        </Section>
      </div>
    </div>
  );
}

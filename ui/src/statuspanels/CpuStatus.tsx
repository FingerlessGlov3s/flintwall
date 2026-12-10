import { Alert } from 'antd';
import { hz } from '../schema/status';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { Meter } from '../data/bits';
import { Card, Facts } from './cards';
import type { PanelProps } from './panels';

// The processor window's status (A-4668): the policy in force with its limits and the hardware's range, turbo and
// idle, then one row a core with its governor, its limits and its clock now as a bar against its top. Clocks in MHz
// at the least and GHz from 1000 MHz with one decimal (600 MHz, 2.4 GHz), never kHz.

type Rec = Record<string, unknown>;
const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const str = (v: unknown): string => (typeof v === 'string' ? v : '');
const list = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x !== '') : []);

/** A range of clocks, "400 MHz to 2.4 GHz", from either end that is known. */
export function rangeText(lo?: number, hi?: number): string {
  if (lo !== undefined && hi !== undefined) return t('cpu.range', { lo: hz(lo), hi: hz(hi) });
  return lo !== undefined ? hz(lo) : hi !== undefined ? hz(hi) : '';
}

/** The words the box writes for a frequency setting ("2.4GHz", "400MHz"), spaced as the rest of the window. */
export const freqWords = (s: unknown) => str(s).replace(/^([\d.]+)\s*([kMG]?Hz)$/, '$1 $2');

function Chips({ items }: { items: string[] }) {
  return (
    <span className="fw-data-chips">
      {items.map((x) => (
        <span key={x} className="fw-chip">
          {x}
        </span>
      ))}
    </span>
  );
}

export default function CpuStatus({ st }: PanelProps) {
  const supported = str(st.supported);
  const cores = (Array.isArray(st.cpu) ? st.cpu : []).filter((x): x is Rec => !!x && typeof x === 'object');
  const mismatch = list(st.mismatch);
  const has = (k: string) => cores.some((c) => c[k] !== undefined);
  return (
    <div className="fw-stat fw-cards" data-testid="cpu-status">
      {supported && supported !== 'yes' && <Alert type="info" showIcon title={<Text value={supported} />} className="fw-card-wide" />}
      {mismatch.length > 0 && (
        <Alert
          type="warning"
          showIcon
          className="fw-card-wide"
          data-testid="cpu-mismatch"
          title={t('cpu.mismatch', { n: mismatch.length })}
          description={
            <ul className="fw-data-list">
              {mismatch.map((m) => (
                <li key={m}>
                  <Text value={m} />
                </li>
              ))}
            </ul>
          }
        />
      )}
      <Card title={t('cpu.policy')} testid="cpu-policy">
        <Facts
          rows={[
            [t('cpu.driver'), <Text value={st.driver} />, st.driver],
            [t('cpu.governor'), <Text value={st.governor} />, st.governor],
            [t('cpu.limits'), [freqWords(st['min-frequency']), freqWords(st['max-frequency'])].filter(Boolean).join(t('cpu.to')), st['min-frequency'] || st['max-frequency']],
            [t('cpu.hardware'), [freqWords(st['hardware-min-frequency']), freqWords(st['hardware-max-frequency'])].filter(Boolean).join(t('cpu.to')), st['hardware-min-frequency'] || st['hardware-max-frequency']],
            [t('cpu.epp'), <Text value={st['energy-preference']} />, st['energy-preference']],
            [t('cpu.turbo'), <Text value={st.turbo} />, st.turbo],
            [t('cpu.idle'), [str(st['idle-driver']), str(st['idle-governor'])].filter(Boolean).join(', '), st['idle-driver'] || st['idle-governor']],
            [t('cpu.governors'), <Chips items={list(st['available-governors'])} />, list(st['available-governors']).length || undefined],
            [t('cpu.epps'), <Chips items={list(st['energy-preferences-available'])} />, list(st['energy-preferences-available']).length || undefined],
          ]}
        />
      </Card>
      {cores.length > 0 && (
        <Card title={t('cpu.cores', { n: cores.length })} testid="cpu-cores" wide>
          <div className="fw-data-table">
            <table>
              <thead>
                <tr>
                  <th scope="col" className="fw-stat-num">{t('cpu.core')}</th>
                  {has('governor') && <th scope="col">{t('cpu.governor')}</th>}
                  <th scope="col">{t('cpu.limits')}</th>
                  <th scope="col">{t('cpu.now')}</th>
                  {has('energy-preference') && <th scope="col">{t('cpu.epp')}</th>}
                </tr>
              </thead>
              <tbody>
                {cores.map((c) => {
                  const cur = num(c.frequency);
                  const top = num(c['hardware-max-frequency']) ?? num(c['max-frequency']);
                  return (
                    <tr key={String(c.core)} data-testid="cpu-core" data-core={String(c.core)}>
                      <td className="fw-stat-num">{String(c.core ?? '')}</td>
                      {has('governor') && (
                        <td>
                          <Text value={c.governor} />
                        </td>
                      )}
                      <td data-col="limits">{rangeText(num(c['min-frequency']), num(c['max-frequency']))}</td>
                      <td data-col="now">{cur === undefined ? '' : top ? <Meter part={cur} whole={top} testid="cpu-clock" text={hz(cur)} /> : hz(cur)}</td>
                      {has('energy-preference') && (
                        <td>
                          <Text value={c['energy-preference']} />
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}

import { formatStatus, type Shown } from '../schema/status';
import type { FieldMeta, StatusMeta, TypeMeta } from '../schema/types';
import { t, type Key } from '../i18n';
import { Text } from '../text/Text';
import { wordsOf } from '../text/sanitize';
import { DataView } from '../data/DataView';
import { madeBy } from './madeby';

// A status value, typed: its unit, its tone with the word (never colour alone), lines in a monospace box, data
// as it is. data-kind names the kind for the generated test (A-4264).

/** A port number is a name, not an amount: 51820 never reads 51,820. */
export const isPortName = (name: string | undefined) => !!name && /(^|-)port$/.test(name);

export function StatusValue({ type, value, cell, name }: { type: TypeMeta; value: unknown; cell?: boolean; name?: string }) {
  // An owner the core names by its row (/ip/dhcp-client eth1) is said in words, where there is a phrase for it (A-5262).
  if (name === 'owner' && typeof value === 'string' && value) value = madeBy(value);
  const s: Shown | null = isPortName(name) && typeof value === 'number' && Number.isInteger(value) ? { text: String(value), mono: true } : formatStatus(type, value, cell);
  if (!s) {
    return (
      <span className="fw-unset" title={t('list.status.none')} data-kind={type.kind} data-absent="1">
        {'–'}
      </span>
    );
  }
  if (s.lines && !cell) {
    return (
      <pre className="fw-lines" data-kind={type.kind} data-name={name}>
        {s.lines.map((l, i) => (
          <Text key={i} value={l + '\n'} untrusted={type.untrusted || type.elem?.untrusted} />
        ))}
      </pre>
    );
  }
  if (s.data && !cell) {
    // Structured data as cards, tables and chips, never JSON text (A-4665).
    return (
      <div className="fw-data" data-kind={type.kind} data-name={name}>
        <DataView value={value} type={type} />
      </div>
    );
  }
  return (
    <span className={s.tone ? `fw-tone fw-tone-${s.tone}` : undefined} data-kind={type.kind} data-tone={s.tone} title={s.raw && s.raw !== s.text ? s.raw : undefined}>
      {s.tone && <span className="fw-tone-dot" aria-hidden="true" />}
      <Text value={s.text} untrusted={type.untrusted || type.elem?.untrusted} mono={s.mono} />
    </span>
  );
}

// A setting at "none" (or off, or empty) and a live 0 say the same thing: no second badge for it.
const isOff = (x: unknown) => x === 0 || x === null || x === '' || x === 'none' || x === 'off';
const same = (a: unknown, b: unknown) => (isOff(a) && isOff(b)) || JSON.stringify(a) === JSON.stringify(b);

/** What a view's row shows: its status fields, then any field it declares, all read-only (a view is the box's). */
export function viewShows(status: StatusMeta[] | undefined, fields: FieldMeta[] | null | undefined): StatusMeta[] {
  const out = [...(status ?? [])];
  for (const f of fields ?? []) if (!out.some((s) => s.name === f.name)) out.push({ name: f.name, type: f.type, help: f.help });
  return out;
}

/** What the live panel above already shows: the rates, packet rates, peaks, utilisation and error or drop rates. */
export const LIVE_NAMES = new Set(['rx-rate', 'tx-rate', 'rx-packet-rate', 'tx-packet-rate', 'rx-error-rate', 'tx-error-rate', 'rx-drop-rate', 'tx-drop-rate', 'peak-rx-rate', 'peak-tx-rate', 'utilisation', 'rate-history']);
const GROUPS = ['state', 'limits', 'counters'] as const;
const LIMITS = new Set(['mtu', 'max-mtu', 'mac-address', 'fwmark', 'listen-port', 'speed', 'duplex', 'mss-clamp', 'address', 'addresses', 'ipv4-address', 'ipv6-address']);
/** A measurement, or a list of what depends on the object, that has nothing yet: left out, not listed as Not set (A-5266). A setting's own status that is empty still reads Not set. */
const NO_SAMPLE = new Set(['jitter', 'latency', 'latency-avg', 'latency-min', 'latency-max', 'drives']);
const isEmpty = (v: unknown) => v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);
const COUNTER_ERR = new Set(['rx-error', 'tx-error', 'rx-drop', 'tx-drop']);
function groupOf(s: StatusMeta, values: Record<string, unknown> | null): (typeof GROUPS)[number] {
  if (LIMITS.has(s.name)) return 'limits';
  if (s.type.kind === 'counter' || s.name === 'link-downs') return 'counters';
  void values;
  return 'state';
}

/**
 * Every status field the object declares, with what the core gave. A status field named as a config field, whose
 * live value differs from the configured one, is flagged: the kernel's truth beside what was asked for.
 */
export function StatusView({ status, values, config, fields, grouped }: { status: StatusMeta[]; values: Record<string, unknown> | null; config?: Record<string, unknown>; fields?: FieldMeta[]; grouped?: boolean }) {
  // A rate history is drawn as a graph, never listed as numbers: the numbers stay in the CLI and the API.
  // A byte total declared twice (rx-bytes beside rx-byte) is listed once, under the name the other interfaces use.
  const names = new Set(status.map((s) => s.name));
  const shown = status.filter((s) => s.name !== 'rate-history' && !(grouped && LIVE_NAMES.has(s.name)) && !(s.name.endsWith('-bytes') && names.has(s.name.slice(0, -1))) && !(NO_SAMPLE.has(s.name) && values && isEmpty(values[s.name])));
  if (grouped) {
    const out = GROUPS.map((g) => ({ g, rows: shown.filter((s) => groupOf(s, values) === g && !(COUNTER_ERR.has(s.name) && values?.[s.name] === 0)) })).filter((x) => x.rows.length);
    return (
      <div className="fw-status-groups">
        {out.map(({ g, rows }) => (
          <section key={g} className="fw-status-group" data-testid="status-group" data-group={g}>
            <h4>{t(`status.group.${g}` as Key)}</h4>
            <StatusView status={rows} values={values} config={config} fields={fields} />
          </section>
        ))}
      </div>
    );
  }
  return (
    <dl className="fw-dl">
      {shown.map((s) => {
        const f = fields?.find((x) => x.name === s.name);
        const want = f && config ? (config[s.name] ?? f.default) : undefined;
        const have = values?.[s.name];
        const differs = f && want !== undefined && have !== undefined && !same(want, have);
        return (
          <div key={s.name} className="fw-dl-row" title={s.help}>
            <dt>{s.name}</dt>
            <dd data-testid="status-value" data-name={s.name}>
              {s.name === 'fwmark' && have === 0 ? (
                <span data-testid="status-off">{t('status.off')}</span>
              ) : have === '' || have === null ? (
                <span className="fw-unset" data-testid="status-not-set">
                  {t('status.not-set')}
                </span>
              ) : (
                <StatusValue type={s.type} value={have} name={s.name} />
              )}
              {differs && (
                <span className="fw-chip fw-chip-warn" data-testid="status-differs" title={t('status.differs.help')}>
                  {t('status.differs', { v: wordsOf(want) })}
                </span>
              )}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

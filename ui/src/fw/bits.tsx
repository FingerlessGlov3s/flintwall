import { useEffect, useRef, type ReactNode } from 'react';
import { CheckCircleOutlined, CloseCircleOutlined, QuestionCircleOutlined, StopOutlined, SyncOutlined } from '@ant-design/icons';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { flagURL } from './flags';
import { zoneByName, zoneColours, useZones } from './stores';

// The small parts every firewall window draws: a zone as a chip in its colour, a pair as two chips, an action with
// its icon and word, an address with its country's flag, and a menu at the pointer.

/**
 * A zone's chip: the zone's own colour from its color setting, from a fixed palette drawn for both themes, and the
 * name always written, so it reads in greyscale, for a colour-blind user and when pasted (06-webui.md, Zone colours).
 * A zone with no colour, or one not in the palette, is a neutral chip.
 */
export function ZoneChip({ name, color }: { name: string; color?: string }) {
  useZones();
  if (!name) return null;
  // A row's own colour (a list's, staged edits and all) wins over the zone the store knows by that name.
  const c = color ?? zoneByName(name)?.color ?? '';
  const known = c && c !== 'none' && zoneColours().includes(c);
  return (
    <span className={`fw-zone${known ? ` fw-zone-${c}` : ''}`} data-testid="zone-chip" data-zone={name} data-color={known ? c : 'none'}>
      {name}
    </span>
  );
}

export function PairChips({ from, to }: { from: string; to: string }) {
  if (!from && !to) return <span className="fw-unset">{t('fw.none')}</span>;
  return (
    <span className="fw-pair" aria-label={`${from} > ${to}`}>
      <ZoneChip name={from} />
      {to && (
        <>
          <span className="fw-pair-arrow" aria-hidden="true">
            {' > '}
          </span>
          <ZoneChip name={to} />
        </>
      )}
    </span>
  );
}

/** An action: colour, icon and word together, never colour alone. */
export function ActionTag({ action, badge, label }: { action: string; badge?: string; label?: string }) {
  const a = action || 'unknown';
  const Icon = a === 'accept' ? CheckCircleOutlined : a === 'drop' ? StopOutlined : a === 'reject' ? CloseCircleOutlined : QuestionCircleOutlined;
  const word = a === 'accept' ? t('fw.act.accept') : a === 'drop' ? t('fw.act.drop') : a === 'reject' ? t('fw.act.reject') : action || t('fw.act.unknown');
  // A badge is a header's one statement of the action: its own word (badge), in a filled chip of its colour.
  return (
    <span className={`fw-act fw-act-${['accept', 'drop', 'reject'].includes(a) ? a : 'other'}${badge ? ' fw-act-badge' : ''}`} data-testid="action-tag" data-action={a} title={word}>
      <Icon aria-hidden="true" /> {badge ?? label ?? word}
    </span>
  );
}

/**
 * A History row's decision (A-4721): allowed, denied, or open for a connection still tracked, as a badge in its
 * colour with its icon and word; a packet with no connection says so beside it. The action it was (drop or reject)
 * is in the hover.
 */
export function DecisionTag({ decision, state, kind, action }: { decision?: string; state?: string; kind?: string; action: string }) {
  const open = state === 'open';
  const d = open ? 'open' : decision === 'denied' ? 'denied' : decision === 'allowed' ? 'allowed' : '';
  const Icon = open ? SyncOutlined : d === 'allowed' ? CheckCircleOutlined : d === 'denied' ? (action === 'reject' ? CloseCircleOutlined : StopOutlined) : QuestionCircleOutlined;
  const cls = d === 'denied' ? (action === 'reject' ? 'reject' : 'drop') : d ? 'accept' : 'other';
  const word = d ? t(`fw.decision.${d}` as 'fw.decision.open') : t('fw.act.unknown');
  const why = [word, action ? t('fw.decision.action', { action }) : '', kind === 'packet' ? t('fw.kind.packet.help') : ''].filter(Boolean).join(' · ');
  return (
    <span className="fw-decision" title={why}>
      <span className={`fw-act fw-act-${cls} fw-act-badge${open ? ' fw-decision-open' : ''}`} data-testid="decision-tag" data-decision={d || 'unknown'} data-kind={kind ?? ''}>
        <Icon aria-hidden="true" /> {word}
      </span>
      {kind === 'packet' && (
        <span className="fw-kind-mark" data-testid="kind-packet">
          {t('fw.kind.packet')}
        </span>
      )}
    </span>
  );
}

/** A country's flag, an image of the interface's own, with the code as its text. */
export function Flag({ country, name }: { country?: string; name?: string }) {
  if (!country) return null;
  const url = flagURL(country);
  const label = name ? `${name} (${country})` : country;
  if (!url)
    return (
      <span className="fw-flag-code" title={label}>
        [{country}]
      </span>
    );
  return <img className="fw-flag" src={url} alt={country} title={label} width={16} height={12} data-testid="flag" data-country={country} />;
}

/** An address, with the flag of its country where that is known, and its port. */
export function AddrText({ addr, port, country, countryName }: { addr: string; port?: number; country?: string; countryName?: string }) {
  if (!addr) return <span className="fw-unset">{t('fw.none')}</span>;
  const text = port !== undefined && port !== 0 ? (addr.includes(':') ? `[${addr}]:${port}` : `${addr}:${port}`) : addr;
  return (
    <span className="fw-addr-text" data-testid="addr" data-addr={addr} title={text}>
      <Flag country={country} name={countryName} />
      <Text value={text} mono />
    </span>
  );
}

export interface MenuItem {
  key: string;
  label: ReactNode;
  onClick: () => void;
  danger?: boolean;
}

/** A menu at the pointer: Escape or a click anywhere else closes it. */
export function ContextMenu({ x, y, items, onClose }: { x: number; y: number; items: MenuItem[]; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const away = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && onClose();
    const key = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    document.addEventListener('mousedown', away);
    document.addEventListener('keydown', key);
    ref.current?.querySelector('button')?.focus();
    return () => {
      document.removeEventListener('mousedown', away);
      document.removeEventListener('keydown', key);
    };
  }, [onClose]);
  return (
    <div ref={ref} className="fw-ctx" role="menu" style={{ left: x, top: y }} data-testid="context-menu">
      {items.map((it) => (
        <button
          key={it.key}
          type="button"
          role="menuitem"
          className={`fw-ctx-item${it.danger ? ' fw-ctx-danger' : ''}`}
          data-key={it.key}
          onClick={() => {
            onClose();
            it.onClick();
          }}
        >
          {it.label}
        </button>
      ))}
    </div>
  );
}

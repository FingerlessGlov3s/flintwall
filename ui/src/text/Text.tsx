import { displayText, sanitise } from './sanitize';
import { t } from '../i18n';

// The one component that shows a value from the box. Always text, never HTML. An untrusted value loses its
// bidirectional and zero-width characters, and says that it did.
export function Text({ value, untrusted, mono, className }: { value: unknown; untrusted?: boolean; mono?: boolean; className?: string }) {
  const raw = displayText(value);
  const { text, removed } = untrusted ? sanitise(raw) : { text: raw, removed: 0 };
  const cls = ['fw-text', mono ? 'fw-mono' : '', className ?? ''].filter(Boolean).join(' ');
  return (
    <span className={cls} title={text.length > 24 ? text : undefined}>
      {text}
      {removed > 0 && (
        <span className="fw-text-removed" role="note" aria-label={t('text.removed', { n: removed })} title={t('text.removed', { n: removed })} data-testid="text-removed">
          {' '}[{removed}]
        </span>
      )}
    </span>
  );
}

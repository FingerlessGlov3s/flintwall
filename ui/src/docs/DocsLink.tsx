import { QuestionCircleOutlined } from '@ant-design/icons';
import { t } from '../i18n';
import { docsURL, useBuild } from './docs';

/** A link to an object's (or a field's) page in the user docs, in a new tab. Nothing when there is no page. */
export function DocsLink({ path, field, className }: { path: string; field?: string; className?: string }) {
  const v = useBuild();
  const href = docsURL(path, field, v);
  if (!href) return null;
  const label = field ? t('docs.field', { field }) : t('docs.window', { path });
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer" className={className ?? 'fw-docs'} aria-label={label} title={label} data-testid="docs-link" data-docs={field ?? path}>
      <QuestionCircleOutlined aria-hidden="true" />
    </a>
  );
}

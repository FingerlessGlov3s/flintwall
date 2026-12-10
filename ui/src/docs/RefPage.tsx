import { useEffect, type ReactNode } from 'react';
import { Alert, Spin } from 'antd';
import { boot, useSession } from '../api/session';
import { loadPrefs, loadSchema, useSchema } from '../api/stores';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { LoginFlow } from '../login/LoginFlow';
import { CoreDown } from '../login/CoreDown';
import { sections } from '../schema/form';
import { valueWords } from '../windows/Form';
import type { FieldMeta, ObjectMeta, TypeMeta } from '../schema/types';
import { parseDocsPath } from './docs';

// The reference page the box draws itself (A-4373): what a window's or a field's help link opens while the docs
// site is not published. It is the same page of the interface, at /docs/<version>/reference/objects/<path>/, drawn
// from the box's own schema, so it needs nothing outside the box and no other policy: the object's help, then each
// field by its group with its type, default, what changing it disturbs and its help, each at #<field>, then the
// status it shows and its actions. Logging in is the interface's own login, on this page.

function typeWords(t: TypeMeta): string {
  const inner = t.elem ? ` of ${typeWords(t.elem)}` : '';
  const range = t.min !== undefined || t.max !== undefined ? ` ${t['min-text'] ?? t.min ?? ''}..${t['max-text'] ?? t.max ?? ''}` : '';
  const vals = t.kind === 'enum' && t.values?.length ? `: ${t.values.join(', ')}` : '';
  const ref = t.ref ? ` to ${t.ref}` : '';
  return `${t.kind}${inner}${ref}${range}${t.unit ? ` ${t.unit}` : ''}${vals}`;
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="fw-dl-row">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function FieldCard({ f }: { f: FieldMeta }) {
  return (
    <section className="fw-card fw-ref-field" id={f.name} data-testid="ref-field" data-field={f.name}>
      <header className="fw-card-head">
        <h3>
          {f.name}
          {f.required ? ' *' : ''}
        </h3>
      </header>
      <div className="fw-card-body">
        <dl className="fw-dl">
          {f.help && (
            <Fact label={t('ref.help')}>
              <Text value={f.help} />
            </Fact>
          )}
          <Fact label={t('ref.type')}>
            <span className="fw-mono">{typeWords(f.type)}</span>
          </Fact>
          {f.type.rule && <Fact label={t('ref.rule')}>{f.type.rule}</Fact>}
          {f.default !== undefined && <Fact label={t('ref.default')}>{valueWords(f, f.default)}</Fact>}
          <Fact label={t('ref.impact')}>{f.impact}</Fact>
          {f.type['value-help'] && (
            <Fact label={t('ref.values')}>
              <dl className="fw-dl">
                {Object.entries(f.type['value-help']).map(([v, h]) => (
                  <Fact key={v} label={v}>
                    {h}
                  </Fact>
                ))}
              </dl>
            </Fact>
          )}
          {(f.immutable || f.computed || f.advanced || f.secret) && (
            <Fact label={t('ref.notes')}>{[f.immutable && t('ref.immutable'), f.computed && t('ref.computed'), f.advanced && t('ref.advanced'), f.secret && t('ref.secret')].filter(Boolean).join(' ')}</Fact>
          )}
        </dl>
      </div>
    </section>
  );
}

function ObjectRef({ o, version }: { o: ObjectMeta; version: string }) {
  return (
    <>
      <header className="fw-pane">
        <h1>{o.path}</h1>
        <p className="fw-note">{t('ref.about', { title: o.title, version })}</p>
        {o.help && <p>{o.help}</p>}
        <p>
          <a href="/">{t('ref.open-ui')}</a>
        </p>
      </header>
      {sections(o).map((s) => (
        <section key={s.group} className="fw-pane" aria-label={s.group}>
          <h2>{s.group}</h2>
          <div className="fw-cards">
            {[...s.fields, ...s.advanced].map((f) => (
              <FieldCard key={f.name} f={f} />
            ))}
          </div>
        </section>
      ))}
      {(o.status ?? []).length > 0 && (
        <section className="fw-card">
          <header className="fw-card-head">
            <h3>{t('ref.status')}</h3>
          </header>
          <div className="fw-card-body">
            <dl className="fw-dl">
              {(o.status ?? []).map((s) => (
                <Fact key={s.name} label={s.name}>
                  <span className="fw-mono">{typeWords(s.type)}</span> {s.help}
                </Fact>
              ))}
            </dl>
          </div>
        </section>
      )}
      {(o.actions ?? []).length > 0 && (
        <section className="fw-card">
          <header className="fw-card-head">
            <h3>{t('ref.actions')}</h3>
          </header>
          <div className="fw-card-body">
            <dl className="fw-dl">
              {(o.actions ?? []).map((a) => (
                <Fact key={a.name} label={a.name}>
                  {a.help}
                </Fact>
              ))}
            </dl>
          </div>
        </section>
      )}
    </>
  );
}

export function RefPage() {
  const s = useSession();
  const { byPath, doc, error } = useSchema();
  const want = parseDocsPath(location.pathname, location.hash);
  useEffect(() => {
    void boot();
  }, []);
  useEffect(() => {
    if (s.phase === 'ready') void Promise.all([loadSchema(), loadPrefs()]);
  }, [s.phase]);
  const o = want ? byPath.get(want.path) : undefined;
  // The field asked for, once the page has drawn it: the browser's own jump to #field came before there was one.
  useEffect(() => {
    if (o && want?.field) document.getElementById(want.field)?.scrollIntoView({ block: 'start' });
  }, [o, want?.field]);
  let body: ReactNode;
  if (s.phase === 'loading') body = <Spin />;
  else if (s.phase === 'core-down') return <CoreDown />;
  else if (s.phase !== 'ready') return <LoginFlow />;
  else if (!want) body = <Alert type="warning" showIcon title={t('ref.bad-path')} />;
  else if (error) body = <Alert type="error" showIcon title={t('menu.schema-failed', { error })} />;
  else if (!doc) body = <Spin />;
  else if (!o) body = <Alert type="warning" showIcon title={t('ref.no-object', { path: want.path })} />;
  else body = <ObjectRef o={o} version={want.version} />;
  return (
    <main className="fw-ref" data-testid="ref-page" data-path={want?.path ?? ''}>
      <div className="fw-ref-in">{body}</div>
    </main>
  );
}

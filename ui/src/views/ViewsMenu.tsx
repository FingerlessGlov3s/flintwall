import { useState } from 'react';
import { Alert, App, Button, Dropdown, Input, Modal, type MenuProps } from 'antd';
import { CheckOutlined, LayoutOutlined } from '@ant-design/icons';
import { ApiError } from '../api/client';
import { t, type Key } from '../i18n';
import { Text } from '../text/Text';
import { deleteView, LAST, loadViews, NAME_MAX, nameProblem, openView, renameViewNamed, saveView, setDefaultView, useViews, VIEW_MAX, type NameProblem, type View } from './views';

// The views in the top bar (06-webui.md, Views): save the open windows under a name or update the current one,
// open a view in place of the layout or beside it, choose the one that opens at login, rename and delete. The list
// is read from the box each time the menu opens, so a view saved in another browser is there (A-4360).

const PROBLEM: Record<NameProblem, Key> = { empty: 'views.name.empty', long: 'views.name.long', reserved: 'views.name.reserved', control: 'views.name.control' };

const msgOf = (e: unknown) => (e instanceof ApiError ? e.problems.map((p) => p.message).filter(Boolean).join('; ') || e.message : e instanceof Error ? e.message : String(e));

export function ViewsMenu() {
  const v = useViews();
  const { message } = App.useApp();
  const [saving, setSaving] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<{ from: string; to: string } | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const isDef = (x: View) => v.def.toLowerCase() === x.name.toLowerCase();
  const items: MenuProps['items'] = [
    { key: 'save', label: v.current ? t('views.save.current', { name: v.current }) : t('views.save'), onClick: () => (setErr(''), setSaving(v.current)) },
    { type: 'divider' },
    ...(v.views.length === 0 ? [{ key: 'none', label: t('views.none'), disabled: true }] : []),
    ...v.views.map((x) => ({
      key: `v:${x.name}`,
      label: (
        <span className="fw-view-name" data-view={x.name}>
          <Text value={x.name} />
          {isDef(x) && <span className="fw-note"> {t('views.default.mark')}</span>}
        </span>
      ),
      children: [
        { key: `open:${x.name}`, label: t('views.open'), onClick: () => openView(x, 'replace') },
        { key: `add:${x.name}`, label: t('views.open.add'), onClick: () => openView(x, 'add') },
        {
          key: `def:${x.name}`,
          label: t('views.default'),
          icon: isDef(x) ? <CheckOutlined /> : undefined,
          onClick: (): void => void setDefaultView(isDef(x) ? LAST : x.name).catch((e: unknown) => void message.error(msgOf(e))),
        },
        { key: `ren:${x.name}`, label: t('views.rename'), onClick: () => (setErr(''), setRenaming({ from: x.name, to: x.name })) },
        { key: `del:${x.name}`, label: t('views.delete'), danger: true, onClick: () => setDeleting(x.name) },
      ],
    })),
    { type: 'divider' },
    {
      key: 'def-last',
      label: t('views.default.last'),
      icon: v.def === LAST ? <CheckOutlined /> : undefined,
      onClick: (): void => void setDefaultView(LAST).catch((e: unknown) => void message.error(msgOf(e))),
    },
  ];

  const doSave = async () => {
    if (saving === null) return;
    const p = nameProblem(saving);
    if (p) return setErr(t(PROBLEM[p], { n: NAME_MAX }));
    setBusy(true);
    try {
      const r = await saveView(saving);
      if (r.ok) {
        message.success(t(r.replaced ? 'views.saved.updated' : 'views.saved', { name: saving.trim() }));
        setSaving(null);
      } else if (r.why === 'name') setErr(t(PROBLEM[r.problem], { n: NAME_MAX }));
      else if (r.why === 'too-big') setErr(t('views.too-big', { size: r.size, max: VIEW_MAX, biggest: r.biggest }));
      else setErr(t('views.full'));
    } catch (e) {
      setErr(msgOf(e));
    } finally {
      setBusy(false);
    }
  };
  const doRename = async () => {
    if (!renaming) return;
    setBusy(true);
    try {
      const r = await renameViewNamed(renaming.from, renaming.to);
      if (r.ok) setRenaming(null);
      else setErr(r.why === 'name' ? t(PROBLEM[r.problem], { n: NAME_MAX }) : r.why === 'taken' ? t('views.taken') : t('views.missing'));
    } catch (e) {
      setErr(msgOf(e));
    } finally {
      setBusy(false);
    }
  };
  const doDelete = async () => {
    if (!deleting) return;
    setBusy(true);
    try {
      await deleteView(deleting);
      setDeleting(null);
    } catch (e) {
      message.error(msgOf(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Dropdown trigger={['click']} menu={{ items }} onOpenChange={(o) => o && void loadViews()} overlayClassName="fw-views-menu">
        <Button size="small" icon={<LayoutOutlined />} data-testid="views-button" aria-label={t('views.label')}>
          <span className="fw-hide-narrow">{v.current ? <Text value={v.current} /> : t('views.label')}</span>
        </Button>
      </Dropdown>
      {v.missing && (
        <span className="fw-chip fw-chip-warn" role="status" data-testid="view-missing" title={t('views.default.gone', { name: v.missing })}>
          {t('views.default.gone.short')}
        </span>
      )}
      {v.error && (
        <span className="fw-chip fw-chip-warn" role="status" title={v.error}>
          {t('views.failed')}
        </span>
      )}
      {saving !== null && (
        <Modal open title={t('views.save.title')} onCancel={() => setSaving(null)} onOk={() => void doSave()} okText={t('views.save.ok')} okButtonProps={{ loading: busy, ...({ 'data-testid': 'view-save-ok' } as object) }} data-testid="view-save">
          <p className="fw-note">{t('views.save.help')}</p>
          <Input autoFocus value={saving} onChange={(e) => setSaving(e.target.value)} onPressEnter={() => void doSave()} aria-label={t('views.name')} placeholder={t('views.name')} data-testid="view-name" />
          {err && <Alert type="error" showIcon title={err} data-testid="view-error" />}
        </Modal>
      )}
      {renaming && (
        <Modal open title={t('views.rename.title', { name: renaming.from })} onCancel={() => setRenaming(null)} onOk={() => void doRename()} okButtonProps={{ loading: busy, ...({ 'data-testid': 'view-rename-ok' } as object) }} data-testid="view-rename">
          <Input autoFocus value={renaming.to} onChange={(e) => setRenaming({ ...renaming, to: e.target.value })} onPressEnter={() => void doRename()} aria-label={t('views.name')} data-testid="view-rename-name" />
          {err && <Alert type="error" showIcon title={err} data-testid="view-error" />}
        </Modal>
      )}
      {deleting && (
        <Modal open title={t('views.delete.title', { name: deleting })} onCancel={() => setDeleting(null)} onOk={() => void doDelete()} okButtonProps={{ danger: true, loading: busy, ...({ 'data-testid': 'view-delete-ok' } as object) }} data-testid="view-delete">
          <p>{t('views.delete.help')}</p>
        </Modal>
      )}
    </>
  );
}

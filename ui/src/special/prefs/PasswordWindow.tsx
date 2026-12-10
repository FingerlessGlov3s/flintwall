import { useEffect, useState, type FormEvent } from 'react';
import { Alert, Button, Input } from 'antd';
import { ApiError, get, post } from '../../api/client';
import { refresh, useSession } from '../../api/session';
import { t } from '../../i18n';
import type { KindProps } from '../../wm/kinds';
import { rulesText, type PasswordRules } from './model';

// Change my password (the user menu): the current password, the new one twice and the box's rules for it, sent through
// the user's own set-password action, which every user may run on their own row with no right to edit users. What the
// core does after a change is its own: the user's other web sessions end, this one stays.

export function PasswordWindow({ winId }: KindProps) {
  void winId;
  const s = useSession();
  const user = s.self?.user ?? '';
  const [cur, setCur] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [code, setCode] = useState('');
  const [err, setErr] = useState('');
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const [rules, setRules] = useState<PasswordRules | null>(null);
  useEffect(() => {
    // The rules are the box's own, from its user settings; a user who may not read them is told the box checks and answers.
    get<Record<string, unknown>>('/rest/system/user/settings', { background: true })
      .then((r) => setRules({ len: Number(r['minimum-password-length'] ?? 12), cats: Number(r['minimum-categories'] ?? 0), name: r['reject-username-in-password'] !== false }))
      .catch(() => setRules(null));
  }, []);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setDone(false);
    if (next !== again) return setErr(t('pw.mismatch'));
    if (next === cur) return setErr(t('pw.same'));
    setErr('');
    setBusy(true);
    try {
      const body: Record<string, string> = { password: next, 'current-password': cur };
      if (code) body['current-code'] = code;
      await post(`/rest/system/user/${encodeURIComponent(user)}/action/set-password`, body);
      await refresh();
      setCur('');
      setNext('');
      setAgain('');
      setCode('');
      setDone(true);
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : t('pw.failed'));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="fw-pane fw-prefs" data-testid="password-window">
      <p className="fw-note">{t('pw.about')}</p>
      <p className="fw-note" data-testid="pw-rules">
        {rules ? rulesText(rules) : t('pw.rules.unknown')}
      </p>
      {err && <Alert type="error" showIcon title={err} role="alert" data-testid="pw-error" />}
      {done && <Alert type="success" showIcon title={t('pw.done')} role="status" data-testid="pw-done" />}
      <form className="fw-form fw-pw-form" onSubmit={submit}>
        <input type="text" name="username" autoComplete="username" value={user} readOnly hidden />
        <label htmlFor={`pw-cur-${winId}`}>{t('pw.current')}</label>
        <Input.Password id={`pw-cur-${winId}`} autoComplete="current-password" maxLength={256} value={cur} onChange={(e) => setCur(e.target.value)} data-testid="pw-current" />
        <label htmlFor={`pw-new-${winId}`}>{t('pw.new')}</label>
        <Input.Password id={`pw-new-${winId}`} autoComplete="new-password" maxLength={256} value={next} onChange={(e) => setNext(e.target.value)} data-testid="pw-new" />
        <label htmlFor={`pw-again-${winId}`}>{t('pw.again')}</label>
        <Input.Password id={`pw-again-${winId}`} autoComplete="new-password" maxLength={256} value={again} onChange={(e) => setAgain(e.target.value)} data-testid="pw-again" />
        <label htmlFor={`pw-code-${winId}`}>{t('pw.code')}</label>
        <Input id={`pw-code-${winId}`} autoComplete="one-time-code" inputMode="numeric" maxLength={16} value={code} onChange={(e) => setCode(e.target.value)} data-testid="pw-code" />
        <Button type="primary" htmlType="submit" loading={busy} disabled={!cur || !next || !again} data-testid="pw-submit">
          {t('pw.submit')}
        </Button>
      </form>
    </div>
  );
}

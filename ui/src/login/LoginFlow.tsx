import { useState, type FormEvent, type ReactNode } from 'react';
import { Alert, Button, Input } from 'antd';
import { enrolConfirm, enrolStart, login, logout, setPassword, useSession, verifyCode, type LoginResult } from '../api/session';
import { ApiError } from '../api/client';
import { t, type Key } from '../i18n';
import { Text } from '../text/Text';
import { ClockWarning } from '../shell/ClockWarning';
import { Mark } from './Mark';
import { useBoxTitle } from './title';

// Login, the second factor, enrolment and the forced password change: each a step the core says is owed
// (GET /rest/session), so a reload lands on the same step.

function Frame({ title, children }: { title: string; children: ReactNode }) {
  const s = useSession();
  useBoxTitle(s.info?.box);
  return (
    <main className="fw-login" data-testid="login-page">
      <div className="fw-login-card">
        <Mark />
        <h1 className="fw-login-box">
          <Text value={s.info?.box || 'Flintwall'} />
        </h1>
        <h2 className="fw-login-title">{title}</h2>
        <ClockWarning />
        {children}
      </div>
    </main>
  );
}

const loginMessages: Record<Exclude<LoginResult, 'ok'>, Key> = {
  failed: 'login.failed',
  rate: 'login.rate',
  busy: 'login.busy',
  full: 'login.full',
  'core-down': 'login.core-down',
};

function Credentials() {
  const s = useSession();
  const [name, setName] = useState('');
  const [password, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Key | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    const r = await login(name.trim(), password);
    setBusy(false);
    if (r !== 'ok') {
      setMsg(loginMessages[r]);
      setPw('');
    }
  };
  const note = s.note ? (`login.note.${s.note}` as Key) : null;
  return (
    <Frame title={t('login.title')}>
      {s.info?.banner && (
        <div className="fw-login-banner" data-testid="login-banner">
          <Text value={s.info.banner} />
        </div>
      )}
      {note && !msg && <Alert type="info" showIcon title={t(note)} data-testid="login-note" />}
      {msg && <Alert type="error" showIcon title={t(msg)} role="alert" data-testid="login-error" />}
      <form className="fw-form" onSubmit={submit}>
        <label htmlFor="fw-name">{t('login.name')}</label>
        <Input size="large" id="fw-name" name="username" autoComplete="username" autoCapitalize="none" autoCorrect="off" spellCheck={false} autoFocus maxLength={64} value={name} onChange={(e) => setName(e.target.value)} data-testid="login-name" />
        <label htmlFor="fw-password">{t('login.password')}</label>
        <Input.Password size="large" id="fw-password" name="password" autoComplete="current-password" maxLength={1024} value={password} onChange={(e) => setPw(e.target.value)} data-testid="login-password" />
        <Button type="primary" htmlType="submit" size="large" block loading={busy} disabled={!name || !password} data-testid="login-submit">
          {t('login.submit')}
        </Button>
      </form>
    </Frame>
  );
}

function LogoutLink() {
  return (
    <Button type="link" onClick={() => void logout()} data-testid="login-logout">
      {t('login.cancel')}
    </Button>
  );
}

function SecondFactor() {
  const s = useSession();
  const [code, setCode] = useState('');
  const [bad, setBad] = useState(false);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    const ok = await verifyCode(code.trim());
    setBusy(false);
    if (!ok) {
      setBad(true);
      setCode('');
    }
  };
  return (
    <Frame title={t('second.title')}>
      <p className="fw-note">{t('second.help', { user: s.self?.user ?? '' })}</p>
      {bad && <Alert type="error" showIcon title={t('second.bad')} role="alert" data-testid="second-error" />}
      <form className="fw-form" onSubmit={submit}>
        <label htmlFor="fw-code">{t('second.code')}</label>
        <Input size="large" id="fw-code" name="code" autoComplete="one-time-code" inputMode="numeric" spellCheck={false} autoFocus maxLength={32} value={code} onChange={(e) => setCode(e.target.value)} data-testid="second-code" />
        <Button type="primary" htmlType="submit" size="large" block loading={busy} disabled={!code} data-testid="second-submit">
          {t('second.submit')}
        </Button>
      </form>
      <LogoutLink />
    </Frame>
  );
}

function Enrol() {
  const s = useSession();
  const [pw, setPw] = useState('');
  const [secret, setSecret] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [err, setErr] = useState('');
  const start = async (e: FormEvent) => {
    e.preventDefault();
    setErr('');
    try {
      setSecret(await enrolStart(pw));
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : t('enrol.failed'));
    }
  };
  const confirm = async (e: FormEvent) => {
    e.preventDefault();
    setErr('');
    try {
      setCodes(await enrolConfirm(code.trim()));
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : t('enrol.failed'));
    }
  };
  if (codes) {
    return (
      <Frame title={t('enrol.codes.title')}>
        <p className="fw-note">{t('enrol.codes.help')}</p>
        <ul className="fw-codes" data-testid="recovery-codes">
          {codes.map((c) => (
            <li key={c}>
              <Text value={c} mono />
            </li>
          ))}
        </ul>
        <Button type="primary" size="large" block onClick={() => location.reload()}>
          {t('enrol.codes.continue')}
        </Button>
      </Frame>
    );
  }
  return (
    <Frame title={t('enrol.title')}>
      <p className="fw-note">{t('enrol.help', { user: s.self?.user ?? '' })}</p>
      {err && <Alert type="error" showIcon title={err} role="alert" />}
      {!secret ? (
        <form className="fw-form" onSubmit={start}>
          <label htmlFor="fw-enrol-pw">{t('enrol.password')}</label>
          <Input.Password size="large" id="fw-enrol-pw" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} />
          <Button type="primary" htmlType="submit" size="large" block>
            {t('enrol.start')}
          </Button>
        </form>
      ) : (
        <form className="fw-form" onSubmit={confirm}>
          <p className="fw-note">{t('enrol.add')}</p>
          <dl className="fw-dl">
            <dt>{t('enrol.secret')}</dt>
            <dd>
              <Text value={secret.secret} mono />
            </dd>
            <dt>{t('enrol.uri')}</dt>
            <dd>
              <Text value={secret.uri} mono />
            </dd>
          </dl>
          <label htmlFor="fw-enrol-code">{t('second.code')}</label>
          <Input size="large" id="fw-enrol-code" autoComplete="one-time-code" inputMode="numeric" maxLength={16} value={code} onChange={(e) => setCode(e.target.value)} />
          <Button type="primary" htmlType="submit" size="large" block disabled={!code}>
            {t('enrol.confirm')}
          </Button>
        </form>
      )}
      <LogoutLink />
    </Frame>
  );
}

function MustChange() {
  const s = useSession();
  const [cur, setCur] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (next !== again) return setErr(t('change.mismatch'));
    setErr('');
    setBusy(true);
    try {
      await setPassword(cur, next);
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : t('change.failed'));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Frame title={t('change.title')}>
      <p className="fw-note">{t('change.help', { user: s.self?.user ?? '' })}</p>
      {err && <Alert type="error" showIcon title={err} role="alert" data-testid="change-error" />}
      <form className="fw-form" onSubmit={submit}>
        <input type="text" name="username" autoComplete="username" value={s.self?.user ?? ''} readOnly hidden />
        <label htmlFor="fw-cur">{t('change.current')}</label>
        <Input.Password size="large" id="fw-cur" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} data-testid="change-current" />
        <label htmlFor="fw-new">{t('change.new')}</label>
        <Input.Password size="large" id="fw-new" autoComplete="new-password" maxLength={256} value={next} onChange={(e) => setNext(e.target.value)} data-testid="change-new" />
        <label htmlFor="fw-again">{t('change.again')}</label>
        <Input.Password size="large" id="fw-again" autoComplete="new-password" maxLength={256} value={again} onChange={(e) => setAgain(e.target.value)} data-testid="change-again" />
        <Button type="primary" htmlType="submit" size="large" block loading={busy} disabled={!cur || !next || !again} data-testid="change-submit">
          {t('change.submit')}
        </Button>
      </form>
      <LogoutLink />
    </Frame>
  );
}

export function LoginFlow() {
  const s = useSession();
  switch (s.phase) {
    case 'second-factor':
      return <SecondFactor />;
    case 'enrol':
      return <Enrol />;
    case 'must-change':
      return <MustChange />;
    default:
      return <Credentials />;
  }
}

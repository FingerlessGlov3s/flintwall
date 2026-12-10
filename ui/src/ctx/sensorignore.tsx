import { useState } from 'react';
import { Alert, Button, Input, Space } from 'antd';
import { ApiError, get, patch, post, rowPath } from '../api/client';
import { candidateStore, ensureCandidate, refreshPending, schemaStore } from '../api/stores';
import { cliForSave } from '../schema/cli';
import { CopyCLI } from '../windows/CopyCLI';
import { t } from '../i18n';
import { Text } from '../text/Text';
import { dataChanged } from '../windows/bus';
import { registerCtx, type CtxItem } from './registry';
import { wm } from '../wm/store';

// "Ignore this sensor..." from a sensor's row in the sensors list and from an alarm about a sensor (A-4682): the
// sensor is set to be ignored in this session's candidate, with the reason, for review and commit like any change.
// An ignored sensor raises no alarm, and the alarms it had clear at the next reading; it stays listed as ignored.

const SENSOR_PATH = '/system/health/sensor';
const READING_PATH = '/system/health/sensor-reading';
const ALARM_KINDS = /^(fan-stopped|sensor-alarm|temperature|health-sensor-unreadable|health-sensor-ambiguous):(.+)$/;

/** The sensor an alarm is about, from the alarm's id, or null for any other alarm. */
export function sensorOfAlarm(id: string): string | null {
  const m = ALARM_KINDS.exec(id);
  return m ? m[2] : null;
}

/** Ignore this sensor: a small window of its own, asking for the reason, never a dialog (A-4854). */
export function ignoreSensor(id: string) {
  wm.open({ kind: 'ignore-sensor', path: SENSOR_PATH, arg: id });
}

export function registerSensorCtx() {
  registerCtx('row', (r): CtxItem[] => {
    const has = schemaStore.get().byPath.has(SENSOR_PATH);
    if (!has) return [];
    let sensor: string | null = null;
    if (r.path === READING_PATH && r.row.ignored !== true) sensor = typeof r.row.sensor === 'string' ? r.row.sensor : r.sel;
    else if (r.path === '/system/health') sensor = sensorOfAlarm(String(r.row.id ?? r.sel));
    return sensor ? [{ key: `ignore-sensor:${sensor}`, label: t('sensor.ignore'), onClick: () => ignoreSensor(sensor!) }] : [];
  });
}

/** The Ignore this sensor window: its sensor is the window's argument. */
export function SensorIgnoreWindow({ winId, arg }: { winId: number; arg?: string }) {
  return arg ? <IgnoreSensor key={arg} sensor={arg} close={() => wm.close(winId)} /> : null;
}

function IgnoreSensor({ sensor, close }: { sensor: string; close: () => void }) {
  const [reason, setReason] = useState(t('sensor.ignore.default'));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const o = schemaStore.get().byPath.get(SENSOR_PATH);
  const fields = { ignore: true, ...(reason.trim() ? { comment: reason.trim() } : {}) };
  const run = async () => {
    setBusy(true);
    setErr('');
    try {
      const cid = await ensureCandidate();
      // A row for this sensor (its limits, say) keeps them and is changed; otherwise there is a new one.
      const list = await get<{ rows?: { id?: string; sensor?: string }[] }>(`/rest${SENSOR_PATH}`, { candidate: cid });
      const have = (list.rows ?? []).find((r) => r.sensor === sensor && r.id);
      if (have) await patch(rowPath(SENSOR_PATH, have.id!), fields, { candidate: cid });
      else await post(`/rest${SENSOR_PATH}`, { sensor, ...fields }, { candidate: cid });
      dataChanged(SENSOR_PATH);
      void refreshPending();
      close();
    } catch (e) {
      setErr(e instanceof ApiError ? e.problems.map((p) => p.message).filter(Boolean).join('; ') || e.message : e instanceof Error ? e.message : String(e));
      if (e instanceof ApiError && e.status === 404 && candidateStore.get().id) void refreshPending();
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="fw-pane fw-ctx-form" data-testid="sensor-ignore">
      <p>
        <Text value={sensor} mono />
      </p>
      <p>{t('sensor.ignore.help')}</p>
      <label>
        {t('sensor.ignore.reason')}
        <Input size="small" value={reason} maxLength={1024} onChange={(e) => setReason(e.target.value)} data-testid="sensor-ignore-reason" />
      </label>
      {err && <Alert type="error" showIcon title={err} data-testid="sensor-ignore-error" />}
      <Space wrap className="fw-ctx-buttons">
        <Button size="small" type="primary" loading={busy} onClick={() => void run()} data-testid="sensor-ignore-ok">
          {t('sensor.ignore.ok')}
        </Button>
        <Button size="small" onClick={close}>
          {t('common.cancel')}
        </Button>
        {o && <CopyCLI lines={() => cliForSave(o, sensor, { sensor, ...fields }, true)} />}
      </Space>
    </div>
  );
}

import { beforeEach, describe, expect, it } from 'vitest';
import { schemaStore } from '../api/stores';
import { itemsFor, resetCtx } from './registry';
import { registerSensorCtx, sensorOfAlarm } from './sensorignore';
import type { ObjectMeta } from '../schema/types';

const fan = 'it8786/it8786.2608/fan1';
const withSensorList = (on: boolean) => schemaStore.set({ byPath: new Map(on ? [['/system/health/sensor', { path: '/system/health/sensor' } as ObjectMeta]] : []) });

describe('Ignore this sensor (A-4682)', () => {
  beforeEach(() => {
    resetCtx();
    registerSensorCtx();
    withSensorList(true);
  });

  it('reads the sensor out of the alarms that are about one, and of no other', () => {
    expect(sensorOfAlarm(`fan-stopped:${fan}`)).toBe(fan);
    expect(sensorOfAlarm('sensor-alarm:thermal/acpitz')).toBe('thermal/acpitz');
    expect(sensorOfAlarm(`temperature:${fan}`)).toBe(fan);
    expect(sensorOfAlarm(`health-sensor-unreadable:${fan}`)).toBe(fan);
    expect(sensorOfAlarm('disk-full:/')).toBeNull();
    expect(sensorOfAlarm('fan-stopped')).toBeNull();
  });

  it('is offered on a sensor row, on an alarm about a sensor, and on no other row', () => {
    const keys = (path: string, row: Record<string, unknown>, sel = '') => itemsFor([{ type: 'row', path, sel, row }]).map((i) => i.key);
    expect(keys('/system/health/sensor-reading', { sensor: fan, ignored: false })).toEqual([`ignore-sensor:${fan}`]);
    expect(keys('/system/health', { id: `fan-stopped:${fan}` })).toEqual([`ignore-sensor:${fan}`]);
    // The controls: one already ignored, another alarm, another list, and a box that has no list of sensors' settings.
    expect(keys('/system/health/sensor-reading', { sensor: fan, ignored: true })).toEqual([]);
    expect(keys('/system/health', { id: 'disk-full:/' })).toEqual([]);
    expect(keys('/interface/ethernet', { sensor: fan })).toEqual([]);
    withSensorList(false);
    expect(keys('/system/health/sensor-reading', { sensor: fan, ignored: false })).toEqual([]);
  });
});

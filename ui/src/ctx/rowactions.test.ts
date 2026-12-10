import { beforeEach, describe, expect, it } from 'vitest';
import { schemaStore } from '../api/stores';
import { resetCtx } from './registry';
import { registerRowActionCtx } from './rowactions';
import { appliesTo, rowActionsFor } from '../windows/rowactions';
import type { ObjectMeta } from '../schema/types';

const health = { path: '/system/health', actions: [{ name: 'acknowledge' }, { name: 'unacknowledge' }, { name: 'support-bundle' }] } as unknown as ObjectMeta;
const W = { '/system/health': 'write' };
const R = { '/system/health': 'read' };

describe('T-UI-42: Acknowledge and Unacknowledge on the health list (A-5460)', () => {
  beforeEach(() => {
    resetCtx();
    registerRowActionCtx();
    schemaStore.set({ byPath: new Map([['/system/health', health]]) });
  });

  it('offers the one that applies to the row: Acknowledge for a live alarm, Unacknowledge for an acknowledged one', () => {
    const [ack, unack] = rowActionsFor(health, W);
    expect(ack.applies({ id: 'a:1', acknowledged: false })).toBe(true);
    expect(ack.applies({ id: 'a:1', acknowledged: true })).toBe(false);
    expect(unack.applies({ id: 'a:1', acknowledged: true })).toBe(true);
    expect(unack.applies({ id: 'a:1', acknowledged: false })).toBe(false);
  });

  it('control: the schema without the action, and a user who may only read, get neither', () => {
    expect(rowActionsFor(health, R)).toEqual([]);
    expect(rowActionsFor(health, undefined)).toEqual([]);
    expect(rowActionsFor({ path: '/system/health', actions: [{ name: 'support-bundle' }] } as unknown as ObjectMeta, W)).toEqual([]);
    expect(rowActionsFor({ path: '/interface/ethernet', actions: health.actions } as unknown as ObjectMeta, { '/interface/ethernet': 'write' })).toEqual([]);
  });

  it('acts on every selected row it applies to, and the selector is the row\'s own id', () => {
    const [ack] = rowActionsFor(health, W);
    const rows = [{ id: 'a:1' }, { id: 'a:2', acknowledged: true }, { id: 'a:3', acknowledged: false }];
    expect(appliesTo(ack, rows).map((r) => r.id)).toEqual(['a:1', 'a:3']);
    expect(ack.arg).toBe('id');
  });
});

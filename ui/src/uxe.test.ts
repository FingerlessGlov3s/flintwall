import { describe, expect, it, vi } from 'vitest';
import { decodeColumns, encodeColumns } from './schema/columns';
import { flagsOf } from './windows/ListWindow';
import { looksDefault } from './special/rules/locate';
import { pairKey } from './special/rules/rules';

// Expected values come from the spec's row flags and the ui-state's entry form.

describe('row flags: what a mark says', () => {
  const row = (extra: Record<string, unknown> = {}) => ({ row: { id: 'eth1', ...extra }, pending: '' as const });
  it('a running link shows R, from the status the core gives', () => {
    expect(flagsOf(row(), { running: true }).letters).toBe('R');
    expect(flagsOf(row(), { running: true }).words).toEqual(['running']);
  });
  it('control: a link that is down shows no R', () => {
    expect(flagsOf(row(), { running: false }).letters).toBe('');
  });
  it('a disabled row shows D, and D with R for a disabled row that still runs', () => {
    expect(flagsOf(row({ disabled: true })).letters).toBe('D');
    expect(flagsOf(row({ disabled: true }), { running: true }).letters).toBe('DR');
  });
  it('a row with none shows none', () => {
    expect(flagsOf(row({ disabled: false })).letters).toBe('');
    expect(flagsOf(row(), {}).words).toEqual([]);
  });
});

describe('the flags column choice is kept in the columns entry', () => {
  const known = new Set(['name', 'comment']);
  it('round trips shown, hidden and unset', () => {
    for (const flags of [true, false, undefined]) {
      const s = { cols: ['name', 'comment'], widths: {}, flags };
      const e = encodeColumns('/interface/ethernet', s);
      expect(decodeColumns(e, '/interface/ethernet', known)?.flags).toBe(flags);
    }
  });
  it('writes +flags and -flags, and nothing when the choice is unset', () => {
    expect(encodeColumns('/p', { cols: ['name'], widths: {}, flags: false })).toBe('/p=name,-flags');
    expect(encodeColumns('/p', { cols: ['name'], widths: {}, flags: true })).toBe('/p=name,+flags');
    expect(encodeColumns('/p', { cols: ['name'], widths: {} })).toBe('/p=name');
  });
  it('control: the flags item is not taken for a column', () => {
    expect(decodeColumns('/p=name,-flags,comment', '/p', known)?.cols).toEqual(['name', 'comment']);
  });
});

vi.mock('./special/rules/data', () => ({
  loadRules: async () => [
    { id: 'r1', name: 'allow-web' },
    { id: 'r2', name: 'default-ssh' },
  ],
}));

describe('finding the rule a record names', async () => {
  const { findRule } = await import('./special/rules/locate');
  it('a rule by its name, or by its id', async () => {
    expect(await findRule('allow-web')).toEqual({ kind: 'rule', id: 'r1', name: 'allow-web' });
    expect(await findRule('r1')).toMatchObject({ kind: 'rule', id: 'r1' });
  });
  it('a rule of the user named default... is that rule, not the default action', async () => {
    expect(await findRule('default-ssh')).toMatchObject({ kind: 'rule', id: 'r2' });
  });
  it('the default actions and the built-in rows are told apart from a rule that has gone', async () => {
    expect(await findRule('default-drop')).toEqual({ kind: 'default' });
    expect(await findRule('established')).toEqual({ kind: 'implicit' });
    expect(await findRule('deleted-since')).toEqual({ kind: 'gone' });
    expect(await findRule('')).toEqual({ kind: 'gone' });
  });
  it('words', () => {
    expect(looksDefault('default-accept')).toBe(true);
    expect(looksDefault('allow-web')).toBe(false);
    expect(pairKey('LAN', 'WAN')).toBe('LAN>WAN');
  });
});

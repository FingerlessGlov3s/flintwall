import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ADDRESS_CHARS, CELL_PAD, defaultWidth, MAC_CHARS, MONO_PX, statusId, type ColumnDef } from './schema/columns';
import type { TypeMeta } from './schema/types';
import { flagsOf } from './windows/ListWindow';

// A-5441: a route's check flags, the widths of the fixed-length columns, the severity chip's one size, the fill rule.

const col = (name: string, type: TypeMeta, status = false): ColumnDef => ({ id: status ? statusId(name) : name, name, status, type });
const row = () => ({ row: { id: '0' } }) as unknown as Parameters<typeof flagsOf>[0];
const css = (f: string) => readFileSync(join(import.meta.dirname, 'styles', f), 'utf8');

describe('a route check as a flag', () => {
  it('is C while the check is up and F while it is down, with the words', () => {
    expect(flagsOf(row(), { 'check-state': 'up' })).toMatchObject({ letters: 'C', words: [expect.stringContaining('check passing')] });
    expect(flagsOf(row(), { 'check-state': 'down' })).toMatchObject({ letters: 'F', words: [expect.stringContaining('check failing')] });
  });
  it('sits with the other marks: an active route with a failing check shows R and F', () => {
    expect(flagsOf(row(), { active: true, 'check-state': 'down' }).letters).toBe('RF');
  });
  it('control: no check, or one that has not answered, and a status with none, show no check flag', () => {
    for (const s of [{ 'check-state': 'none' }, { 'check-state': 'unknown' }, {}, undefined]) expect(flagsOf(row(), s).letters).toBe('');
  });
});

describe('fixed-length columns fit by default', () => {
  const px = (chars: number, d: 'compact' | 'comfortable') => Math.ceil(chars * MONO_PX[d] + CELL_PAD[d]);
  for (const d of ['compact', 'comfortable'] as const) {
    it(`a MAC (17 characters) and an IPv6 address (39) fit at ${d}`, () => {
      expect(MAC_CHARS).toBe(17);
      expect(defaultWidth(col('mac-address', { kind: 'mac' }), d)).toBeGreaterThanOrEqual(px(17, d));
      expect(defaultWidth(col('address', { kind: 'ip' }), d)).toBeGreaterThanOrEqual(px(39, d));
      // An IPv6 prefix with its length is 43, an address with a port 47.
      expect(defaultWidth(col('dst', { kind: 'prefix' }), d)).toBeGreaterThanOrEqual(px(43, d));
      expect(defaultWidth(col('endpoint', { kind: 'endpoint' }), d)).toBeGreaterThanOrEqual(px(ADDRESS_CHARS, d));
      expect(defaultWidth(col('allowed', { kind: 'list', elem: { kind: 'prefix' } }), d)).toBeGreaterThanOrEqual(px(43, d));
    });
  }
  it('control: the default for a plain short string is too narrow for a MAC, which is what the mac column was', () => {
    expect(defaultWidth(col('note', { kind: 'string', 'max-len': 32 }), 'compact')).toBeLessThan(px(17, 'compact') + 20);
    expect(defaultWidth(col('mac-address', { kind: 'mac' }), 'compact')).toBeGreaterThan(defaultWidth(col('note', { kind: 'string', 'max-len': 32 }), 'compact') - 20);
  });
});

describe('the styles', () => {
  it('give every severity chip one fixed width and height that the line cannot shrink', () => {
    const rule = css('ux-h3.css').match(/\.fw-sev \{([^}]*)\}/)?.[1] ?? '';
    expect(rule).toMatch(/\bwidth: 6em/);
    expect(rule).toMatch(/\bheight: 1\.7em/);
    expect(rule).toMatch(/flex: none/);
    // Control: no severity sets a size of its own.
    expect(css('ux-h3.css')).not.toMatch(/\.fw-sev-(info|warning|error|critical)[^{]*\{[^}]*(width|padding)/);
  });
  it('fill a tab with a sized list, whatever tab hosts it', () => {
    const u7 = css('ux-u7.css');
    expect(u7).toMatch(/\.fw-fill \{[^}]*flex: 1 1 0/);
    expect(u7).toMatch(/:has\(:is\(\.ant-tabs-tabpane-active, \.ant-tabs-content-active\) \.fw-fill\)[^{]*\{[^}]*overflow: hidden/);
    expect(readFileSync(join(import.meta.dirname, 'windows', 'peers.tsx'), 'utf8')).toContain('fw-peers fw-fill');
  });
});

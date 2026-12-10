import { describe, expect, it } from 'vitest';
import { changes, credential, trimmedCredentials } from './form';
import type { FieldMeta, ObjectMeta } from './types';

const secret = (name: string, extra: Partial<FieldMeta> = {}): FieldMeta => ({ name, type: { kind: 'secret', values: ['auto'] }, impact: 'live', help: 'h', secret: true, ...extra });
const obj = (...fields: FieldMeta[]): ObjectMeta => ({ path: '/x', title: 'X', kind: 'singleton', fields }) as unknown as ObjectMeta;

// A pasted licence key or token carries the space or newline around it (A-4582): the form trims a credential before it
// saves and says so; a password, which a space can be part of, is kept as typed (the control).
describe('credential fields are trimmed on save, passwords are not', () => {
  const o = obj(secret('license-key'), secret('password', { password: true }), { name: 'comment', type: { kind: 'string' }, impact: 'live', help: 'h' });
  it('trims a licence key of spaces and a newline, either end', () => {
    expect(changes(o, {}, { 'license-key': '  abc123\n' }, true)).toEqual({ 'license-key': 'abc123' });
    expect(changes(o, {}, { 'license-key': '\tabc123 \r\n' }, true)).toEqual({ 'license-key': 'abc123' });
    expect(trimmedCredentials(o, { 'license-key': '  abc123\n' })).toEqual(['license-key']);
  });
  it('keeps a password with a trailing space as typed (control)', () => {
    expect(changes(o, {}, { password: 'pass word ' }, true)).toEqual({ password: 'pass word ' });
    expect(trimmedCredentials(o, { password: 'pass word ' })).toEqual([]);
  });
  it('says nothing when there was nothing to trim, and keeps the inside as it is', () => {
    expect(trimmedCredentials(o, { 'license-key': 'abc 123' })).toEqual([]);
    expect(changes(o, {}, { 'license-key': 'abc 123' }, true)).toEqual({ 'license-key': 'abc 123' });
  });
  it('sends nothing for a box of only spaces, and leaves a plain text field alone', () => {
    expect(changes(o, {}, { 'license-key': '   ' }, true)).toEqual({});
    expect(changes(o, {}, { comment: ' kept ' }, true)).toEqual({ comment: ' kept ' });
  });
  it('a word the type takes is sent as it is', () => {
    expect(credential(secret('k'), 'auto')).toBe('auto');
  });
});

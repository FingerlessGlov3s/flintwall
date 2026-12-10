import { describe, expect, it } from 'vitest';
import { addValues, chipsOf, removeAt, separatorFor, splitTyped } from './windows/TagInput';
import { controlFor } from './schema/form';
import { actionWord, headline, headlineRest } from './fw/details';
import { fromLog } from './fw/model';
import { semClass } from './windows/ListWindow';

// The pure parts (A-4480 to A-4489): the chips control's typing, pasting and removing, the event
// header's one statement of the action, and the colour of a value by what it means. Each has its control.

const ipList = controlFor({ kind: 'list', elem: { kind: 'ip' } });
const textList = controlFor({ kind: 'list', elem: { kind: 'string' } });
const wordOrList = controlFor({ kind: 'or', values: ['any'], elem: { kind: 'list', elem: { kind: 'addr-match' } } });
const portList = controlFor({ kind: 'list', elem: { kind: 'int' } });

describe('the chips control (A-4486)', () => {
  it('splits addresses on lines, commas and spaces, both families', () => {
    expect(splitTyped('192.0.2.1, 2001:db8::1 198.51.100.7', separatorFor('ip'))).toEqual({ done: ['192.0.2.1', '2001:db8::1'], rest: '198.51.100.7' });
    expect(splitTyped('192.0.2.1\n2001:db8::1\n', separatorFor('ip'))).toEqual({ done: ['192.0.2.1', '2001:db8::1'], rest: '' });
  });
  it('keeps commas and spaces in a free-text value: only a line break separates (the control)', () => {
    expect(splitTyped('a, b c', separatorFor('string'))).toEqual({ done: [], rest: 'a, b c' });
    expect(splitTyped('a, b\nc d\n', separatorFor('string'))).toEqual({ done: ['a, b', 'c d'], rest: '' });
  });
  it('adds values as typed, numbers as numbers, never fixing one', () => {
    expect(addValues(ipList, ['192.0.2.1'], ['2001:db8::1'])).toEqual(['192.0.2.1', '2001:db8::1']);
    expect(addValues(portList, null, ['53', '443'])).toEqual([53, 443]);
    // A value its type refuses is sent as typed, for the core to say why.
    expect(addValues(portList, null, ['dns'])).toEqual(['dns']);
    expect(addValues(textList, undefined, ['  spaced  '])).toEqual(['spaced']);
  });
  it('makes a word of a word-or-list the whole value, and a value after it a list again', () => {
    expect(addValues(wordOrList, ['192.0.2.0/24'], ['any'])).toBe('any');
    expect(addValues(wordOrList, 'any', ['2001:db8::/32'])).toEqual(['2001:db8::/32']);
    expect(chipsOf(wordOrList, 'any')).toEqual([{ text: 'any', word: true }]);
    expect(chipsOf(wordOrList, ['192.0.2.0/24', '2001:db8::/32']).map((c) => c.text)).toEqual(['192.0.2.0/24', '2001:db8::/32']);
  });
  it('takes one chip away, and an empty list unsets the field', () => {
    expect(removeAt(['192.0.2.1', '2001:db8::1'], 0)).toEqual(['2001:db8::1']);
    expect(removeAt(['192.0.2.1'], 0)).toBeNull();
    expect(removeAt('any', 0)).toBeNull();
    expect(chipsOf(ipList, null)).toEqual([]);
  });
});

describe("event details' header (A-4482)", () => {
  const raw = { id: '7', time: '2026-11-30T12:00:00Z', topic: 'firewall', fields: 'action=reject rule=block-scan zone-pair=INTERNET->DMZ proto=tcp src=2001:db8:5::7 spt=61000 dst=192.0.2.80 dpt=22' };
  it('says the action once: the badge has it, the rest of the line does not', () => {
    const e = fromLog(raw);
    expect(actionWord(e)).toBe('REJECT');
    expect(headlineRest(e)).toBe('tcp/22 from 2001:db8:5::7 to 192.0.2.80');
    expect(headlineRest(e)).not.toMatch(/reject/i);
    // The control: the full headline, for a copy and a tooltip, still says it.
    expect(headline(e)).toBe('REJECT tcp/22 from 2001:db8:5::7 to 192.0.2.80');
  });
});

describe('colour by meaning (A-4489)', () => {
  it('colours the actions, and nothing else', () => {
    expect(semClass('accept')).toContain('fw-sem-ok');
    expect(semClass('drop')).toContain('fw-sem-bad');
    expect(semClass('reject')).toContain('fw-sem-reject');
    expect(semClass('both')).toBe('');
    expect(semClass(undefined)).toBe('');
  });
});

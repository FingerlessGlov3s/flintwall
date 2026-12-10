import { describe, expect, it } from 'vitest';
import { csvCell, displayText, sanitise } from './sanitize';

describe('sanitise', () => {
  it('takes out a right-to-left override, so a name reads as it is', () => {
    // "evil", RLO, "gnp.exe": shown raw it reads as "evilexe.png".
    expect(sanitise('evil\u202Egnp.exe')).toEqual({ text: 'evilgnp.exe', removed: 1 });
  });
  it('takes out every bidirectional control and mark', () => {
    const all = '\u061C\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069';
    expect(sanitise(`a${all}b`)).toEqual({ text: 'ab', removed: all.length });
  });
  it('takes out zero-width characters and the byte-order mark', () => {
    const all = '\u180E\u200B\u200C\u200D\u2060\u2061\u2062\u2063\u2064\uFEFF';
    expect(sanitise(`ad${all}min`)).toEqual({ text: 'admin', removed: all.length });
  });
  it('leaves ordinary text, other scripts, emoji and addresses alone (the control)', () => {
    for (const s of ['laptop.lan.example.org', 'Ελληνικά', 'عربي', '日本語', 'café', '2001:db8::1', '[2001:db8::1]:443', '192.0.2.10', 'a b\tc']) {
      expect(sanitise(s)).toEqual({ text: s, removed: 0 });
    }
  });
});

describe('displayText', () => {
  it('shows every kind of value as text', () => {
    expect(displayText(undefined)).toBe('');
    expect(displayText(null)).toBe('');
    expect(displayText(3)).toBe('3');
    expect(displayText(false)).toBe('false');
    expect(displayText(['192.0.2.1', '2001:db8::1'])).toBe('192.0.2.1, 2001:db8::1');
    // Structured data is words, never JSON text (A-4665).
    expect(displayText({ 'is-set': true })).toBe('is-set yes');
    expect(displayText({ alias: 'GB', type: 'geoip', why: 'country GB' })).toBe('alias GB; type geoip; why country GB');
    expect(displayText([{ rule: 'allow', pairs: ['SERVERS -> INTERNET'] }])).toBe('rule allow, pairs (SERVERS -> INTERNET)');
  });
  it('never turns markup into anything but its text', () => {
    expect(displayText('<img src=x onerror=alert(1)>')).toBe('<img src=x onerror=alert(1)>');
  });
});

describe('csvCell', () => {
  it('quotes a cell a spreadsheet would read as a formula', () => {
    for (const s of ['=1+1', '+1', '-1', '@SUM(A1)', '\tx', '\rx']) expect(csvCell(s).replace(/^"|"$/g, '').startsWith("'")).toBe(true);
  });
  it('leaves an ordinary cell, and quotes one with a comma or quote', () => {
    expect(csvCell('office')).toBe('office');
    expect(csvCell('a,b')).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
  });
});

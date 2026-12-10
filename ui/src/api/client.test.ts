import { describe, expect, it } from 'vitest';
import { rowPath, skewFrom } from './client';
import { backoff, socketURL } from './events';
import { idleLeft, warnAt } from '../shell/IdleWarning';
import { phaseOf } from './session';

describe('the clock check', () => {
  it('reads the box clock from the Date header, half way through the request', () => {
    const sent = Date.parse('2026-11-29T10:00:00.000Z');
    // Box 45 s ahead of the browser.
    const skew = skewFrom('Sun, 29 Nov 2026 10:00:45 GMT', sent, sent + 200);
    expect(skew).toBeGreaterThan(44_000);
    expect(skew).toBeLessThan(46_000);
  });
  it('says nothing for a missing or unreadable header', () => {
    expect(skewFrom(null, 0, 0)).toBeNull();
    expect(skewFrom('not a date', 0, 0)).toBeNull();
  });
  it('gives about zero for clocks that agree (the control)', () => {
    const now = Date.parse('2026-11-29T10:00:00.000Z');
    expect(Math.abs(skewFrom(new Date(now).toUTCString(), now, now)!)).toBeLessThanOrEqual(500);
  });
});

describe('the event socket', () => {
  it('is on the page host, so connect-src self covers it, for an IPv6 literal too', () => {
    expect(socketURL({ protocol: 'https:', host: '[2001:db8::1]:8443' })).toBe('wss://[2001:db8::1]:8443/rest/events');
    expect(socketURL({ protocol: 'https:', host: '192.0.2.1' })).toBe('wss://192.0.2.1/rest/events');
    expect(socketURL({ protocol: 'https:', host: 'fw.example.net' })).toBe('wss://fw.example.net/rest/events');
  });
  it('waits longer after each failed attempt, to 8 s at most', () => {
    expect([0, 1, 2, 3, 4, 10].map(backoff)).toEqual([1000, 2000, 4000, 8000, 8000, 8000]);
  });
});

describe('rowPath', () => {
  it('escapes a selector that holds a slash or colons, such as a route', () => {
    expect(rowPath('/ipv6/route', '2001:db8::/32')).toBe('/rest/ipv6/route/2001%3Adb8%3A%3A%2F32');
    expect(rowPath('/firewall/alias-list', 'office')).toBe('/rest/firewall/alias-list/office');
  });
});

describe('the session steps', () => {
  it('goes to the step the core says is owed', () => {
    expect(phaseOf({ user: 'a', 'second-factor': 'wanted' })).toBe('second-factor');
    expect(phaseOf({ user: 'a', 'second-factor': 'enrol' })).toBe('enrol');
    expect(phaseOf({ user: 'a', 'must-change': true })).toBe('must-change');
    expect(phaseOf({ user: 'a', 'second-factor': 'done', 'must-change': false })).toBe('ready');
  });
  it('counts the idle time down from the last activity, and not at all with no limit', () => {
    expect(idleLeft(600, 'logout', 0, 540_000)).toBe(60);
    expect(idleLeft(600, 'logout', 0, 700_000)).toBe(0);
    expect(idleLeft(600, 'none', 0, 700_000)).toBeNull();
    expect(idleLeft(undefined, undefined, 0, 1)).toBeNull();
  });
  it('warns a minute before, or half way through a short limit, with 20 seconds at least', () => {
    expect([600, 120, 60, 30].map(warnAt)).toEqual([60, 60, 30, 20]);
  });
});

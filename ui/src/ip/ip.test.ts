import { describe, expect, it } from 'vitest';
import { canonical, contains, formatAddr, localKind, parseAddr, parsePrefix, parseRange, splitEndpoint, withPort } from './ip';

// Expected values are written out by hand from RFC 5952 and the address registries, not computed by the code.
describe('addresses', () => {
  it('reads both families, and refuses what is no address', () => {
    expect(parseAddr('192.0.2.10')).toEqual({ v6: false, n: 0xc000020an });
    expect(parseAddr('2001:db8::1')).toEqual({ v6: true, n: 0x20010db8000000000000000000000001n });
    expect(parseAddr('[2001:db8::1]')?.v6).toBe(true);
    for (const bad of ['', '192.0.2', '192.0.2.256', '192.0.2.01', '2001:db8:::1', '2001:db8::1::2', ':1', '1:2:3:4:5:6:7:8:9', 'fe80::1%eth0', 'host.example.org']) {
      expect(parseAddr(bad), bad).toBeNull();
    }
  });

  it('writes RFC 5952 text', () => {
    expect(canonical('2001:0DB8:0000:0000:0000:0000:0000:0001')).toBe('2001:db8::1');
    expect(canonical('2001:db8:0:0:1:0:0:1')).toBe('2001:db8::1:0:0:1'); // the first of two equal runs
    expect(canonical('2001:db8:0:1:1:1:1:1')).toBe('2001:db8:0:1:1:1:1:1'); // one zero word is not shortened
    expect(canonical('::')).toBe('::');
    expect(canonical('::1')).toBe('::1');
    expect(canonical('2001:db8:1234:5678:9abc:def0:1234:5678')).toBe('2001:db8:1234:5678:9abc:def0:1234:5678');
    expect(canonical('::ffff:192.0.2.1')).toBe('192.0.2.1');
    expect(formatAddr({ v6: false, n: 0xcb007101n })).toBe('203.0.113.1');
  });

  it('tests prefixes on both families, and never across them', () => {
    const p4 = parsePrefix('198.51.100.0/24')!;
    const p6 = parsePrefix('2001:db8:100::/48')!;
    expect(contains(p4, parseAddr('198.51.100.20')!)).toBe(true);
    expect(contains(p4, parseAddr('198.51.101.20')!)).toBe(false);
    expect(contains(p6, parseAddr('2001:db8:100:ffff::1')!)).toBe(true);
    expect(contains(p6, parseAddr('2001:db8:101::1')!)).toBe(false);
    // the same bits in the other family are not inside
    expect(contains(parsePrefix('0.0.0.0/0')!, parseAddr('::1')!)).toBe(false);
    expect(contains(parsePrefix('::/0')!, parseAddr('192.0.2.1')!)).toBe(false);
    // host bits cleared, and a bare address is a host prefix
    expect(parsePrefix('192.0.2.77/24')).toEqual({ v6: false, n: 0xc0000200n, bits: 24 });
    expect(parsePrefix('2001:db8::1')?.bits).toBe(128);
    expect(parsePrefix('192.0.2.0/33')).toBeNull();
  });

  it('reads alias entries as ranges', () => {
    expect(parseRange('192.0.2.10-192.0.2.20')).toEqual({ v6: false, lo: 0xc000020an, hi: 0xc0000214n });
    expect(parseRange('2001:db8::/126')).toEqual({ v6: true, lo: 0x20010db8000000000000000000000000n, hi: 0x20010db8000000000000000000000003n });
    expect(parseRange('192.0.2.20-192.0.2.10')).toBeNull();
    expect(parseRange('192.0.2.1-2001:db8::1')).toBeNull();
  });

  it('writes and splits endpoints, IPv6 in brackets', () => {
    expect(withPort('2001:db8:1234:5678:9abc:def0:1234:5678', 51820)).toBe('[2001:db8:1234:5678:9abc:def0:1234:5678]:51820');
    expect(withPort('2001:db8:1234:5678:9abc:def0:1234:5678', 51820).length).toBe(46);
    expect(withPort('192.0.2.10', 51515)).toBe('192.0.2.10:51515');
    expect(withPort('2001:db8::1', 0)).toBe('2001:db8::1');
    expect(splitEndpoint('[2001:db8::10]:443')).toEqual({ addr: '2001:db8::10', port: 443 });
    expect(splitEndpoint('192.0.2.10:51515')).toEqual({ addr: '192.0.2.10', port: 51515 });
    expect(splitEndpoint('2001:db8::10')).toEqual({ addr: '2001:db8::10' });
    expect(splitEndpoint('192.0.2.10')).toEqual({ addr: '192.0.2.10' });
  });

  it('knows which addresses are never looked up', () => {
    const k = (s: string) => localKind(parseAddr(s)!);
    expect(k('10.1.2.3')).toBe('private');
    expect(k('172.31.0.1')).toBe('private');
    expect(k('172.32.0.1')).toBe('');
    expect(k('100.64.0.1')).toBe('shared');
    expect(k('127.0.0.1')).toBe('loopback');
    expect(k('::1')).toBe('loopback');
    expect(k('fd00::1')).toBe('private');
    expect(k('fe80::1')).toBe('link-local');
    expect(k('ff02::1')).toBe('multicast');
    // documentation ranges are left to the database, which has nothing for them
    expect(k('198.51.100.20')).toBe('');
    expect(k('2001:db8::1')).toBe('');
  });
});

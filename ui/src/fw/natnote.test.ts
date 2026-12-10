import { describe, expect, it } from 'vitest';
import { ipv4OnlyNatRows } from './details';
import { connRows } from './fixture';
import { fromConn } from './model';
import { defaultMark } from '../windows/Form';
import type { FieldMeta } from '../schema/types';

// Event details' note that a NAT row is IPv4 only. The IPv6 connection through TRUST > INTERNET by wan0 (fixture 7003)
// was not translated; the IPv4 one (7001) was, and the destination-translated IPv6 one (7002) was.
const v6 = fromConn(connRows[2]);
const v4 = fromConn(connRows[0]);
const masq = (more: Record<string, unknown> = {}) => ({ name: 'lan-masq', action: 'masquerade', 'out-interface': 'wan0', ...more });

describe('an IPv4-only NAT row, said in event details', () => {
  it('names the row for an untranslated IPv6 connection, by the default family and by the written one', () => {
    expect(v6.nat).toBe('none');
    expect(ipv4OnlyNatRows(v6, [masq()])).toEqual(['lan-masq']);
    expect(ipv4OnlyNatRows(v6, [masq({ family: 'ipv4' })])).toEqual(['lan-masq']);
  });
  it('matches by the zone too, and says nothing for a row that is for another interface or zone (controls)', () => {
    expect(ipv4OnlyNatRows(v6, [masq({ 'out-interface': undefined, 'out-zone': ['INTERNET'] })])).toEqual(['lan-masq']);
    expect(ipv4OnlyNatRows(v6, [masq({ 'out-interface': 'wan1' })])).toEqual([]);
    expect(ipv4OnlyNatRows(v6, [masq({ 'out-interface': undefined, 'out-zone': ['DMZ'] })])).toEqual([]);
    expect(ipv4OnlyNatRows(v6, [masq({ 'out-interface': '!wan0' })])).toEqual([]);
    expect(ipv4OnlyNatRows(v6, [masq({ disabled: true })])).toEqual([]);
  });
  it('says nothing when an IPv6 or both row of the same kind is there, or the row is not a translation', () => {
    expect(ipv4OnlyNatRows(v6, [masq(), masq({ name: 'v6', family: 'ipv6' })])).toEqual([]);
    expect(ipv4OnlyNatRows(v6, [masq(), masq({ name: 'both', family: 'both' })])).toEqual([]);
    expect(ipv4OnlyNatRows(v6, [masq({ action: 'no-nat' })])).toEqual([]);
    // an IPv6 destination row does not cover a source one
    expect(ipv4OnlyNatRows(v6, [masq(), { name: 'fwd', action: 'dest-nat', family: 'ipv6', 'in-interface': 'vlan10' }])).toEqual(['lan-masq']);
  });
  it('says nothing for an IPv4 connection, a translated IPv6 one, or a connection that was refused', () => {
    expect(ipv4OnlyNatRows(v4, [masq()])).toEqual([]);
    // control: the same untranslated, so only the family keeps it quiet
    expect(ipv4OnlyNatRows({ ...v4, nat: 'none' }, [masq()])).toEqual([]);
    const translated = fromConn(connRows[1]);
    expect(translated.nat).toBe('destination');
    expect(ipv4OnlyNatRows(translated, [{ name: 'web-forward', action: 'dest-nat', 'in-interface': 'wan0' }])).toEqual([]);
    expect(ipv4OnlyNatRows({ ...v6, action: 'drop' }, [masq()])).toEqual([]);
    expect(ipv4OnlyNatRows({ ...v6, nat: undefined }, [masq()])).toEqual([]);
  });
  it('names a destination row for an untranslated IPv6 connection that arrived on its interface', () => {
    const e = { ...fromConn(connRows[1]), nat: 'none' };
    expect(ipv4OnlyNatRows(e, [{ name: 'web-forward', action: 'dest-nat', 'in-interface': 'wan0' }])).toEqual(['web-forward']);
    expect(ipv4OnlyNatRows(e, [{ name: 'web-forward', action: 'dest-nat', 'in-interface': 'wan0' }, { name: 'web6', action: 'dest-nat', family: 'ipv6', 'in-interface': 'wan0' }])).toEqual([]);
  });
});

describe('an unset field marks its default in words', () => {
  const f = (def: unknown, type: Record<string, unknown> = { kind: 'enum', values: ['both', 'ipv4', 'ipv6'] }) => ({ name: 'family', type, default: def }) as unknown as FieldMeta;
  it('writes a short default out, and keeps the word for a long one', () => {
    expect(defaultMark(f('ipv4'))).toBe('default: ipv4');
    expect(defaultMark(f('a-default-that-is-far-too-long-for-a-mark'))).toBe('default');
    expect(defaultMark({ name: 'x', type: { kind: 'string' } } as unknown as FieldMeta)).toBe('default');
  });
});

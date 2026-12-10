import { describe, expect, it } from 'vitest';
import { answers, emptyForm, fromPacket, toArgs, verdictWord } from './sim';
import { simPacket } from './packet';

const f = (p: Partial<ReturnType<typeof emptyForm>>) => ({ ...emptyForm(), origin: 'box' as const, ...p });

describe('toArgs', () => {
  it('builds an IPv4 packet, numbers as numbers and empty fields left out', () => {
    expect(toArgs(f({ src: '192.0.2.10', dst: '198.51.100.20', proto: 'tcp', dport: '443' }), '')).toEqual({ args: { src: '192.0.2.10', dst: '198.51.100.20', proto: 'tcp', dport: 443 } });
  });
  it('builds an IPv6 packet, brackets taken off', () => {
    expect(toArgs(f({ src: '[2001:db8::10]', dst: '2001:db8:1234:5678:9abc:def0:1234:5678', proto: 'udp', sport: '5353', 'in-interface': 'ether1', origin: 'host' }), '')).toEqual({
      args: { src: '2001:db8::10', dst: '2001:db8:1234:5678:9abc:def0:1234:5678', proto: 'udp', sport: 5353, 'in-interface': 'ether1' },
    });
  });
  it('refuses mixed families, and takes an IPv4-mapped address as IPv4 (control)', () => {
    expect(toArgs(f({ src: '192.0.2.10', dst: '2001:db8::1' }), '')).toEqual({ error: 'family' });
    expect('args' in toArgs(f({ src: '::ffff:192.0.2.10', dst: '198.51.100.1' }), '')).toBe(true);
  });
  it('refuses a bad address, port, mark or TTL', () => {
    expect(toArgs(f({ src: '192.0.2.300', dst: '192.0.2.1' }), '')).toEqual({ error: 'src' });
    expect(toArgs(f({ src: '192.0.2.1', dst: 'fe80::1%eth0' }), '')).toEqual({ error: 'dst' });
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', dport: '65536' }), '')).toEqual({ error: 'port' });
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', ttl: '0' }), '')).toEqual({ error: 'ttl' });
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', mark: '-1' }), '')).toEqual({ error: 'mark' });
    expect('args' in toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', dport: '65535', ttl: '255' }), '')).toBe(true);
  });
  it('sends a service in place of the protocol, and refuses its side\'s port', () => {
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', service: 'https', sport: '40000' }), '')).toEqual({ args: { src: '192.0.2.1', dst: '192.0.2.2', 'dst-service': 'https', sport: 40000 } });
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', service: 'https', dport: '443' }), '')).toEqual({ error: 'service-port' });
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', service: 'dns', serviceSide: 'src' }), '')).toEqual({ args: { src: '192.0.2.1', dst: '192.0.2.2', 'src-service': 'dns' } });
  });
  it('needs a protocol without a service', () => {
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', proto: '' }), '')).toEqual({ error: 'proto' });
  });
  it('names the candidate only when asked, and refuses the candidate when there is none', () => {
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', against: 'candidate' }), '')).toEqual({ error: 'candidate' });
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2', against: 'candidate' }), 'c1')).toMatchObject({ args: { candidate: 'c1' } });
    expect(toArgs(f({ src: '192.0.2.1', dst: '192.0.2.2' }), 'c1')).not.toMatchObject({ args: { candidate: 'c1' } });
  });
});

describe("the packet's origin", () => {
  it("needs the interface a host's packet arrives on, as it decides the zone", () => {
    expect(emptyForm().origin).toBe('host');
    expect(toArgs({ ...emptyForm(), src: '192.0.2.10', dst: '198.51.100.20' }, '')).toEqual({ error: 'in-interface' });
    expect(toArgs({ ...emptyForm(), src: '2001:db8::10', dst: '2001:db8::20', 'in-interface': 'ether1' }, '')).toMatchObject({ args: { 'in-interface': 'ether1' } });
  });
  it("sends none for the box's own packet, even one typed before (the control)", () => {
    const a = toArgs({ ...emptyForm(), src: '192.0.2.1', dst: '198.51.100.20', 'in-interface': 'ether1', origin: 'box' }, '');
    expect(a).not.toMatchObject({ args: { 'in-interface': 'ether1' } });
    expect('args' in a).toBe(true);
  });
});

describe('answers', () => {
  it('reads one answer, or a service\'s several', () => {
    expect(answers({ rule: 'web-out' })).toEqual([{ rule: 'web-out' }]);
    expect(answers({ service: 'dns', answers: [{ proto: 'udp' }, { proto: 'tcp' }] })).toHaveLength(2);
  });
  it('reads the verdict\'s word', () => {
    expect(verdictWord('accept (default)')).toBe('accept');
    expect(verdictWord('deny (no row)')).toBe('drop');
    expect(verdictWord('reject with tcp reset')).toBe('reject');
  });
});

describe('an event\'s packet', () => {
  it('keeps ports for TCP and UDP and leaves them out for ICMP', () => {
    expect(simPacket({ src: '2001:db8:5::7', dst: '2001:db8::1', proto: 'tcp', sport: 61000, dport: 22, inIf: 'ether2' } as never)).toEqual({ src: '2001:db8:5::7', dst: '2001:db8::1', proto: 'tcp', sport: '61000', dport: '22', 'in-interface': 'ether2', origin: 'host' });
    expect(simPacket({ src: '192.0.2.1', dst: '192.0.2.2', proto: 'icmp', sport: 1, dport: 2 } as never)).toEqual({ src: '192.0.2.1', dst: '192.0.2.2', proto: 'icmp', origin: 'box' });
    expect(simPacket({ src: '2001:db8::1', dst: '2001:db8::2', proto: 'ipv6-icmp' } as never).proto).toBe('icmp');
  });
  it('fills the form from it', () => {
    expect(fromPacket({ src: '192.0.2.1', dport: '53', nonsense: 'x' })).toMatchObject({ src: '192.0.2.1', dport: '53', proto: 'tcp' });
  });
});

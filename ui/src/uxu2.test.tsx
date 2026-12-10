import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { cellItems, cellLabel } from './special/rules/MatrixWindow';
import { pairFindings } from './special/rules/rules';
import { t } from './i18n';
import { ToolResult } from './windows/ToolResult';
import { readPing } from './windows/toolparse';

// T-UI-35, U2: the zone matrix's words and menu, and a tool's names. Each check has its control.
const noop = () => {};

describe('what a matrix cell reads', () => {
  it('says policy where a zone policy exists and default where only the default action applies', () => {
    expect(cellLabel(true, 'deny')).toBe('policy: drop');
    expect(cellLabel(false, 'deny (no row)')).toBe('default drop');
    expect(cellLabel(true, 'accept')).toBe('policy: accept');
    expect(cellLabel(false, 'accept (default)')).toBe('default accept');
    expect(cellLabel(true, 'reject')).toBe('policy: reject');
  });
});

describe('a matrix cell menu', () => {
  const open = { rules: noop, policy: noop };
  it('offers rules and Edit policy for a pair with a policy, and New policy naming the zones for one without', () => {
    const a = cellItems({ from: 'LAN', to: 'WAN', explicit: true }, true, open);
    expect(a.map((i) => i.label)).toEqual(['Show rules', 'Edit policy']);
    const b = cellItems({ from: 'LAN', to: 'WAN', explicit: false }, true, open);
    expect(b.map((i) => i.label)).toEqual(['Show rules', 'New policy for LAN > WAN']);
  });
  it('turns the writing item off for a user who cannot write policy, and keeps Show rules on', () => {
    for (const explicit of [true, false]) {
      const items = cellItems({ from: 'LAN', to: 'WAN', explicit }, false, open);
      expect(items[0].disabled).toBeFalsy();
      expect(items[1].disabled).toBe(true);
      // control: a writer has it on
      expect(cellItems({ from: 'LAN', to: 'WAN', explicit }, true, open)[1].disabled).toBe(false);
    }
  });
});

describe('ping names', () => {
  const v4 = ['64 bytes from host1.example.net (192.0.2.1): icmp_seq=1 ttl=64 time=0.5 ms', '64 bytes from 192.0.2.2: icmp_seq=2 ttl=64 time=0.6 ms'];
  const v6 = ['64 bytes from host1.example.net (2001:db8::1): icmp_seq=1 ttl=64 time=0.5 ms', '64 bytes from 2001:db8::2: icmp_seq=2 ttl=64 time=0.6 ms'];
  for (const [fam, lines] of [['IPv4', v4], ['IPv6', v6]] as const) {
    it(`${fam}: reads the name beside the address, and none where ping printed none`, () => {
      const { rows } = readPing(lines);
      expect(rows[0].name).toBe('host1.example.net');
      expect(rows[0].host).toMatch(/1$/);
      expect(rows[1].name).toBeUndefined();
    });
    it(`${fam}: with names asked for, a reply with no name says so, and a named one does not; without, nothing is said`, () => {
      const on = renderToStaticMarkup(<ToolResult path="/tool/ping" lines={lines} out={null} running dns />);
      expect(on.match(/data-testid="ping-no-name"/g)?.length).toBe(1);
      expect(on.match(/data-testid="ping-name"/g)?.length).toBe(1);
      expect(on).toContain('no name found');
      const off = renderToStaticMarkup(<ToolResult path="/tool/ping" lines={lines} out={null} running />);
      expect(off).not.toContain('no name found');
    });
  }
});

describe('traceroute names', () => {
  const out = { lines: [{ hop: 1, address: '192.0.2.1', name: 'gw1.example.net', time: 0.5, status: 'ok' }, { hop: 2, address: '198.51.100.1', time: 0.5, status: 'ok' }, { hop: 3, address: '2001:db8::9', time: 0.5, status: 'reached' }], reached: true };
  it('says no name found for an answering hop with none, once the run is done, only when names were asked for', () => {
    const on = renderToStaticMarkup(<ToolResult path="/tool/traceroute" lines={[]} out={out} running={false} dns />);
    expect(on.match(/data-testid="hop-no-name"/g)?.length).toBe(2);
    expect(on).toContain('gw1.example.net');
    expect(renderToStaticMarkup(<ToolResult path="/tool/traceroute" lines={[]} out={out} running={false} />)).not.toContain('no name found');
    // while the lookups are still out nothing is claimed
    expect(renderToStaticMarkup(<ToolResult path="/tool/traceroute" lines={[]} out={out} running dns />)).not.toContain('no name found');
  });
});

// A-5191: a pair's findings are each distinct line once, so the chip's count is what the window lists; and the
// header over the matrix says a singular for one (A-5192's neighbour).
describe('a pair findings', () => {
  it('lists each distinct finding once, whatever the number of duplicate pair rows', () => {
    const f = 'W-FW-03: the pair LAN > WAN has a stateless policy';
    expect(pairFindings({ findings: [f, f, f, f] })).toEqual([f]);
    expect(pairFindings({ findings: [f, 'E-FW-03: other', f, 'E-FW-03: other'] })).toEqual([f, 'E-FW-03: other']);
    // The controls: nothing, and one, are unchanged.
    expect(pairFindings({ findings: null })).toEqual([]);
    expect(pairFindings({})).toEqual([]);
    expect(pairFindings({ findings: [f] })).toEqual([f]);
  });
  it('says 1 finding and 3 findings, each with its own word', () => {
    expect(t('matrix.findings.one')).toBe('1 finding from the configuration check');
    expect(t('matrix.findings', { n: 3 })).toBe('3 findings from the configuration check');
  });
});

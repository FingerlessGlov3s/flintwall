import { describe, expect, it } from 'vitest';
import { registerSpecialA } from './special/register-a';
import { listNames } from './shell/recentNames';
import { liveOf } from './windows/runlive';
import { readPing, pingAnswer } from './windows/toolparse';
import type { WinSpec } from './wm/store';
import { setMenuNames } from './wm/titles';
import type { ObjectMeta } from './schema/types';

// The Recent list's entries that read alike are told apart. Each check has its control.
const list: WinSpec = { kind: 'list', path: '/firewall/rule' };
const rules: WinSpec = { kind: 'rules', path: '', arg: '{}' };
const form: WinSpec = { kind: 'object', path: '/firewall/rule', row: '' };
const newRow: WinSpec = { kind: 'object', path: '/firewall/rule' };

registerSpecialA();
setMenuNames([{ path: '/firewall/rule', title: 'Firewall rules' } as ObjectMeta]);

describe('the names in the Recent list', () => {
  it('tell a list, a rules window and a form of one name apart, and keep a name that is alone', () => {
    const n = listNames([list, rules, form]);
    expect(new Set(n).size).toBe(3);
    for (const x of n) expect(x).toContain('Firewall rules');
    expect(n[0]).toContain('/firewall/rule');
    expect(n[1]).toContain('rules window');
    // control: with nothing alike the title stays as the window manager gives it
    expect(listNames([list])).toEqual([expect.not.stringContaining('(')]);
  });
  it('tells a new row from a row form, and shows no internal id', () => {
    const n = listNames([form, { ...form, row: '01HZZZZZZZZZZZZZZZZZZZZZZZ' }, list]);
    expect(n[0]).toBe(n[1]);
    expect(listNames([newRow, list])[0]).toContain('Firewall rule');
    expect(n[1]).not.toContain('01HZZZ');
  });
});

describe('a ping probe shows once', () => {
  const lines = ['PING 203.0.113.9 (203.0.113.9) 56(84) bytes of data.', '64 bytes from 203.0.113.9: icmp_seq=1 ttl=64 time=0.5 ms', 'From 192.0.2.1 icmp_seq=2 Destination Net Unreachable', 'no answer yet for icmp_seq=2'];
  const seqs = (rows: { seq?: number }[]) => rows.map((r) => r.seq);
  it('reads the error for a probe in place of its timeout, in either order, and a plain timeout stays', () => {
    const a = readPing(lines).rows;
    expect(seqs(a)).toEqual([1, 2]);
    expect(a[1].status).toBe('net-unreachable');
    const b = readPing([lines[0], lines[1], lines[3], lines[2]]).rows;
    expect(seqs(b)).toEqual([1, 2]);
    expect(b[1].status).toBe('net-unreachable');
    // control: a probe that only timed out is still a timeout, and two different probes stay two rows
    const c = readPing([lines[1], lines[3], 'no answer yet for icmp_seq=3']).rows;
    expect(c.map((r) => r.status)).toEqual(['ok', 'timeout', 'timeout']);
  });
  it('does the same for the live run and for the finished answer', () => {
    const l = liveOf('/tool/ping', lines);
    expect(seqs(l.rows)).toEqual([1, 2]);
    const out = pingAnswer({ lines: [{ seq: 2, 'error-from': '192.0.2.1', 'error-type': 'net-unreachable', status: 'net-unreachable' }, { seq: 2, status: 'timeout' }] });
    expect(out.rows.length).toBe(1);
  });
});

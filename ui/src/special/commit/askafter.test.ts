import { describe, expect, it } from 'vitest';
import { askable, askedAfter } from './flow';
import type { Problem, Report } from './flow';

// The review offers what a commit's needs-ack answer named, when the dry run could not (the current password), and
// leaves the lockout warning to the confirm time, as the core and the CLI do.
const w = (code: string): Problem => ({ severity: 'warning', code, message: code } as Problem);

describe('askedAfter', () => {
  it('adds the warnings a needs-ack commit named', () => {
    const rep = { status: 'needs-ack', problems: [w('W-FW-01'), w('W-FW-73'), { severity: 'notice', code: 'N-NTP-1' } as Problem] } as Report;
    expect(askedAfter([], rep).map((p) => p.code)).toEqual(['W-FW-01', 'W-FW-73']);
  });
  it('keeps what was asked, adding only what is new', () => {
    const before = [w('W-FW-01')];
    expect(askedAfter(before, { status: 'needs-ack', problems: [w('W-FW-01'), w('W-FW-35')] } as Report).map((p) => p.code)).toEqual(['W-FW-01', 'W-FW-35']);
  });
  it('control: an applied or refused commit adds nothing, the same list back', () => {
    const before = [w('W-FW-01')];
    expect(askedAfter(before, { status: 'applied', problems: [w('W-FW-35')] } as Report)).toBe(before);
    expect(askedAfter(before, { status: 'rejected', problems: [w('W-FW-35')] } as Report)).toBe(before);
    expect(askedAfter(before, null)).toBe(before);
  });
});

describe('askable', () => {
  it('leaves out the lockout warning with a confirm time', () => {
    expect(askable([w('W-FW-38'), w('W-FW-01')], true)).toEqual(['W-FW-01']);
  });
  it('control: asks for it without one', () => {
    expect(askable([w('W-FW-38'), w('W-FW-01')], false)).toEqual(['W-FW-38', 'W-FW-01']);
  });
});

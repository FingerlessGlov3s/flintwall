import { describe, expect, it } from 'vitest';
import { boxTitle } from './title';

describe('boxTitle', () => {
  it('is the product name when the box has no name of its own', () => {
    expect(boxTitle(undefined)).toBe('Flintwall');
    expect(boxTitle('')).toBe('Flintwall');
    expect(boxTitle('  ')).toBe('Flintwall');
    expect(boxTitle('Flintwall')).toBe('Flintwall');
  });
  it('puts the box name first when it has one', () => {
    expect(boxTitle('edge-1')).toBe('edge-1 - Flintwall');
  });
});

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import type { ObjectMeta } from './schema/types';
import { FormView, SHOW_ADVANCED } from './windows/Form';
import { rowClickToggles } from './special/rules/RulesWindow';

// A rule's Source and Destination are drawn as one pair, in the schema's order, with the common rows
// first; a header row toggles on a plain click only. Each check has its control.

const f = (name: string, group: string, advanced = false, required = false) => ({ name, type: { kind: 'string' }, impact: 'live', help: 'h', group, advanced, required });
const rule = (groups: string[]): ObjectMeta =>
  ({
    path: '/firewall/rule',
    title: 'Firewall rules',
    help: '',
    kind: 'ordered',
    groups,
    fields: [
      f('action', 'General'),
      f('from', 'Source', false, true),
      f('src-address', 'Source'),
      f('src-port', 'Source'),
      f('in-interface', 'Source'),
      f('src-mac-address', 'Source', true),
      f('to', 'Destination', false, true),
      f('dst-address', 'Destination'),
      f('dst-port', 'Destination'),
      f('out-interface', 'Destination'),
      f('dst-interface', 'Destination', true),
      f('protocol', 'Match'),
    ],
  }) as unknown as ObjectMeta;
const draw = (o: ObjectMeta, adv: boolean) => renderToStaticMarkup(<FormView o={o} winId="t" stored={{}} edited={{}} onEdit={() => {}} isNew={false} stateOf={() => ({})} advanced={{ [SHOW_ADVANCED]: adv }} onAdvanced={() => {}} />);
const names = (h: string, g: string) => {
  const sec = h.split('data-testid="section"').find((x) => x.includes(`data-group="${g}"`)) ?? '';
  return [...sec.matchAll(/data-field="([^"]+)"/g)].map((m) => m[1]);
};

describe('the rule form: Source and Destination side by side', () => {
  const o = rule(['General', 'Source', 'Destination', 'Match']);
  it('wraps the two in one pair, Source first', () => {
    const h = draw(o, false);
    expect(h.split('data-testid="section-pair"').length - 1).toBe(1);
    const pair = h.slice(h.indexOf('data-testid="section-pair"'));
    expect(pair.indexOf('data-group="Source"')).toBeLessThan(pair.indexOf('data-group="Destination"'));
    // Control: the Match section is outside the pair, after it.
    expect(h.indexOf('data-group="Match"')).toBeGreaterThan(h.indexOf('data-group="Destination"'));
  });
  it('has the same rows in the same order on each side, the advanced ones only with Show advanced', () => {
    const off = draw(o, false);
    expect(names(off, 'Source')).toEqual(['from', 'src-address', 'src-port', 'in-interface']);
    expect(names(off, 'Destination')).toEqual(['to', 'dst-address', 'dst-port', 'out-interface']);
    const on = draw(o, true);
    expect(names(on, 'Source')).toEqual(['from', 'src-address', 'src-port', 'in-interface', 'src-mac-address']);
    expect(names(on, 'Destination')).toEqual(['to', 'dst-address', 'dst-port', 'out-interface', 'dst-interface']);
    // Control: the old order (the interface after the advanced ones, or in Match) would differ.
    expect(names(off, 'Source')).not.toEqual(['from', 'src-address', 'src-mac-address', 'in-interface']);
  });
  it('is not paired when the object has no Destination section (control)', () => {
    const lone = rule(['General', 'Source']);
    lone.fields = (lone.fields ?? []).filter((x) => x.group !== 'Destination');
    expect(draw(lone, false)).not.toContain('data-testid="section-pair"');
  });
});

describe('a header row toggles on a plain click only', () => {
  it('toggles on a plain click', () => expect(rowClickToggles({ onControl: false, moved: 0, selected: false })).toBe(true));
  it('does not toggle on a control, a drag or a selection', () => {
    expect(rowClickToggles({ onControl: true, moved: 0, selected: false })).toBe(false);
    expect(rowClickToggles({ onControl: false, moved: 30, selected: false })).toBe(false);
    expect(rowClickToggles({ onControl: false, moved: 0, selected: true })).toBe(false);
  });
  it('allows the small jitter of a click (control for the drag limit)', () => expect(rowClickToggles({ onControl: false, moved: 3, selected: false })).toBe(true));
});

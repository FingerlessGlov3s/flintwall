import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ActionStrip, menuEntries } from './windows/Actions';
import { blockedReason, isDestructive, layoutActions, orderedActions, plainName, stripOf } from './windows/actionlayout';
import type { ActionMeta, ObjectMeta } from './schema/types';

// (T-UI-39): an object's actions as one button and a More menu. The pure layout and the strip's
// markup; the menu's keys, its confirmations and the windows are in the browser tour, where the page is.

const act = (name: string, extra: Partial<ActionMeta> = {}): ActionMeta => ({ name, scope: 'row', ...extra });
const obj = (actions: ActionMeta[]): ObjectMeta => ({ path: '/x', title: 'X', help: '', kind: 'collection', fields: [], actions });

describe('plain names', () => {
  it('words an action from its name, or uses its title', () => {
    expect(plainName(act('reset-counters'))).toBe('Reset counters');
    expect(plainName(act('probe-now'))).toBe('Probe now');
    expect(plainName(act('flush-dns-cache'))).toBe('Flush DNS cache');
    expect(plainName(act('show-lsdb'))).toBe('Show LSDB');
    expect(plainName(act('kill-all', { title: 'End every connection' }))).toBe('End every connection');
  });
  it('never shows the raw key (control: a name with a dash is not left with one)', () => {
    expect(plainName(act('regenerate-host-keys'))).not.toContain('-');
  });
});

describe('the layout', () => {
  const list = [act('remove', { impact: 'destroys' }), act('reapply'), act('reset-counters', { impact: 'destroys' }), act('probe-now'), act('restart', { impact: 'disrupts' })];
  it('takes the first action that disrupts nothing as the button, the schema\'s primary when it names one', () => {
    expect(layoutActions(list).primary?.name).toBe('reapply');
    expect(layoutActions([act('a'), act('b', { primary: true })]).primary?.name).toBe('b');
  });
  it('puts every action that disrupts or destroys last, after a divider, in the danger colour', () => {
    const { menu, dividerAt } = stripOf(list);
    expect(menu.map((a) => a.name)).toEqual(['probe-now', 'remove', 'reset-counters', 'restart']);
    expect(dividerAt).toBe(1);
    const entries = menuEntries(menu, undefined);
    expect(entries.map((e) => [e.key, !!e.danger, !!e.divider])).toEqual([
      ['probe-now', false, false],
      ['remove', true, true],
      ['reset-counters', true, false],
      ['restart', true, false],
    ]);
    // Control: a safe action is never after the divider, whatever order the schema lists them in.
    for (const l of [list, [...list].reverse()]) {
      const names = orderedActions(l);
      const firstDanger = names.findIndex(isDestructive);
      expect(names.slice(firstDanger).every(isDestructive)).toBe(true);
    }
  });
  it('keeps what asks for a confirmation asking: the menu hands back the schema\'s own action, its impact intact', () => {
    for (const a of list.filter(isDestructive)) {
      const e = menuEntries(stripOf(list).menu, undefined).find((x) => x.key === a.name);
      expect(e?.danger).toBe(true);
      expect(stripOf(list).menu.find((m) => m.name === e?.key)?.impact).toBe(a.impact);
    }
  });
  it('has no primary when every action disrupts or destroys, and no More menu for one action', () => {
    expect(stripOf([act('remove', { impact: 'destroys' }), act('clear', { impact: 'destroys' })]).button).toBeUndefined();
    const one = stripOf([act('reapply')]);
    expect(one.button?.name).toBe('reapply');
    expect(one.menu).toHaveLength(0);
    const alone = stripOf([act('reboot', { impact: 'disrupts' })]);
    expect(alone.button?.name).toBe('reboot');
    expect(alone.menu).toHaveLength(0);
  });
});

describe('the DHCP client windows', () => {
  // Renew is the primary and asks nothing, Release is in More and still asks (A-5380). The metas are the schema's own.
  const renew = act('renew', { primary: true });
  const release = act('release', { impact: 'disrupts' });
  it('shows Renew as the button, with Release alone in the menu behind a danger item', () => {
    const { button, menu } = stripOf([renew, release]);
    expect(button?.name).toBe('renew');
    expect(isDestructive(button as ActionMeta)).toBe(false);
    expect(menu.map((a) => a.name)).toEqual(['release']);
    expect(menuEntries(menu, undefined)[0].danger).toBe(true);
  });
  it('control: with Renew still marked as disrupting there is no button, as the lab found', () => {
    expect(stripOf([act('renew', { impact: 'disrupts' }), release]).button).toBeUndefined();
  });
});

describe('the strip', () => {
  const h = (actions: ActionMeta[], perms?: string[]) => renderToStaticMarkup(<ActionStrip o={obj(actions)} where="row" sel="r1" onRun={() => {}} perms={perms} />);
  it('draws one button and a More menu button, the other actions not drawn until it opens', () => {
    const html = h([act('reapply'), act('probe-now'), act('remove', { impact: 'destroys' })]);
    expect(html.match(/data-testid="action"/g)).toHaveLength(1);
    expect(html).toContain('>Reapply');
    expect(html).toContain('data-testid="action-more"');
    expect(html).toContain('aria-haspopup="menu"');
    expect(html).toContain('aria-expanded="false"');
    expect(html).toContain('aria-label="More actions"');
    expect(html).not.toContain('data-action="probe-now"');
    expect(html).not.toContain('reset-counters');
  });
  it('draws no More menu for an object with one action (control: two actions do)', () => {
    expect(h([act('reapply')])).not.toContain('action-more');
    expect(h([act('reapply'), act('probe-now')])).toContain('action-more');
  });
  it('draws a lone destructive action as a danger button, still the schema\'s own', () => {
    const html = h([act('reboot', { impact: 'disrupts' })]);
    expect(html).toContain('ant-btn-dangerous');
    expect(html).not.toContain('action-more');
  });
  it('draws nothing for no actions', () => {
    expect(h([])).toBe('');
  });
});

describe('permissions', () => {
  it('says why an action is disabled, and leaves one the user may run alone', () => {
    const reboot = act('reboot', { needs: 'reboot', impact: 'disrupts' });
    expect(blockedReason(reboot, ['commit'])).toContain('reboot permission');
    expect(blockedReason(reboot, ['commit', 'reboot'])).toBeUndefined();
    expect(blockedReason(act('reapply'), ['read'])).toContain('commit permission');
    expect(blockedReason(act('lookup', { needs: 'read' }), [])).toBeUndefined();
    expect(blockedReason(act('set-password', { 'own-row': true }), [])).toBeUndefined();
    expect(blockedReason(reboot, undefined)).toBeUndefined();
  });
  it('keeps a blocked item in the menu, disabled with its reason (not hidden)', () => {
    const e = menuEntries([act('reapply', { needs: 'commit' })], ['read']);
    expect(e).toHaveLength(1);
    expect(e[0].disabled).toContain('commit permission');
  });
  it('disables the button with its reason when the one safe action is blocked', () => {
    const html = renderToStaticMarkup(<ActionStrip o={obj([act('reapply'), act('probe-now')])} where="row" onRun={() => {}} perms={['read']} />);
    expect(html).toContain('aria-disabled="true"');
    expect(html).toContain('needs the commit permission');
  });
});

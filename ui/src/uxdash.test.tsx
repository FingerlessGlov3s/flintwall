import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { Gauge } from './special/dash/Dashboard';
import { pctLevel, resourceOf } from './topbar/model';

// T-UI-32, the dashboard's gauges: a name, a range and a value for a screen reader, and the readings behind them.
const attr = (html: string, name: string) => new RegExp(`${name}="([^"]*)"`).exec(html)?.[1];

describe('the dashboard gauge', () => {
  it('is a meter with a name, a range, a value and a text alternative', () => {
    const h = renderToStaticMarkup(<Gauge pct={42.4} label="Processor" valueText="Processor use: 42 percent" level="ok" />);
    expect(attr(h, 'role')).toBe('meter');
    expect(attr(h, 'aria-label')).toBe('Processor');
    expect([attr(h, 'aria-valuemin'), attr(h, 'aria-valuemax'), attr(h, 'aria-valuenow')]).toEqual(['0', '100', '42']);
    expect(attr(h, 'aria-valuetext')).toBe('Processor use: 42 percent');
    expect(h).toContain('width:42.4%');
  });
  it('is held to its range (control: a value past it is not drawn past the bar)', () => {
    expect(attr(renderToStaticMarkup(<Gauge pct={180} label="x" valueText="x" level="error" />), 'aria-valuenow')).toBe('100');
    expect(attr(renderToStaticMarkup(<Gauge pct={-5} label="x" valueText="x" level="ok" />), 'aria-valuenow')).toBe('0');
  });
  it('reads load over processors and the used share of memory', () => {
    const r = resourceOf({ 'cpu-load': '2.00 1.00 0.50', 'cpu-count': 4, 'memory-total': 8 * 1024 ** 3, 'memory-free': 2 * 1024 ** 3 });
    expect(r.cpu?.pct).toBe(50);
    expect(r.mem?.pct).toBe(75);
    expect(pctLevel(r.mem!.pct)).toBe('ok');
    expect(pctLevel(96)).toBe('error');
  });
  it('has no processor gauge when the box gives no count (control)', () => {
    expect(resourceOf({ 'cpu-load': '2.00 1.00 0.50' }).cpu).toBeUndefined();
  });
});

import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { renderToStaticMarkup } from 'react-dom/server';
import type { ObjectMeta } from '../schema/types';

const ID = '01M95RC0000000000000000000';
const route: ObjectMeta = {
  path: '/ipv6/route',
  title: 'IPv6 routes',
  help: '',
  kind: 'collection',
  fields: [
    { name: 'dst-address', type: { kind: 'prefix' }, impact: 'live', help: 'h' },
    { name: 'gateway', type: { kind: 'ip' }, impact: 'live', help: 'h' },
  ],
};
const rows: Record<string, Record<string, unknown>> = { [ID]: { id: ID, 'dst-address': '2001:db8:1::/48', gateway: '2001:db8::1' } };

vi.mock('../api/refs', () => ({
  refRow: (path: string, id: string) => (path === '/ipv6/route' ? rows[id] : undefined),
  useRefVersion: () => 0,
}));
vi.mock('../api/stores', () => ({ schemaStore: { get: () => ({ byPath: new Map([['/ipv6/route', route]]) }) } }));

import { ObjectRefCell, objectRefName, splitObjectRef } from './ObjectRefCell';

// T-L8B-1. A trigger action's held object is stored as "<path>/<row id>"; the list shows its path and a readable name.
describe('an object named by path and row id', () => {
  it('splits a path and a row id, and nothing else', () => {
    expect(splitObjectRef(`/ipv6/route/${ID}`)).toEqual({ path: '/ipv6/route', id: ID });
    // Controls: a name that is not an id, and a value with no path, are left alone.
    expect(splitObjectRef('/interface/pppoe-client/wan0')).toBeUndefined();
    expect(splitObjectRef(ID)).toBeUndefined();
    expect(splitObjectRef(undefined)).toBeUndefined();
  });
  it('names an IPv6 route by its destination and gateway, never by the id', () => {
    expect(objectRefName('/ipv6/route', ID)).toBe('2001:db8:1::/48 via 2001:db8::1');
    expect(objectRefName('/ipv6/route', '01M95RC0000000000000000009')).toBeUndefined();
    const html = renderToStaticMarkup(<ObjectRefCell value={`/ipv6/route/${ID}`} />);
    expect(html).toContain('/ipv6/route');
    expect(html).toContain('2001:db8:1::/48 via 2001:db8::1');
    expect(html).not.toMatch(/>[^<]*01M95RC[^<]*</);
  });
  it('shows only the path for a row that is gone', () => {
    const html = renderToStaticMarkup(<ObjectRefCell value="/ipv6/route/01M95RC0000000000000000009" />);
    expect(html).toContain('/ipv6/route');
    expect(html).not.toContain('fw-objref-name');
  });
});

// A-5431, lab 9 finding 5. In a 150-pixel column the cell read "/ipv6/route2001:db8:200::", run together and cut with no
// ellipsis: a flex item's leading space is not drawn, and the name could not shrink below its text. The rules that
// fix it (a gap, a cell no wider than its column, a name that may shrink and ends in an ellipsis) are checked here;
// a headless browser measured them (results file). The space stays in the text, for copying and for screen readers.
describe('an object reference cell in a narrow column', () => {
  const css = readFileSync(join(import.meta.dirname, '..', 'styles', 'ux-b.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
  const rule = (sel: string) => {
    const at = css.indexOf(`\n${sel} {`);
    return at < 0 ? '' : css.slice(at, css.indexOf('}', at));
  };
  it('parts the path from the name and ends a long name in an ellipsis', () => {
    expect(rule('.fw-objref')).toMatch(/gap:\s*0\.\d+em/);
    expect(rule('.fw-objref')).toMatch(/max-width:\s*100%/);
    expect(rule('.fw-objref-name')).toMatch(/min-width:\s*0/);
    expect(rule('.fw-objref-name')).toMatch(/text-overflow:\s*ellipsis/);
    expect(rule('.fw-objref-path')).toMatch(/flex:\s*none/);
    const html = renderToStaticMarkup(<ObjectRefCell value={`/ipv6/route/${ID}`} />);
    expect(html.replace(/<[^>]+>/g, '')).toBe('/ipv6/route 2001:db8:1::/48 via 2001:db8::1');
  });
});

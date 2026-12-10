import { describe, expect, it } from 'vitest';
// @ts-expect-error a plain module of the browser tour, with no types
import { judgeDocsPage } from '../../e2e/docsopen.mjs';

// The tour's judgement of the page a help link opens (ux.mjs): the box's own reference page, the fallback where the image
// has no docs site, and the docs page where it has. Each outcome has the fault that must fail it.
const P = '/firewall/alias-list';
const fallback = { refPage: true, refHeading: P, refField: true, docsHeading: '', docsPath: '', docsAnchor: false };
const docs = { refPage: false, refHeading: '', refField: false, docsHeading: 'Aliases', docsPath: P, docsAnchor: true };

describe('the page a help link opens', () => {
  it('the fallback reference page is judged right when it names the path and holds the field', () => {
    expect(judgeDocsPage(P, fallback)).toMatchObject({ kind: 'fallback', ok: true });
  });
  it('the fallback fails for another path, or with no field row (controls)', () => {
    expect(judgeDocsPage(P, { ...fallback, refHeading: '/interface/vlan' })).toMatchObject({ kind: 'fallback', ok: false });
    expect(judgeDocsPage(P, { ...fallback, refField: false })).toMatchObject({ kind: 'fallback', ok: false });
  });
  it('the docs page is judged right when it states the path and the field’s anchor is the target', () => {
    expect(judgeDocsPage(P, docs)).toMatchObject({ kind: 'docs', ok: true });
  });
  it('the docs page fails for another path, or with no anchor (controls)', () => {
    expect(judgeDocsPage(P, { ...docs, docsPath: '/firewall/nat' })).toMatchObject({ kind: 'docs', ok: false });
    expect(judgeDocsPage(P, { ...docs, docsAnchor: false })).toMatchObject({ kind: 'docs', ok: false });
  });
  it('a page that is neither fails', () => {
    expect(judgeDocsPage(P, { refPage: false, refHeading: '', refField: false, docsHeading: '', docsPath: '', docsAnchor: false })).toMatchObject({ kind: 'none', ok: false });
  });
});

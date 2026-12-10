// What a field's help link opens (A-4373): on a box with the docs site in its image the real docs page, at the field;
// on a box without it (the tour's stand-in, an image built with no docs) the interface's own reference page drawn from the schema.
// The browser steps read facts from the page and ask this which of the two it is and whether it is right, so the decision
// is one pure function with a unit test (src/docs/docsopen.test.ts) that holds both outcomes and their controls.

/**
 * facts: { refPage: bool (the interface's own reference page is drawn), refHeading: its h1, refField: the field's row is on it,
 *          docsHeading: the docs page's h1, docsPath: the path the docs page states, docsAnchor: the field's anchor exists on it }
 * Returns { kind: 'fallback' | 'docs' | 'none', ok: bool, why: string }.
 */
export function judgeDocsPage(path, facts) {
  if (facts.refPage) {
    const ok = facts.refHeading === path && !!facts.refField;
    return { kind: 'fallback', ok, why: ok ? '' : `the reference page names ${JSON.stringify(facts.refHeading)}, field row ${facts.refField}` };
  }
  if (facts.docsHeading) {
    const ok = facts.docsPath === path && !!facts.docsAnchor;
    return { kind: 'docs', ok, why: ok ? '' : `the docs page states ${JSON.stringify(facts.docsPath)}, anchor ${facts.docsAnchor}` };
  }
  return { kind: 'none', ok: false, why: 'neither the reference page nor a docs page is drawn' };
}

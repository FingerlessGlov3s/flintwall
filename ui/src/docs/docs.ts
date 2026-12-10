import { useSyncExternalStore } from 'react';

// Each window and field links to its page in the user docs, for the box's own version, opened in a new tab
// (06-webui.md, Accessibility and language; A-1367, A-4373). The link is opened with noopener and no referrer.
//
// The site's own baseURL (site/hugo.toml) is a placeholder until the site is published (a name under .invalid,
// which never resolves); a test holds the two together. While it is the placeholder, a link stays on the address the
// page was loaded from, whatever it is (an IP address, a name), at /docs/<version>/reference/objects/<path>/: the box
// answers that with a reference page it draws itself from its own schema, so the link works on any box, with no
// outside name and nothing leaving the box (A-4373). Once the site is published, the base is its address.
//
// The reference page of an object is generated at reference/objects/<path>/ on the site (A-1640), and the box's own
// page is at the same path. The version is the box's build, from the event socket's hello; until it is known, the
// site's own "development".

export const DOCS_BASE = 'https://docs.flintwall.invalid/';
export const DOCS_DEV = 'development';

/** The box's own reference pages, on the address the page was loaded from: a path, so the browser keeps the origin. */
export const DOCS_LOCAL = '/docs/';

/** Whether a base is the placeholder: a host under .invalid (RFC 2606), which no browser can ever reach. */
export function isPlaceholder(base: string): boolean {
  try {
    return new URL(base).hostname.endsWith('.invalid');
  } catch {
    return true;
  }
}

/** The base links are built on: the published site, or the box's own pages while the site is the placeholder. */
export const docsBase = (base = DOCS_BASE) => (isPlaceholder(base) ? DOCS_LOCAL : base);

/** Only a schema path of plain segments makes a link: nothing from the box is put in a URL any other way. */
const SAFE_PATH = /^(\/[a-z0-9][a-z0-9-]*)+$/;
const SAFE_FIELD = /^[a-z0-9][a-z0-9-]*$/;
const SAFE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;

/** The docs page of an object path, at a field when given; '' for anything that is not a plain path. */
export function docsURL(path: string, field = '', version = DOCS_DEV, base = DOCS_BASE): string {
  if (!SAFE_PATH.test(path)) return '';
  const v = SAFE_VERSION.test(version) ? version : DOCS_DEV;
  return `${docsBase(base)}${v}/reference/objects${path}/${field && SAFE_FIELD.test(field) ? `#${field}` : ''}`;
}

/** The object path, field and version a box-local reference URL names, or null for anything else. */
export function parseDocsPath(pathname: string, hash = ''): { path: string; version: string; field: string } | null {
  const m = /^\/docs\/([A-Za-z0-9][A-Za-z0-9._+-]{0,63})\/reference\/objects((?:\/[a-z0-9][a-z0-9-]*)+)\/?$/.exec(pathname);
  if (!m || !SAFE_PATH.test(m[2])) return null;
  const f = hash.replace(/^#/, '');
  return { version: m[1], path: m[2], field: SAFE_FIELD.test(f) ? f : '' };
}

let build = '';
const ls = new Set<() => void>();
export function setBuild(b: unknown) {
  const v = typeof b === 'string' && SAFE_VERSION.test(b) ? b : '';
  if (v === build) return;
  build = v;
  ls.forEach((l) => l());
}
export const useBuild = () =>
  useSyncExternalStore(
    (l) => {
      ls.add(l);
      return () => void ls.delete(l);
    },
    () => build || DOCS_DEV,
    () => build || DOCS_DEV,
  );

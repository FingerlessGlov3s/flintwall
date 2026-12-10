// Country flags, as images shipped with the interface: Windows draws no flag emoji, and the policy loads nothing
// from outside (06-webui.md, IP addresses). They are the flag-icons set (MIT; its licence is in licences.txt beside
// the page, which the build writes from the package), one SVG file a country, each loaded only when shown. Only
// the ISO 3166-1 two-letter codes are taken, as that is what the box's database gives.
const files = import.meta.glob('../../node_modules/flag-icons/flags/4x3/[a-z][a-z].svg', { query: '?url', import: 'default', eager: true }) as Record<string, string>;

const byCode = new Map<string, string>();
for (const [path, url] of Object.entries(files)) {
  const m = /([a-z]{2})\.svg$/.exec(path);
  if (m) byCode.set(m[1].toUpperCase(), url);
}

/** The URL of a country's flag, a path of the interface itself, or undefined for a code there is no flag for. */
export function flagURL(code: string | undefined): string | undefined {
  return code ? byCode.get(code.toUpperCase()) : undefined;
}

export const flagCount = () => byCode.size;

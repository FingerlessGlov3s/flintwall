// Builds the UI into internal/web/ui, which the web process embeds and serves (internal/web/bundle.go). There is
// no Node on the box: the built files are committed, and the Go repo test checks they were built from the
// sources as they stand.
//
//   node scripts/build.mjs           build, and replace internal/web/ui
//   node scripts/build.mjs --check   build into a scratch directory and compare with internal/web/ui, byte for
//                                    byte: it fails if a rebuild would change anything
//
// Steps: the four modes' CSS from Ant Design's own style generators, Vite's build, then a .gz and a .br copy of
// each text file of 1 KiB or more (the web process sends them as they are), and build-info.json: the source
// hash and every file's SHA-256.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliCompressSync, constants, gzipSync } from 'node:zlib';
import { build } from 'vite';
import { icons } from './icons.mjs';
import { sourceHash } from './srchash.mjs';

const ui = dirname(dirname(fileURLToPath(import.meta.url)));
const embed = join(ui, '..', 'internal', 'web', 'ui');
const check = process.argv.includes('--check');
const iconDir = join(ui, '..', 'internal', 'web', 'icons');

execFileSync(process.execPath, [join(ui, 'scripts', 'gen-antd-theme.cjs')], { stdio: 'inherit', env: { ...process.env, FW_QUIET: '1' } });
await build({ root: ui, logLevel: 'warn', configFile: join(ui, 'vite.config.ts') });

const dist = join(ui, 'build', 'dist');
const out = check ? mkdtempSync(join(tmpdir(), 'fw-ui-')) : embed;
if (!check) rmSync(embed, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
cpSync(dist, out, { recursive: true });

// The licences of the code the bundle carries: every package the lockfile installs for the UI itself (not the
// build tools), with its licence text, as licences.txt beside the page. NOTICE points here.
{
  const lock = JSON.parse(readFileSync(join(ui, 'package-lock.json'), 'utf8'));
  const parts = ['The Flintwall web interface carries code from these packages, under their own licences.\n'];
  for (const [key, p] of Object.entries(lock.packages).sort(([a], [b]) => (a < b ? -1 : 1))) {
    if (!key || p.dev || p.optional) continue;
    const name = key.replace(/^.*node_modules\//, '');
    const dir = join(ui, key);
    const lic = existsSync(dir) ? readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.(md|txt))?$/i.test(f)) : undefined;
    parts.push(`\n==== ${name} ${p.version}, ${p.license ?? 'no licence declared'}\n\n${lic ? readFileSync(join(dir, lic), 'utf8').replace(/\r\n/g, '\n').trim() : '(the package ships no licence file)'}\n`);
  }
  writeFileSync(join(out, 'licences.txt'), parts.join(''));
}

const files = (dir) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : [join(dir, e.name)]));
const TEXT = /\.(html|js|mjs|css|json|svg|txt|map)$/;
// What the page names on its first load is compressed whatever its size, so every file of the first load has its
// copies (a small shared runtime chunk among them); anything else from 1 KiB.
const index = readFileSync(join(out, 'index.html'), 'utf8');
const named = new Set([...index.matchAll(/(?:src|href)="\/([^"]+)"/g)].map((m) => join(out, m[1])));
for (const f of files(out)) {
  if (!TEXT.test(f) || (statSync(f).size < 1024 && !named.has(f))) continue;
  const body = readFileSync(f);
  const gz = gzipSync(body, { level: 9 });
  gz[9] = 255; // the header's operating system byte, "unknown", so the copy is the same built anywhere
  const br = brotliCompressSync(body, { params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: body.length } });
  // A copy is written only when it is smaller than the file: a chunk of a few dozen bytes (a one-line helper the
  // first load shares) compresses to more than it is, and the web process then sends the file itself. The bundle
  // test holds a missing copy to that.
  if (gz.length < body.length) writeFileSync(`${f}.gz`, gz);
  if (br.length < body.length) writeFileSync(`${f}.br`, br);
}
const sha = (f) => createHash('sha256').update(readFileSync(f)).digest('hex');
const rel = (f) => relative(out, f).split(sep).join('/');
const listing = Object.fromEntries(files(out).map((f) => [rel(f), sha(f)]).sort(([a], [b]) => (a < b ? -1 : 1)));
const info = { sources: sourceHash(ui), files: listing };
writeFileSync(join(out, 'build-info.json'), JSON.stringify(info, null, 1) + '\n');

// The site's icons, from the brand mark (scripts/icons.mjs), for the web process to serve on every page.
const madeIcons = icons(join(ui, '..'));
if (!check) {
  mkdirSync(iconDir, { recursive: true });
  for (const [n, b] of Object.entries(madeIcons)) writeFileSync(join(iconDir, n), b);
}

if (check) {
  for (const [n, b] of Object.entries(madeIcons)) {
    if (!existsSync(join(iconDir, n)) || !readFileSync(join(iconDir, n)).equals(b)) {
      console.error(`internal/web/icons/${n} is not what the brand mark makes: run node scripts/build.mjs and commit the result`);
      process.exit(1);
    }
  }
  const want = existsSync(join(embed, 'build-info.json')) ? JSON.parse(readFileSync(join(embed, 'build-info.json'), 'utf8')) : null;
  rmSync(out, { recursive: true, force: true });
  const same = want && JSON.stringify(want) === JSON.stringify(info);
  if (!same) {
    console.error('internal/web/ui is not what these sources build: run node scripts/build.mjs and commit the result');
    if (want) {
      for (const k of new Set([...Object.keys(want.files), ...Object.keys(info.files)])) if (want.files[k] !== info.files[k]) console.error(`  differs: ${k}`);
      if (want.sources !== info.sources) console.error('  differs: the source hash');
    }
    process.exit(1);
  }
  console.log('internal/web/ui is what these sources build');
} else {
  const total = Object.keys(listing).filter((k) => !/\.(gz|br)$/.test(k));
  console.log(`built ${total.length} files into internal/web/ui, sources ${info.sources.slice(0, 12)}`);
}

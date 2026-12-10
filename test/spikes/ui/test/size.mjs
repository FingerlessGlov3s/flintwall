// Compressed size of each production build, per file and per load stage.
// Stage 1 is what the HTML pulls in, found by reading the HTML. Stage 2 is the rest.
import { readdirSync, readFileSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { brotliCompressSync, constants, gzipSync } from 'node:zlib';

const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd', 'antd-naive', 'antd-runtime', 'antd-tanstack', 'mantine'];
const KB = (n) => +(n / 1024).toFixed(1);
const out = {};
for (const v of variants) {
  const root = join('dist', v);
  const html = readFileSync(join(root, `${v}.html`), 'utf8');
  const assets = readdirSync(join(root, 'assets')).filter((f) => statSync(join(root, 'assets', f)).isFile());
  const files = assets.map((f) => {
    const buf = readFileSync(join(root, 'assets', f));
    return {
      file: f.replace(/-[\w-]{8}\./, '.'),
      raw: buf.length,
      gzip: gzipSync(buf, { level: 9 }).length,
      brotli: brotliCompressSync(buf, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }).length,
      stage: html.includes(f) ? 1 : 2,
    };
  });
  const sum = (list, k) => list.reduce((a, b) => a + b[k], 0);
  const stage1 = files.filter((f) => f.stage === 1);
  const notProbe = files.filter((f) => !/probe/.test(f.file));
  out[v] = {
    totalGzipKB: KB(sum(files, 'gzip')),
    totalBrotliKB: KB(sum(files, 'brotli')),
    totalRawKB: KB(sum(files, 'raw')),
    withoutProbeGzipKB: KB(sum(notProbe, 'gzip')),
    stage1GzipKB: KB(sum(stage1, 'gzip')),
    stage1BrotliKB: KB(sum(stage1, 'brotli')),
    files: files.sort((a, b) => b.gzip - a.gzip).map((f) => ({ file: f.file, stage: f.stage, rawKB: KB(f.raw), gzipKB: KB(f.gzip), brotliKB: KB(f.brotli) })),
  };
  console.log(`\n${v}: total ${out[v].totalGzipKB} KB gzip, ${out[v].totalBrotliKB} KB brotli (${out[v].totalRawKB} KB raw); stage 1 ${out[v].stage1GzipKB} KB gzip; without the probe ${out[v].withoutProbeGzipKB} KB gzip`);
  out[v].files.forEach((f) => console.log(`  stage ${f.stage}  ${f.file.padEnd(28)} raw ${String(f.rawKB).padStart(8)}  gz ${String(f.gzipKB).padStart(7)}  br ${String(f.brotliKB).padStart(7)}`));
}
mkdirSync('test/results', { recursive: true });
writeFileSync('test/results/size.json', JSON.stringify(out, null, 2));

// Turns a results .jsonl into a table: median of run medians, lowest p5, highest worst.
import { readFileSync } from 'node:fs';
const file = process.argv[2] ?? 'test/results/fps.jsonl';
const rows = readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const med = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];
const groups = new Map();
for (const r of rows) {
  const k = `${r.suite}|${r.variant}|${r.label}`;
  if (!groups.has(k)) groups.set(k, []);
  groups.get(k).push(r);
}
console.log('suite | variant | case | runs | median fps | lowest p5 fps | avg fps | worst ms | % frames >17 ms | >33 ms per run | >50 ms per run | ticks per run | rows in DOM | CSP | errors');
for (const [k, g] of groups) {
  const [suite, variant, label] = k.split('|');
  const s = g.map((x) => x.stats);
  console.log([
    suite, variant, label, g.length,
    med(s.map((x) => x.medianFps)),
    Math.min(...s.map((x) => x.p5Fps)),
    med(s.map((x) => x.avgFps)),
    Math.max(...s.map((x) => x.worstMs)),
    med(s.map((x) => x.pctOver17ms)),
    med(s.map((x) => x.over33ms)),
    med(s.map((x) => x.over50ms)),
    med(s.map((x) => x.ticks)),
    Math.max(...s.map((x) => x.maxRowsInDom)),
    g.reduce((a, x) => a + (x.csp ?? 0), 0),
    g.reduce((a, x) => a + (x.errors ?? 0), 0),
  ].join(' | '));
}

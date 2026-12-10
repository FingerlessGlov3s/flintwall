// The build's inputs, as one hash: every file under ui/ but node_modules/, build/ and e2e/ and the unit tests
// (*.test.ts), sorted by path, each as "<path>\0<sha256 of its bytes with CRLF made LF>\n". The Go repo test
// (test/repo/uibundle_test.go) works out the same hash from the tree, with no Node, and compares it with the
// one the bundle was built from, so a change to the UI's sources without a rebuild fails the tests.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const SKIP_DIRS = new Set(['node_modules', 'build', 'e2e']);

export function inputs(root) {
  const out = [];
  const walk = (dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) {
        if (dir === root && SKIP_DIRS.has(e.name)) continue;
        walk(p);
      } else if (e.isFile() && !e.name.endsWith('.test.ts')) {
        out.push(relative(root, p).split(sep).join('/'));
      }
    }
  };
  walk(root);
  return out.sort();
}

export function sourceHash(root) {
  const h = createHash('sha256');
  for (const p of inputs(root)) {
    const body = readFileSync(join(root, p)).toString('latin1').replace(/\r\n/g, '\n');
    h.update(`${p}\0${createHash('sha256').update(Buffer.from(body, 'latin1')).digest('hex')}\n`);
  }
  return h.digest('hex');
}

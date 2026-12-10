import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// What the strict policy work bans in the sources (06-webui.md, Component framework): TextArea autoSize and
// Watermark set a style attribute the policy refuses, with no way to opt out; HTML from a string is never
// rendered (Security). The browser tour catches what runs; this catches what is written, before it runs.
const BANNED: [RegExp, string][] = [
  [/\bautoSize\b/, 'TextArea autoSize'],
  [/\bWatermark\b/, 'Watermark'],
  [/dangerouslySetInnerHTML/, 'HTML from a string'],
  [/\.(inner|outer)HTML\s*=/, 'HTML from a string'],
  [/insertAdjacentHTML/, 'HTML from a string'],
  [/\.setAttribute\(\s*['"]style['"]/, 'a style attribute'],
  [/\beval\(|new Function\(/, 'code from a string'],
];

export function findBanned(text: string): string[] {
  return BANNED.filter(([re]) => re.test(text)).map(([, why]) => why);
}

const sources = (d: string): string[] =>
  readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? sources(join(d, e.name)) : /\.tsx?$/.test(e.name) && !e.name.endsWith('.test.ts') ? [join(d, e.name)] : []));

describe('the sources keep to the strict policy', () => {
  it('use nothing the policy work bans', () => {
    const files = sources(join(import.meta.dirname));
    expect(files.length).toBeGreaterThan(10);
    const found = files.flatMap((f) => findBanned(readFileSync(f, 'utf8')).map((why) => `${f}: ${why}`));
    expect(found).toEqual([]);
  });
  it('finds each banned use (the control)', () => {
    expect(findBanned('<Input.TextArea autoSize />')).toEqual(['TextArea autoSize']);
    expect(findBanned("import { Watermark } from 'antd'")).toEqual(['Watermark']);
    expect(findBanned('<div dangerouslySetInnerHTML={{ __html: x }} />')).toEqual(['HTML from a string']);
    expect(findBanned('el.innerHTML = x')).toEqual(['HTML from a string']);
    expect(findBanned("el.setAttribute('style', 'x')")).toEqual(['a style attribute']);
    expect(findBanned('<Input.TextArea rows={4} />')).toEqual([]);
  });
});

// Build-time theme extraction for Ant Design under the strict CSP (06-webui.md, step 1 of the five).
// From the UI spike (test/spikes/ui), unchanged in method.
//
// antd/dist/antd.css can't be used as it stands: it scopes every token to a class
// named after a React useId from Ant Design's own build, and holds one theme only.
// So render Ant Design's real style generators once per theme and density, then
// split the result:
//
//   antd-base.css    every rule, with all custom properties taken out
//   antd-themes.css  only custom properties, once per theme and density, scoped
//                    to html[data-fw="<theme>-<density>"]
//
// A rule that differs between themes in anything other than a custom property
// would be wrong after a live switch, so the script reports those, and carries
// them into the themes file too.
const fs = require('node:fs');
const path = require('node:path');
const React = require('react');
const { extractStyle } = require('@ant-design/static-style-extract');
const { ConfigProvider, theme } = require('antd');
const tokens = require('../src/theme/tokens.json');

const COMBOS = [
  ['light', 'comfortable'],
  ['light', 'compact'],
  ['dark', 'comfortable'],
  ['dark', 'compact'],
];

function extract(themeName, density) {
  // Must match themeConfig in src/theme/theme.ts.
  const algorithm = [
    ...(themeName === 'dark' ? [theme.darkAlgorithm] : density === 'compact' ? [] : [theme.defaultAlgorithm]),
    ...(density === 'compact' ? [theme.compactAlgorithm] : []),
  ];
  // Must match themeConfig in src/theme/theme.ts too.
  const t = tokens[density];
  const token = { ...t.token, ...tokens[themeName].token, fontFamily: tokens.font };
  // A mode's own component tokens (a dark tab's colour, for its contrast) go over the density's.
  const components = { ...t.components };
  for (const [k, v] of Object.entries(tokens[themeName].components ?? {})) components[k] = { ...(components[k] ?? {}), ...v };
  return extractStyle((node) =>
    React.createElement(
      ConfigProvider,
      { theme: { algorithm, token, components, hashed: false, cssVar: { key: 'fw' } } },
      node,
    ),
  );
}

// A small CSS walker: enough for machine-generated CSS with no comments.
function parse(css, out = [], wrap = '') {
  let i = 0;
  while (i < css.length) {
    const open = css.indexOf('{', i);
    if (open < 0) break;
    const sel = css.slice(i, open).trim();
    let depth = 1;
    let j = open + 1;
    let inStr = null;
    for (; j < css.length && depth > 0; j++) {
      const c = css[j];
      if (inStr) {
        if (c === '\\') j++;
        else if (c === inStr) inStr = null;
      } else if (c === '"' || c === "'") inStr = c;
      else if (c === '{') depth++;
      else if (c === '}') depth--;
    }
    const body = css.slice(open + 1, j - 1);
    if (sel.startsWith('@layer') || sel.startsWith('@media') || sel.startsWith('@supports') || sel.startsWith('@container')) {
      parse(body, out, sel.startsWith('@layer') ? wrap : `${wrap}${sel}{`);
    } else {
      out.push({ wrap, sel, body });
    }
    i = j;
  }
  return out;
}

// Splits declarations on top-level semicolons, keeping strings and url() whole.
function declarations(body) {
  const out = [];
  let cur = '';
  let inStr = null;
  let paren = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (inStr) {
      cur += c;
      if (c === '\\') cur += body[++i] ?? '';
      else if (c === inStr) inStr = null;
      continue;
    }
    if (c === '"' || c === "'") inStr = c;
    if (c === '(') paren++;
    if (c === ')') paren--;
    if (c === ';' && paren === 0) {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
    } else cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

const close = (wrap) => '}'.repeat((wrap.match(/\{/g) || []).length);
const isVar = (d) => d.startsWith('--');
// `.fw.x-css-var` and `.fw` are scoped by the html attribute.
const scoped = (sel, attr) =>
  sel
    .split(/,(?![^(]*\))/)
    .map((s) => `html[data-fw="${attr}"] ${s.trim()}`)
    .join(',');

const outDir = path.join(__dirname, '../build/generated');
fs.mkdirSync(outDir, { recursive: true });

const parsed = {};
for (const [th, de] of COMBOS) parsed[`${th}-${de}`] = parse(extract(th, de));

const baseKey = 'light-comfortable';
const baseRules = parsed[baseKey];

// Index the base's non-variable declarations, to spot anything theme-dependent.
const ruleKey = (r) => `${r.wrap}|${r.sel}`;
const baseIndex = new Map();
for (const r of baseRules) {
  const k = ruleKey(r);
  baseIndex.set(k, (baseIndex.get(k) || '') + declarations(r.body).filter((d) => !isVar(d)).join(';'));
}

let base = '';
for (const r of baseRules) {
  if (r.sel.startsWith('@keyframes') || r.sel.startsWith('@font-face')) {
    base += `${r.wrap}${r.sel}{${r.body}}${close(r.wrap)}`;
    continue;
  }
  const decls = declarations(r.body).filter((d) => !isVar(d));
  if (decls.length) base += `${r.wrap}${r.sel}{${decls.join(';')}}${close(r.wrap)}`;
}

let themes = '';
const report = {};
for (const [attr, rules] of Object.entries(parsed)) {
  const nonVarDiff = new Map();
  const seen = new Map();
  for (const r of rules) {
    if (r.sel.startsWith('@keyframes') || r.sel.startsWith('@font-face')) continue;
    const k = ruleKey(r);
    seen.set(k, (seen.get(k) || '') + declarations(r.body).filter((d) => !isVar(d)).join(';'));
    const vars = declarations(r.body).filter(isVar);
    if (vars.length) themes += `${r.wrap}${scoped(r.sel, attr)}{${vars.join(';')}}${close(r.wrap)}`;
  }
  for (const [k, v] of seen) if ((baseIndex.get(k) ?? '') !== v) nonVarDiff.set(k, v);
  for (const r of rules) {
    if (!nonVarDiff.has(ruleKey(r)) || r.sel.startsWith('@keyframes')) continue;
    const decls = declarations(r.body).filter((d) => !isVar(d));
    if (decls.length) themes += `${r.wrap}${scoped(r.sel, attr)}{${decls.join(';')}}${close(r.wrap)}`;
  }
  report[attr] = { rules: rules.length, rulesWithNonVariableDifferences: nonVarDiff.size, sample: [...nonVarDiff.keys()].slice(0, 5) };
}

fs.writeFileSync(path.join(outDir, 'antd-base.css'), base);
fs.writeFileSync(path.join(outDir, 'antd-themes.css'), themes);
fs.writeFileSync(path.join(outDir, 'report.json'), JSON.stringify(report, null, 2));
if (!process.env.FW_QUIET) console.log(JSON.stringify(report, null, 2));
console.log(`base ${(base.length / 1024).toFixed(0)} KB, themes ${(themes.length / 1024).toFixed(0)} KB`);

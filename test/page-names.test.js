'use strict';

/*
 * Names the page has left behind, held gone over its syntax tree.
 *
 * Each was a feature removed rather than hidden: an opt-in for capabilities
 * that are not Supported, governance's experimental view actions, the
 * cross-repository code search, and an asset stamp the build no longer needs.
 * What would bring one back is code that names it -- a variable, a property,
 * a request's parameter, a stored key -- so every identifier and every string
 * in every module of apps/web/src is read for them. A comment may still tell
 * the story; it runs nothing.
 *
 * The files are parsed by the TypeScript compiler, so this reads no page text
 * (test/page-reads.test.js).
 */

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');

const PAGE = path.join(__dirname, '..', 'apps', 'web', 'src');

const GONE = Object.freeze({
  allowExperimental: 'only what is Supported is offered: there is no opt-in for anything less',
  'allow-experimental': 'only what is Supported is offered: there is no opt-in for anything less',
  GOVERNANCE_EXPERIMENTAL_VIEW_ACTIONS: 'governance offers what its capability allows, with no experimental actions of its own',
  applyGovernanceCapabilityBoundary: 'governance is gated as every other section is, by the capability interface',
  globalCodeSearch: 'the cross-repository search was removed, not hidden: nothing may still reach it',
  nvAssetVersion: 'assets are named by their content at build time, so the page carries no stamp',
  'data-nv-asset-version': 'assets are named by their content at build time, so the page carries no stamp'
});

/* Every source of the page: its scripts, modules and components. */
function pageFiles(dir = PAGE) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return pageFiles(full);
    return /\.(?:[cm]?js|tsx?)$/.test(entry.name) ? [full] : [];
  });
}

/* What a file names: its identifiers, and the text of its strings, templates and JSX. */
function namesIn(file, text) {
  const kind = /\.tsx$/.test(file) ? ts.ScriptKind.TSX : /\.ts$/.test(file) ? ts.ScriptKind.TS : ts.ScriptKind.JS;
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
  const found = [];
  const visit = node => {
    if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) found.push([node, node.text]);
    else if (ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) found.push([node, node.text]);
    else if (ts.isJsxText(node)) found.push([node, node.text]);
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found.map(([node, name]) => [source.getLineAndCharacterOfPosition(node.getStart()).line + 1, name]);
}

/* Where a file names something gone, and why it is. */
function violations(file, text) {
  const hits = [];
  for (const [line, name] of namesIn(file, text)) {
    for (const [gone, why] of Object.entries(GONE)) if (name.includes(gone)) hits.push(`${path.relative(PAGE, file)}:${line} names ${gone}: ${why}`);
  }
  return hits;
}

const checks = [];
const check = (name, run) => checks.push([name, run]);

check('no module of the page names what it has left behind', () => {
  const files = pageFiles();
  assert(files.length > 100, `the page's sources were not found (${files.length})`);
  assert.deepStrictEqual(files.flatMap(file => violations(file, fs.readFileSync(file, 'utf8'))), []);
});

check('a name is found as code names it, and a comment is not code', () => {
  const planted = text => violations(path.join(PAGE, 'planted.ts'), text).map(hit => hit.replace(/^planted\.ts:\d+ names /, '').replace(/:.*$/, ''));
  assert.deepStrictEqual(planted('const allowExperimental = true;'), ['allowExperimental']);
  assert.deepStrictEqual(planted("fetch('/api/capabilities?allow-experimental=1');"), ['allow-experimental']);
  assert.deepStrictEqual(planted('const q = `${base}&allow-experimental=${on}`;'), ['allow-experimental']);
  assert.deepStrictEqual(planted('settings.globalCodeSearch(query);'), ['globalCodeSearch']);
  assert.deepStrictEqual(planted('// globalCodeSearch was removed\n/* and allowExperimental with it */\nconst kept = 1;'), []);
  assert.deepStrictEqual(violations(path.join(PAGE, 'planted.tsx'), 'const node = <div data-nv-asset-version="7" />;').length, 1);
  assert.deepStrictEqual(violations(path.join(PAGE, 'planted.tsx'), 'const note = <p>Try globalCodeSearch here</p>;').length, 1, 'the text of a component is read too');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page names: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });

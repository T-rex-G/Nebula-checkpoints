'use strict';

/*
 * What the page has left behind, held gone over its syntax tree.
 *
 * Beside the account workspace the product once had a second page: a sign-in by a provider's token, an editor and a Git
 * workbench. It was removed, not hidden, and a part of it can come back only as code that names it:
 *
 *   - a package: the page is React and nothing else, so an editor, a Markdown reader or a 3D library is decided here first;
 *   - an address: the page asks the server for the account, its workspaces, its assets and its code security, and for
 *     nothing the retired page called;
 *   - a service worker: the page registers none, and the one an old visit left is retired by the server
 *     (test/retiring-service-worker.test.js);
 *   - a module that the page's one entry (account/account-main.ts) does not reach.
 *
 * A comment may still tell the story; it runs nothing. The files are parsed by the TypeScript compiler
 * (test/helpers/page-syntax.js), so this reads no page text (test/page-reads.test.js).
 */

const assert = require('node:assert/strict');
const path = require('node:path');
const { PAGE, pageFiles, parse, walk, where, ts } = require('./helpers/page-syntax');

const PACKAGES = new Set(['react', 'react-dom', 'react-dom/client']);
/* '/api/' alone is what an address the server gave is held to before it is asked. */
const ADDRESS = /^\/api\/($|account(?=[/?]|$)|workspaces\/|assets\/v1\/|code-security\/v1\/)/;
const ENTRY = 'account/account-main.ts';

/* What a module imports, for its types too, by the name it is written with. */
function importsOf(source) {
  const named = [];
  walk(source, node => {
    const from = ts.isImportDeclaration(node) || ts.isExportDeclaration(node) ? node.moduleSpecifier
      : ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword ? node.arguments[0] : null;
    if (from) named.push([from, ts.isStringLiteralLike(from) ? from.text : '(computed)']);
  });
  return named;
}

/* What a module names that the page has left behind; `text`, when given, stands in for what the file holds. */
function violations(file, text) {
  const source = parse(file, text);
  const hits = importsOf(source).filter(([, name]) => !name.startsWith('.') && !PACKAGES.has(name)).map(([node, name]) => `${where(source, node)} imports ${name}`);
  walk(source, node => {
    const words = ts.isStringLiteralLike(node) || ts.isTemplateHead(node) ? node.text : '';
    if (words.startsWith('/api/') && !ADDRESS.test(words)) hits.push(`${where(source, node)} asks ${words}`);
    if ((ts.isIdentifier(node) || ts.isStringLiteralLike(node)) && node.text === 'serviceWorker') hits.push(`${where(source, node)} names a service worker`);
  });
  return hits;
}

/* The page's modules that `entry` reaches, itself among them, as the page's paths. */
function reachedFrom(entry) {
  const seen = new Set();
  const pending = [path.join(PAGE, entry)];
  while (pending.length) {
    const file = pending.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    pending.push(...importsOf(parse(file)).filter(([, name]) => /^\..*\.tsx?$/.test(name)).map(([, name]) => path.resolve(path.dirname(file), name)).filter(to => to.startsWith(PAGE + path.sep)));
  }
  return [...seen].map(file => path.relative(PAGE, file));
}

const checks = [];
const check = (name, run) => checks.push([name, run]);

check('no module of the page names what it has left behind', () => {
  assert.deepEqual(pageFiles().flatMap(file => violations(file)), []);
});

check('what is left behind is found as code names it, and a comment is not code', () => {
  const planted = text => violations(path.join(PAGE, 'planted.tsx'), text).map(hit => hit.replace(/^planted\.tsx:\d+ /, ''));
  assert.deepEqual(planted("import { EditorView } from 'codemirror';\nexport { marked } from 'marked';\nconst three = import('three');"), ['imports codemirror', 'imports marked', 'imports three']);
  assert.deepEqual(planted("fetch('/api/login'); fetch(`/api/repo/${owner}/tree`); fetch('/api/accounts');"), ['asks /api/login', 'asks /api/repo/', 'asks /api/accounts']);
  assert.deepEqual(planted("const form = <form action=\"/api/oauth/start\" />;"), ['asks /api/oauth/start']);
  assert.deepEqual(planted("navigator.serviceWorker.register('/sw.js');"), ['names a service worker']);
  assert.deepEqual(planted("fetch('/api/account'); fetch('/api/account/session'); fetch(`/api/assets/v1/repositories/${id}`); path.startsWith('/api/');"), []);
  assert.deepEqual(planted("// fetch('/api/login')\n/* import 'codemirror' */\nimport { useState } from 'react';"), []);
});

check('every module of the page is reached from its one entry', () => {
  const files = pageFiles().map(file => path.relative(PAGE, file));
  const reached = new Set(reachedFrom(ENTRY));
  assert.ok(reached.size > 40, `the page's modules were not followed (${reached.size})`);
  assert.deepEqual(files.filter(file => !reached.has(file)).sort(), [], 'a module nothing reaches');
});

process.exitCode = 1;
for (const [name, run] of checks) {
  run();
  console.log(`ok - ${name}`);
}
console.log(`page names: ${checks.length} checks passed`);
process.exitCode = 0;

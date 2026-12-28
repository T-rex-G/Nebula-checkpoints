'use strict';
/*
 * What the server's composition root does, read from its syntax tree.
 *
 * The root (apps/api/src/main.ts and apps/api/src/composition) builds the
 * platform and the modules and registers their routes. What the composed
 * server does is asked of it by test/composition.test.js and the server
 * tests. What no request can show is held here instead, over the
 * root's syntax rather than its text, so a comment or a string that merely
 * mentions a name neither passes nor fails them:
 *
 *   - The root speaks to no provider itself. No string it holds names a
 *     provider's host or a Git, LFS or REST path: what is asked of a
 *     provider is the native control plane's to ask.
 *   - The root makes no keyed construction of its own. Every key is the
 *     settings', derived for its own purpose (KEY_PURPOSES); a hash, an HMAC,
 *     a cipher or a key derivation called here would be a key nobody derived.
 *   - Every failure answer the root hands a route is the central one,
 *     sendFailure, so a failure anywhere is answered with the public error
 *     body.
 *   - The root registers no route itself: a route's logic belongs in a module
 *     or the platform behind a registration function. And every registration
 *     function they export is called with the application: a route nothing
 *     mounts reads as served and serves nothing.
 *   - The entry stays short enough to read whole: 150 lines at most.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');

const ROOT = path.resolve(__dirname, '..');
const SOURCE = path.join(ROOT, 'apps', 'api', 'src');
const MAIN = path.join(SOURCE, 'main.ts');
const MAIN_LINE_LIMIT = 150;
const COMPOSITION = path.join(SOURCE, 'composition');
const files = [
  MAIN,
  ...fs.readdirSync(COMPOSITION).filter(name => name.endsWith('.ts')).sort().map(name => path.join(COMPOSITION, name))
];
assert(files.length > 2, 'the composition root must be found');

const KEYED = new Set(['createHmac', 'createHash', 'createCipheriv', 'createDecipheriv', 'createSign', 'createVerify', 'pbkdf2', 'pbkdf2Sync', 'scrypt', 'scryptSync', 'hkdf', 'hkdfSync']);
const ROUTE_VERB = /^(?:get|post|put|patch|delete|all)$/;
const PROVIDER_ENDPOINT = /\bgithub\.com\b|\bapi\.github\b|githubusercontent|\/info\/lfs\b|git-(?:receive|upload)-pack|\/repos\//i;

const endpoints = [];
const keyed = [];
const failures = [];
const routes = [];
const calledWithApp = new Set();
let handed = 0;
let entryLines = 0;
for (const file of files) {
  const source = ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  if (file === MAIN) entryLines = source.getLineAndCharacterOfPosition(source.end).line;
  const where = node => `${path.relative(ROOT, file)}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
  const visit = node => {
    if (ts.isCallExpression(node)) {
      const callee = ts.isPropertyAccessExpression(node.expression) ? node.expression.name : node.expression;
      if (ts.isIdentifier(callee) && KEYED.has(callee.text)) keyed.push(`${where(node)} calls ${callee.text}`);
      const on = ts.isPropertyAccessExpression(node.expression) ? node.expression.expression : null;
      if (on && ts.isIdentifier(on) && on.text === 'app' && ROUTE_VERB.test(callee.text) && ts.isStringLiteralLike(node.arguments[0])) routes.push(`${where(node)} registers ${callee.text} ${node.arguments[0].text}`);
      if (ts.isIdentifier(callee) && node.arguments[0] && ts.isIdentifier(node.arguments[0]) && node.arguments[0].text === 'app') calledWithApp.add(callee.text);
    }
    /* A failure answer handed over as `fail` must be the central one, by name. */
    const failing = node.name && ts.isIdentifier(node.name) && node.name.text === 'fail';
    if (failing && ts.isShorthandPropertyAssignment(node)) failures.push(`${where(node)} hands over its own fail`);
    if (failing && ts.isPropertyAssignment(node) && !(ts.isIdentifier(node.initializer) && node.initializer.text === 'sendFailure')) {
      failures.push(`${where(node)} hands over ${node.initializer.getText()} as fail`);
    }
    if (failing && (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node))) handed += 1;
    const literal = ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node);
    const specifier = node.parent && (ts.isImportDeclaration(node.parent) || ts.isExportDeclaration(node.parent));
    if (literal && !specifier && PROVIDER_ENDPOINT.test(node.text)) endpoints.push(`${where(node)} holds ${JSON.stringify(node.text)}`);
    ts.forEachChild(node, visit);
  };
  visit(source);
}

assert.deepEqual(endpoints, [], 'the composition root names no provider host or Git, LFS or REST path: provider exchanges are the native plane\'s');
assert.deepEqual(keyed, [], 'the composition root makes no keyed construction of its own: every key is the settings\', derived for its purpose');
assert.deepEqual(failures, [], 'every failure answer the composition root hands a route is the central sendFailure');
assert(handed > 0, 'and it does hand routes the central failure answer');
assert.deepEqual(routes, [], 'the composition root registers no route itself');
assert(entryLines > 0 && entryLines <= MAIN_LINE_LIMIT, `main.ts holds ${entryLines} lines, above the ${MAIN_LINE_LIMIT} the entry may hold: composition belongs in apps/api/src/composition`);

/* Every registration function the modules and the platform's HTTP layer export. */
const registrations = [];
(function walk(directory) {
  for (const item of fs.readdirSync(directory, { withFileTypes: true })) {
    const file = path.join(directory, item.name);
    if (item.isDirectory()) { walk(file); continue; }
    if (!/\/http\/.*\.ts$/.test(file)) continue;
    for (const statement of ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS).statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name && /^register[A-Z]/.test(statement.name.text)
        && (statement.modifiers || []).some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)) registrations.push([path.relative(ROOT, file), statement.name.text]);
    }
  }
})(SOURCE);
assert(registrations.length > 5, `the registration functions are found (${registrations.length})`);
assert.deepEqual(registrations.filter(([, name]) => !calledWithApp.has(name)), [], 'and the composition calls each of them with the application');

console.log('composition root: ok');

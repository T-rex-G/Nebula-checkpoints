'use strict';

/*
 * The ruleset digest moves when what the analyzer reports could, and not
 * otherwise (scripts/uranus-ruleset.js). Every move retires the audits kept
 * under the old digest from the merge gate and from coverage proofs, so a
 * move nothing behind it would cost each repository a fresh audit, and a
 * move missed would set two different analyzers' findings side by side.
 *
 * Edits are made in memory, through the digest's own reader: the tree is
 * never written.
 */

const assert = require('node:assert/strict');
const path = require('node:path');
const ts = require('typescript');
const { ENGINE } = require('../apps/api/src/modules/uranus/domain/audit-catalog.ts');
const { lockEntries, rulesetDigest, rulesetInputs } = require('../scripts/uranus-ruleset');

const root = path.resolve(__dirname, '..');
const real = file => ts.sys.readFile(file);
const relative = file => path.relative(root, file).split(path.sep).join('/');
/* The digest with one file read as `edit` would leave it. The edit must apply, or the check proves nothing. */
function digestAfter(name, edit) {
  const before = real(path.join(root, name));
  assert.equal(typeof before, 'string', `${name} exists`);
  const after = edit(before);
  assert.notEqual(after, before, `the edit to ${name} applies`);
  return rulesetDigest({ read: file => (relative(file) === name ? after : real(file)) });
}

const recorded = rulesetDigest();
assert.equal(ENGINE.ruleset, recorded, 'refresh the detector provenance with node scripts/uranus-ruleset.js --write');
assert.equal(rulesetDigest(), recorded, 'the digest is the same on every run');

/* ---- What it is taken over ------------------------------------------------------------------- */
{
  const inputs = rulesetInputs();
  const names = [...inputs.keys()];
  for (const required of [
    'apps/api/src/modules/uranus/application/audit-engine.ts',
    'apps/api/src/modules/uranus/application/audit-repository.ts',
    'apps/api/src/modules/uranus/application/audit-worker.ts',
    'apps/api/src/modules/uranus/domain/uranus-ts-analysis.ts',
    'apps/api/src/modules/uranus/domain/uranus-ts-return-summary.ts',
    'apps/api/src/modules/uranus/domain/uranus-return-summary.ts',
    'apps/api/src/modules/quasar/client/exposure-reader.ts',
    'apps/api/src/modules/quasar/domain/exposure-detection.ts',
    'apps/api/src/modules/kepler/domain/code-audit-policy.ts',
    'apps/api/src/modules/posture/domain/security-standards.ts',
    '.nvmrc', 'package-lock.json'
  ]) assert(names.includes(required), `the digest covers ${required}`);
  assert(!names.includes('apps/api/src/modules/uranus/domain/uranus-ruleset.ts'), 'the digest does not cover itself');
  assert.deepStrictEqual(names.filter(name => /^apps\/api\/src\/(?:modules\/[^/]+\/(?:index\.ts$|http\/)|composition\/|main\.ts$)/.test(name)), [],
    'no route, module index or composition is part of the analyzer');
  assert.deepStrictEqual(inputs.get('package-lock.json').split('\n').map(line => JSON.parse(line)[0]), ['node_modules/typescript'],
    'the lockfile counts for the packages the analyzer runs on, and no other');
  console.log(`  ok  the digest covers ${names.length - 2} sources of the analyzer, .nvmrc and its own locked packages`);
}

/* ---- What does not move it ------------------------------------------------------------------- */
const ENGINE_FILE = 'apps/api/src/modules/uranus/application/audit-engine.ts';
const SUMMARY_FILE = 'apps/api/src/modules/uranus/domain/uranus-ts-return-summary.ts';
for (const [what, name, edit] of [
  ['a comment', ENGINE_FILE, text => `/* A note for the next reader. */\n${text}`],
  ['a comment inside a function', SUMMARY_FILE, text => text.replace('  const capacity = 256;', '  // Admission stays bounded.\n  const capacity = 256;')],
  ['a reflow', ENGINE_FILE, text => text.replace('  return selectWith(entries, limits, POLICY_PATH, providerSkips);', '  return selectWith(\n    entries,\n    limits,\n    POLICY_PATH,\n    providerSkips\n  );\n\n')],
  ['an edit to a route', 'apps/api/src/modules/corona/http/recovery-routes.ts', text => `${text}\nexport const UNRELATED = 1;\n`],
  ['an edit to a session module', 'apps/api/src/modules/identity-access/application/session-security.ts', text => `${text}\nexport const UNRELATED = 1;\n`],
  ['the product version', 'package.json', text => text.replace(/"version": "[^"]+"/, '"version": "99.0.0"')],
  ['a test or build tool upgraded', 'package-lock.json', text => {
    const lock = JSON.parse(text);
    lock.packages['node_modules/eslint'] = { ...lock.packages['node_modules/eslint'], version: '99.0.0', integrity: 'sha512-unrelated' };
    return JSON.stringify(lock, null, 2);
  }]
]) assert.equal(digestAfter(name, edit), recorded, `${what} does not move the digest`);
console.log('  ok  a comment, a reflow, a route, a session module, the product version and a tool upgrade leave it');

/* ---- What does ------------------------------------------------------------------------------- */
for (const [what, name, edit] of [
  ['the engine\'s code', ENGINE_FILE, text => text.replace('  return selectWith(entries, limits, POLICY_PATH, providerSkips);', '  return selectWith(entries, LIMITS, POLICY_PATH, providerSkips);')],
  ['a bound of the semantic layer', SUMMARY_FILE, text => text.replace('  const capacity = 256;', '  const capacity = 257;')],
  ['a limit of the compiler project', 'apps/api/src/modules/uranus/domain/uranus-ts-project.ts', text => text.replace('const MAX_FILES = 192;', 'const MAX_FILES = 193;')],
  ['a type the decisions depend on', 'apps/api/src/modules/kepler/domain/code-audit-policy.ts', text => `${text}\nexport type Unrelated = { readonly widened: true };\n`],
  ['another module\'s decision', 'apps/api/src/modules/posture/domain/security-standards.ts', text => `${text}\nexport const ADDED = 1;\n`],
  ['the run time', '.nvmrc', text => text.replace(/\d+/, digits => String(Number(digits) + 1))],
  ['the compiler\'s version', 'package-lock.json', text => {
    const lock = JSON.parse(text);
    lock.packages['node_modules/typescript'] = { ...lock.packages['node_modules/typescript'], version: '5.9.4' };
    return JSON.stringify(lock, null, 2);
  }],
  ['the compiler\'s published contents', 'package-lock.json', text => {
    const lock = JSON.parse(text);
    lock.packages['node_modules/typescript'] = { ...lock.packages['node_modules/typescript'], integrity: 'sha512-replaced' };
    return JSON.stringify(lock, null, 2);
  }]
]) assert.notEqual(digestAfter(name, edit), recorded, `${what} moves the digest`);
console.log('  ok  the engine, a bound, a limit, a type, another module\'s decision, the run time and the compiler move it');

/* ---- The lock entries, found as npm finds them ------------------------------------------------- */
{
  const lock = JSON.stringify({ packages: {
    '': { dependencies: { a: '1' } },
    'node_modules/a': { version: '1.0.0', resolved: 'r-a', integrity: 'i-a', dependencies: { b: '2' }, optionalDependencies: { gone: '1' } },
    'node_modules/a/node_modules/b': { version: '2.0.0', resolved: 'r-b2', integrity: 'i-b2', dependencies: { c: '1' } },
    'node_modules/b': { version: '1.0.0', resolved: 'r-b1', integrity: 'i-b1' },
    'node_modules/c': { version: '1.0.0', resolved: 'r-c', integrity: 'i-c' },
    'node_modules/unused': { version: '1.0.0', resolved: 'r-u', integrity: 'i-u' }
  } });
  assert.deepStrictEqual(lockEntries(lock, new Set(['a'])).split('\n').map(line => JSON.parse(line)), [
    ['node_modules/a', '1.0.0', 'r-a', 'i-a'],
    ['node_modules/a/node_modules/b', '2.0.0', 'r-b2', 'i-b2'],
    ['node_modules/c', '1.0.0', 'r-c', 'i-c']
  ], 'a nested copy before the hoisted one, a hoisted one after, an optional dependency absent, nothing unused');
  assert.throws(() => lockEntries(lock, new Set(['missing'])), /missing is imported but package-lock.json does not lock it/);
}

console.log('uranus ruleset tests passed');

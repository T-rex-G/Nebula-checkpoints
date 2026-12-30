'use strict';

/*
 * The repository's canonical JSON: two forms, each written once.
 *
 *  - The stored form (apps/api/src/platform/values/stable-hash.ts): every
 *    object's keys sorted, an undefined member written as `undefined`, and no
 *    toJSON called. The scope key an account's rows are kept under is a digest
 *    of it, as the keys of earlier releases were, so it may never change.
 *  - The contract's form (packages/contracts/src/canonical-json.ts): a plain
 *    object's keys sorted at every depth, anything else left to
 *    JSON.stringify. The engine's ruleset holds it (scripts/uranus-ruleset.js).
 *
 * Pinned: the stored form against a second writing of it over an adversarial
 * corpus, the two forms' agreement on every ordinary JSON value and where they
 * part, a key an account's rows are under now, and that nobody
 * writes a third.
 */

const assert = require('assert/strict');
const fs = require('fs');
const path = require('path');
const ts = require('typescript');
const contract = require('../packages/contracts/src/canonical-json.ts');
const stored = require('../apps/api/src/platform/values/stable-hash.ts');
const { accountScopeKey } = require('../apps/api/src/modules/identity-access/index.ts');

const root = path.resolve(__dirname, '..');

/* The stored form, written a second time. */
function again(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(again).join(',')}]`;
  const members = [];
  for (const key of Object.keys(value).sort()) members.push(`${JSON.stringify(key)}:${again(value[key])}`);
  return `{${members.join(',')}}`;
}

/* ---- An adversarial corpus ------------------------------------------------- */

class Point {
  constructor() { this.y = 2; this.x = 1; }
}
const sparse = [1, , 3];
const nullPrototype = Object.assign(Object.create(null), { b: 1, a: [2, { d: 4, c: 3 }] });
const ownToJSON = { b: 1, toJSON() { return 'replaced'; } };
const inheritedToJSON = Object.assign(Object.create({ toJSON() { return 'inherited'; } }), { a: 1 });
const withGetter = { get g() { return 'got'; }, a: 1 };
const readJson = file => JSON.parse(fs.readFileSync(path.join(root, file), 'utf8'));
const corpus = [
  undefined, null, true, false, 0, -0, 1, -1.5, 1e21, 2 ** 53, NaN, Infinity, -Infinity,
  '', 'plain', 'quote " backslash \\ newline \n tab \t', '\u0000\u001f\u007f', '\u2028\u2029', '\u00e9 \u6f22 \ud83d\ude00', '\ud800 lone surrogate',
  [], [undefined], [null, undefined, () => 1], sparse, [[[]]], [1, [2, [3, { b: 1, a: 2 }]]],
  {}, { a: undefined }, { b: 2, a: 1 }, { 10: 1, 2: 2, a: 3, A: 4, _: 5, '': 6, '-1': 7 }, { \u00e9: 1, e: 2, z: 3, Z: 4 },
  { f() {}, s: Symbol('s'), a: 1 }, { [Symbol('k')]: 1, a: 1 },
  { nested: { z: { y: { x: [{ b: undefined, a: null }] } } } },
  new Date(0), { at: new Date(0) }, new Point(), { p: new Point() }, new Map([[1, 2]]), new Set([1]),
  Buffer.from('ab'), new Uint8Array([1, 2]), /re/g, new Error('e'), new String('boxed'), new Number(1), Object(true),
  nullPrototype, ownToJSON, { w: ownToJSON }, inheritedToJSON, withGetter,
  JSON.parse('{"__proto__": {"a": 1}, "b": 2}'),
  readJson('PUBLIC_ALPHA_PROVENANCE.json'), readJson('test/oracles/route-policy.json')
];
const show = value => {
  try { return JSON.stringify(value)?.slice(0, 80) ?? String(value); } catch { return Object.prototype.toString.call(value); }
};

/* ---- The stored form ------------------------------------------------------- */
for (const [index, value] of corpus.entries()) assert.strictEqual(stored.stableJson(value), again(value), `corpus[${index}] ${show(value)}`);
assert.strictEqual(stored.stableJson({ b: [undefined], a: undefined }), '{"a":undefined,"b":[]}',
  'the stored form writes an undefined member as `undefined`: it is not JSON, and it is what was stored');
assert.strictEqual(stored.stableJson(new Date(0)), '{}', 'and calls no toJSON');
/* What rows are kept under now: another key, and nobody finds their own. */
assert.strictEqual(accountScopeKey({ authority: 'example.clerk.accounts.dev', subject: 'user_fixture' }), 'ba45eb60d2ca3c5801de8b419a5d47e2926000d5210762e8a5bf5503d33c798c');

/* ---- The contract's form is the stored one on every ordinary JSON value ----- */

/* A value JSON can carry: objects that are plain, no undefined, function or symbol in them, and no key that reads as an index. */
function jsonThroughout(value) {
  if (value === null || ['string', 'boolean'].includes(typeof value)) return true;
  if (typeof value === 'number') return true;
  if (typeof value !== 'object') return false;
  if (Array.isArray(value)) return Array.from(value).every(jsonThroughout);
  const prototype = Object.getPrototypeOf(value);
  return (prototype === Object.prototype || prototype === null) && Object.keys(value).every(key => !/^\d+$/.test(key) && jsonThroughout(value[key]));
}
const plain = corpus.filter(jsonThroughout);
assert.ok(plain.length >= 25, `the agreement is shown on the corpus's plain values (${plain.length})`);
for (const value of plain) assert.strictEqual(contract.stableJson(value), stored.stableJson(value), `the forms differ on a plain value: ${show(value)}`);
/* Where they part: keys that read as indexes, which an object lists first in their own order; a member that is undefined; and an object that is not plain. */
assert.deepStrictEqual([contract.stableJson({ 10: 1, 2: 2 }), stored.stableJson({ 10: 1, 2: 2 })], ['{"2":2,"10":1}', '{"10":1,"2":2}']);
assert.strictEqual(contract.stableJson({ b: 1, a: undefined }), '{"b":1}');
assert.strictEqual(contract.stableJson(new Date(0)), '"1970-01-01T00:00:00.000Z"');
assert.strictEqual(contract.stableJson(new Point()), '{"y":2,"x":1}');
assert.strictEqual(stored.stableJson(new Point()), '{"x":1,"y":2}');

/* ---- One copy of each: a rule over the syntax tree -------------------------- */

/*
 * A copy of canonical JSON sorts an object's keys and writes each one:
 * `Object.keys(value).sort().map(key => ...)`, whose callback either writes
 * `JSON.stringify(key)` into a template or pairs `[key, ...]` for
 * Object.fromEntries. The rule is read from every program the server, the
 * page, the contracts and the tooling are made of.
 */
function writesSortedKeys(file) {
  const source = ts.createSourceFile(file, fs.readFileSync(path.join(root, file), 'utf8'), ts.ScriptTarget.Latest, true);
  const isMethodCall = (node, name) => ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === name;
  let found = false;
  const visit = node => {
    if (found) return;
    if (isMethodCall(node, 'map') && isMethodCall(node.expression.expression, 'sort')) {
      const keys = node.expression.expression.expression.expression;
      const callback = node.arguments[0];
      if (ts.isCallExpression(keys) && keys.expression.getText(source) === 'Object.keys' && callback && ts.isArrowFunction(callback) && callback.parameters.length === 1) {
        const key = callback.parameters[0].name.getText(source);
        const body = callback.body;
        const writesKey = ts.isTemplateExpression(body) && body.templateSpans.some(span => span.expression.getText(source) === `JSON.stringify(${key})`);
        const pairsKey = ts.isArrayLiteralExpression(body) && body.elements.length === 2 && body.elements[0].getText(source) === key;
        found = writesKey || pairsKey;
      }
    }
    if (!found) ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}
const programs = [];
const walk = directory => {
  for (const entry of fs.readdirSync(path.join(root, directory), { withFileTypes: true })) {
    const relative = `${directory}/${entry.name}`;
    if (entry.isDirectory()) {
      if (entry.name !== 'node_modules' && entry.name !== 'dist') walk(relative);
    } else if (/\.(?:ts|tsx|js)$/.test(entry.name)) {
      programs.push(relative);
    }
  }
};
for (const directory of ['apps', 'packages', 'src', 'scripts', 'ci']) walk(directory);
assert.deepStrictEqual(programs.filter(writesSortedKeys).sort(), [
  'apps/api/src/platform/values/stable-hash.ts',
  'packages/contracts/src/canonical-json.ts'
], 'canonical JSON is written in these two places, and nowhere else');
console.log('canonical JSON forms tests passed');

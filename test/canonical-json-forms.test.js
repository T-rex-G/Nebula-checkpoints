'use strict';

/*
 * The repository's canonical JSON: two forms, each written once per trust
 * domain, and every copy Phase G retired proven to have written the same
 * bytes over every value it hashed.
 *
 *  - The contract's form (packages/contracts/src/canonical-json.ts): a plain
 *    object's keys sorted at every depth, anything else left to
 *    JSON.stringify. Kepler's policies, audit chain and decisions are signed
 *    over it, and so are the security foundation's grants and CSRF tokens
 *    and the GitHub App's state tokens and its JWTs.
 *  - The stored form: every object's keys sorted, an undefined member written
 *    as `undefined`, and no toJSON called. The server's copy is in
 *    apps/api/src/platform/values/stable-hash.ts; stored event ids, evidence
 *    payload hashes, the session account merge, the control catalogue's
 *    hashes and the mutation coverage's batch ids are taken over it. The CI
 *    harnesses keep theirs in ci/alpha17-json.js, a directory the qualifier
 *    compares whole and that loads nothing from the product. The qualification
 *    tooling keeps its own in src/qualification-evidence.js. The three are held
 *    equal here on every value.
 *
 * What is pinned:
 *  - the seven retired copies of the stored form wrote what the kept ones
 *    write, on every value of an adversarial corpus. They were the same
 *    algorithm: an undefined member, a function, a Date, a class instance and
 *    an object with toJSON are written alike by all of them;
 *  - the two retired copies of a third form, the security foundation's and
 *    the GitHub App's (every object's keys sorted, then JSON.stringify), wrote
 *    what the contract writes on every value they were given: objects built
 *    from strings and numbers. That form differs from the contract only on a
 *    non-plain object, such as a Date or a class instance, and none of those
 *    values can hold one. The difference is shown, so the boundary of the proof
 *    is visible;
 *  - the bytes recorded before the copies were retired: every step-up scope's
 *    hash, a CSRF token, a step-up grant, a GitHub App state token, every
 *    control catalogue's hash, a mapping hash and a batch's ids.
 */

const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const ts = require('typescript');
const contract = require('../packages/contracts/src/canonical-json.ts');
const stored = require('../apps/api/src/platform/values/stable-hash.ts');
const ciJson = require('../ci/alpha17-json');
const evidence = require('../src/qualification-evidence');
const security = require('../apps/api/src/platform/authorization/security-foundation.ts');
const githubApp = require('../apps/api/src/modules/github-provider/client/github-app.ts');
const catalogue = require('../apps/api/src/modules/kepler/domain/control-catalog.ts');
const coverage = require('../apps/api/src/platform/mutation-gateway/mutation-coverage.ts');

const root = path.resolve(__dirname, '..');

/* ---- The retired copies, as they were written ---------------------------- */

/* The stored form as control-catalog.ts wrote it. */
function retiredCatalogue(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(retiredCatalogue).join(',')}]`;
  return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${retiredCatalogue(value[key])}`).join(',')}}`;
}

/*
 * The stored form as mutation-coverage.ts wrote it, and, letter for letter,
 * src/public-alpha-qualification.js, scripts/sign-restore-witness.js,
 * ci/provider-alpha17-common.js and ci/verify-alpha17-authorization.js.
 */
function retiredCoverage(value) {
  if (Array.isArray(value)) return `[${value.map(retiredCoverage).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${retiredCoverage(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/* The third form, as security-foundation.ts and github-app.ts wrote it. */
function retiredSorted(value) {
  const stable = item => {
    if (Array.isArray(item)) return item.map(stable);
    if (item && typeof item === 'object') return Object.fromEntries(Object.keys(item).sort().map(key => [key, stable(item[key])]));
    return item;
  };
  return JSON.stringify(stable(value));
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
  readJson('config/public-alpha-capabilities.json'), readJson('PUBLIC_ALPHA_PROVENANCE.json'),
  readJson('test/oracles/route-policy.json')
];
const show = value => {
  try { return JSON.stringify(value)?.slice(0, 80) ?? String(value); } catch { return Object.prototype.toString.call(value); }
};

/* ---- The stored form: one algorithm, wherever it is kept ------------------- */
for (const [index, value] of corpus.entries()) {
  const kept = stored.stableJson(value);
  assert.strictEqual(retiredCatalogue(value), kept, `the catalogue's copy differs on corpus[${index}] ${show(value)}`);
  assert.strictEqual(retiredCoverage(value), kept, `the coverage's copy differs on corpus[${index}] ${show(value)}`);
  assert.strictEqual(ciJson.stableJson(value), kept, `the CI harnesses' copy differs on corpus[${index}] ${show(value)}`);
  assert.strictEqual(evidence.stableJson(value), kept, `the qualification tooling's copy differs on corpus[${index}] ${show(value)}`);
}
assert.strictEqual(stored.stableJson({ b: [undefined], a: undefined }), '{"a":undefined,"b":[]}',
  'the stored form writes an undefined member as `undefined`: it is not JSON, and it is what was stored');
assert.strictEqual(stored.stableJson(new Date(0)), '{}', 'and calls no toJSON');

/* ---- The third form is the contract's on every value it was given ------------ */

/* A value whose objects are all plain: the only values on which the two forms are claimed to agree. */
function plainThroughout(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return true;
  if (seen.has(value)) return true;
  seen.add(value);
  if (!Array.isArray(value)) {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) return false;
  }
  return Object.keys(value).every(key => plainThroughout(value[key], seen));
}
let agreed = 0;
for (const [index, value] of corpus.entries()) {
  if (!plainThroughout(value)) continue;
  assert.strictEqual(contract.stableJson(value), retiredSorted(value), `the forms differ on a plain value: corpus[${index}] ${show(value)}`);
  agreed += 1;
}
assert.ok(agreed >= 30, `the agreement is shown on the corpus's plain values (${agreed})`);
/* Where they part, shown: on objects that are not plain, which no value either retired copy was given could hold. */
assert.strictEqual(contract.stableJson(new Date(0)), '"1970-01-01T00:00:00.000Z"');
assert.strictEqual(retiredSorted(new Date(0)), '{}');
assert.strictEqual(contract.stableJson(new Point()), '{"y":2,"x":1}');
assert.strictEqual(retiredSorted(new Point()), '{"x":1,"y":2}');

/* Every scope a step-up grant can be bound to, as the only function that builds them builds them. */
const context = { provider: 'github', identityKey: 'github:github.com:octocat' };
const requests = [
  ['repository.delete', { owner: 'Acme', repo: 'Demo' }, 'T7JYr74JlKzLLPKD4zJ_ZNEuaxLvas5ujz0AVU0Snnk'],
  ['governance.reset', { owner: 'acme', repo: 'demo' }, 'T7JYr74JlKzLLPKD4zJ_ZNEuaxLvas5ujz0AVU0Snnk'],
  ['branch.reset', { owner: 'acme', repo: 'demo', branch: 'main', targetSha: 'a'.repeat(40), expectedHeadSha: 'b'.repeat(40) }, 'rDD9mLKciEsJbRu_IkEyN_iv_B-og0z0g_xgNqaiG2A'],
  ['branch.reset', { owner: 'acme', repo: 'demo', branch: 'feature/x', targetSha: 'c'.repeat(40) }, '9P4T7kQGoT4dj2DRyNBTDt49uI0Ysl2TyXujoMUSVPQ'],
  ['pull.merge', { owner: 'acme', repo: 'demo', pullNumber: '17', method: 'SQUASH' }, 'TzeadsIDw7ENtqo-Jp91-SpBj7OPVW13YiI8gwycScY'],
  ['pull.merge', { owner: 'acme', repo: 'demo', pullNumber: 2147483647 }, 'lpQx3Wema8rcVE8eEIWweT6eAxc3fn_QOtk5JUErYtE'],
  ['sessions.revoke-others', {}, 'e3wkxoKH7ylK3vJKp8MHybo3wjOKmdniatsgMV0T1ok']
];
const scopes = [];
for (const [action, requested, recorded] of requests) {
  const { scope } = security.normalizeStepUpRequest(action, requested, context);
  for (const [key, member] of Object.entries(scope)) {
    assert.ok(typeof member === 'string' || typeof member === 'number', `${action} scope ${key} is a string or a number`);
  }
  assert.strictEqual(contract.stableJson(scope), retiredSorted(scope), `${action}: the scope's bytes`);
  assert.strictEqual(security.scopeHash(scope), recorded, `${action}: the scope hash recorded before the copy was retired`);
  scopes.push(scope);
}
for (const operation of [
  security.sensitiveOperationFor({ method: 'DELETE', path: '/api/repo/acme/demo', params: { owner: 'acme', repo: 'demo' }, ...context }),
  security.sensitiveOperationFor({ method: 'POST', path: '/api/repo/acme/demo/reset', params: { owner: 'acme', repo: 'demo' }, body: { branch: 'main', sha: 'd'.repeat(40) }, ...context }),
  security.sensitiveOperationFor({ method: 'PUT', path: '/api/repo/acme/demo/pulls/9/merge', params: { owner: 'acme', repo: 'demo', num: '9' }, body: {}, ...context }),
  security.sensitiveOperationFor({ method: 'POST', path: '/api/security/revoke-others', ...context })
]) {
  assert.strictEqual(contract.stableJson(operation.scope), retiredSorted(operation.scope), `${operation.action}: a route's scope`);
}
assert.strictEqual(security.scopeHash({}), crypto.createHash('sha256').update('{}').digest('base64url'), 'the empty scope a grant defaults to');

/* A token's payload, decoded: its bytes are what the retired copy wrote for the same claims. */
const payloadText = token => Buffer.from(token.split('.')[0], 'base64url').toString('utf8');
const bindings = { sessionBinding: 'session-nonce-1', identityKey: context.identityKey };
const csrf = security.createCsrfToken('csrf-secret', bindings, { now: 1700000000000, nonce: 'nonce-1' });
const grant = security.createStepUpGrant('step-secret', { ...bindings, action: 'pull.merge', scope: scopes[4], assurance: 'oauth-session' },
  { now: 1700000000000, nonce: 'nonce-2', jti: '00000000-0000-4000-8000-000000000001' });
const state = githubApp.createGithubAppState('state-secret', { purpose: 'install', ...bindings }, { now: 1700000000000, nonce: 'nonce-3' });
for (const [name, token] of [['CSRF token', csrf], ['step-up grant', grant], ['state token', state]]) {
  assert.strictEqual(payloadText(token), retiredSorted(JSON.parse(payloadText(token))), `the ${name}'s payload`);
}
assert.strictEqual(csrf, 'eyJleHAiOjE3MDAwMDE4MDAwMDAsImlhdCI6MTcwMDAwMDAwMDAwMCwiaWRlbnRpdHlLZXkiOiJnaXRodWI6Z2l0aHViLmNvbTpvY3RvY2F0Iiwia2luZCI6ImNzcmYiLCJub25jZSI6Im5vbmNlLTEiLCJzZXNzaW9uQmluZGluZyI6InNlc3Npb24tbm9uY2UtMSIsInYiOjF9.daBFlTMS3j_M--TbJJdi0P3Qa7nuYzk12T0Y4mep9Uk');
assert.strictEqual(grant, 'eyJhY3Rpb24iOiJwdWxsLm1lcmdlIiwiYXNzdXJhbmNlIjoib2F1dGgtc2Vzc2lvbiIsImV4cCI6MTcwMDAwMDMwMDAwMCwiaWF0IjoxNzAwMDAwMDAwMDAwLCJpZGVudGl0eUtleSI6ImdpdGh1YjpnaXRodWIuY29tOm9jdG9jYXQiLCJqdGkiOiIwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJraW5kIjoic3RlcC11cCIsIm5vbmNlIjoibm9uY2UtMiIsInNjb3BlSGFzaCI6IlR6ZWFkc0lEdzdFTnRxby1KcDkxLVNwQmo3T1BWVzEzWWlJOGd3eWNTY1kiLCJzZXNzaW9uQmluZGluZyI6InNlc3Npb24tbm9uY2UtMSIsInYiOjF9.dKAKWPaOHcXuP6-CmR2AXnsgkSPlfmFMLBb5M-iHF_w');
assert.strictEqual(state, 'eyJleHAiOjE3MDAwMDA2MDAwMDAsImlhdCI6MTcwMDAwMDAwMDAwMCwiaWRlbnRpdHlLZXkiOiJnaXRodWI6Z2l0aHViLmNvbTpvY3RvY2F0Iiwia2luZCI6ImdpdGh1Yi1hcHAtc3RhdGUiLCJub25jZSI6Im5vbmNlLTMiLCJwdXJwb3NlIjoiaW5zdGFsbCIsInNlc3Npb25CaW5kaW5nIjoic2Vzc2lvbi1ub25jZS0xIiwidiI6MX0.CPyy5-C7m5Ahamb7Ey9b-s6S91h_j_mNcTao9-dehow');
assert.deepStrictEqual(security.verifyStepUpGrant('step-secret', grant, { ...bindings, action: 'pull.merge', scope: scopes[4] }, { now: 1700000001000 }).scopeHash,
  'TzeadsIDw7ENtqo-Jp91-SpBj7OPVW13YiI8gwycScY', 'a grant issued before is verified after');

/* The GitHub App's JWT: a header and claims of strings and numbers, signed over the contract's bytes. */
const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwt = githubApp.createGithubAppJwt({ enabled: true, appId: 4242, privateKey }, { now: 1700000000000 });
const [header, claims] = jwt.split('.').map(part => Buffer.from(part, 'base64url').toString('utf8'));
assert.strictEqual(header, '{"alg":"RS256","typ":"JWT"}');
assert.strictEqual(claims, '{"exp":1700000540,"iat":1699999940,"iss":"4242"}');
assert.strictEqual(claims, retiredSorted(JSON.parse(claims)));

/* ---- The stored form's recorded hashes ------------------------------------- */
assert.deepStrictEqual(Object.fromEntries(Object.entries(catalogue)
  .filter(([name, value]) => /CONTROL_CATALOG$/.test(name) && value && typeof value === 'object')
  .map(([name, value]) => [name, value.hash])), {
  CONTROL_CATALOG: 'e1ba0c590fd091ebb90439855fea5d87a07a3ba5f1318e628edc792adf591775',
  LEGACY_CONTROL_CATALOG: '35c7b590067dac9623b8b5b0949d02323629ff8b2787bce4add5c89488a34198',
  TASK_14_CONTROL_CATALOG: '2ab4a3446671f84b62738833e510287208e11f07c53d627bf82f8a110bb73413',
  TASK_19_CONTROL_CATALOG: '5b549ed278f2cc6a72107128af01845dfbefc7319e429d17e1cab799484635b8',
  TASK_20_CONTROL_CATALOG: '3345662a42d84d1aef65f6d476e295a6fae3e329940cc16a3b3f4759058cb716',
  TASK_21_CONTROL_CATALOG: 'e53b0556c0c902e3067b5d97158e25b5174e9891cf49b03195019e35cf3f6331',
  TASK_22_CONTROL_CATALOG: '8f6d12e908da48c1c39e4e1e025bd16c22e02db3ab25e5da971a216b4c429c9b',
  TASK_23_CONTROL_CATALOG: '8fb3d7f5c4c9eaf52703c4936bca916f62c89ed95c4f9f95e0389bf60bb0b5a8'
}, 'every control catalogue\'s hash, as recorded before its copy was retired');
assert.strictEqual(catalogue.deriveControlMapping({ action: 'repository.delete' }).mappingHash,
  '6623bf037cc94d9571429243614006a00c98065455daadc871ae439d62240adf');
assert.deepStrictEqual(coverage.summarizeBatchItems('file.batch', [
  { path: 'a.txt', bytes: 3, mode: '100644' },
  { path: 'b/c.md', bytes: 0, deleted: false, note: null, gone: undefined }
]), {
  itemCount: 2,
  itemIds: ['afc5418fcae7d5af684ddc3984e5204a428c5890654f3ee0480049ec30ad272f', '8a8464997733029a4307509f905b9caeb54113e4103722db5b4b81a068260d60'],
  batchHash: '381b369ea8be4b5a42d4f6d9df47b99eb2c831d292e9a5e93e2fac281dc3b5fd'
}, 'a batch\'s ids and hash, an undefined member among them, as recorded before');

/* ---- One copy per trust domain: a rule over the syntax tree ----------------- */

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
  'ci/alpha17-json.js',
  'packages/contracts/src/canonical-json.ts',
  'src/qualification-evidence.js'
], 'canonical JSON is written in these four places, and nowhere else');
console.log('canonical JSON forms tests passed');

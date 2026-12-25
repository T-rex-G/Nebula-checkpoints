'use strict';

/*
 * The record of this repository's own build (scripts/qualification-record.js, ADR-127): it states what the checkout
 * states and nothing it did not see, each check rests on parts it names, and a change of the native core is no reason to
 * ask about the server again. That the service takes it as it is written is the native slice's to show.
 */
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { CHECKS, readArguments, recordOf } = require('../scripts/qualification-record.js');

/*
 * A commit of the test's own, with this tree's pins and a file for each part: a release archive, in which every test
 * runs as well, is no checkout and has no commit to ask (test/helpers/tracked-paths.js).
 */
const tree = path.join(__dirname, '..');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'qualification-record-'));
process.on('exit', () => fs.rmSync(root, { recursive: true, force: true }));
const git = (...args) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', '-c', 'user.name=test', '-c', 'user.email=test@example.test', ...args], { cwd: root, encoding: 'utf8' }).trim();
const parts = new Set(Object.values(CHECKS).flatMap(({ restsOn }) => restsOn).filter(({ kind }) => kind === 'source').map(({ name }) => name));
for (const file of ['package.json', 'deploy/genesis/Dockerfile']) fs.cpSync(path.join(tree, file), path.join(root, file));
for (const name of parts) {
  assert(fs.statSync(path.join(tree, name)).isDirectory(), `${name}/ is part of this tree`);
  fs.mkdirSync(path.join(root, name));
  fs.writeFileSync(path.join(root, name, 'part.txt'), name);
}
git('init', '-q');
git('add', '.');
git('commit', '-q', '-m', 'a release');

const outcomes = Object.fromEntries(Object.keys(CHECKS).map(key => [key, 'pass']));
const record = recordOf(root, { outcomes, observedAt: '2026-12-24T10:00:00Z' });
const partOf = ({ layer, kind, name }, { components } = record) => components.find(one => one.layer === layer && one.kind === kind && one.name === name);

assert.deepEqual([...parts].map(name => partOf({ layer: 'resolved', kind: 'source', name }).version), [...parts].map(name => git('rev-parse', `HEAD:${name}`)), 'each part as the commit has it');
assert.equal(partOf({ layer: 'declared', kind: 'npm', name: 'node' }).version, fs.readFileSync(path.join(tree, '.nvmrc'), 'utf8').trim());
assert.equal(partOf({ layer: 'installed', kind: 'npm', name: 'node' }).version, process.versions.node, 'the runtime that runs, and not the one declared');
assert.match(partOf({ layer: 'resolved', kind: 'image', name: 'node' }).version, /^sha256:[0-9a-f]{64}$/);
assert.match(partOf({ layer: 'declared', kind: 'toolchain', name: 'rust' }).version, /^\d+\.\d+\.\d+$/);
assert.match(record.revision, /^[0-9a-f]{40}$/);
/* Nobody looked at what is deployed, and it is said so, not left out and not taken from what was built. */
const deployed = { layer: 'deployed', kind: 'npm', name: 'node' };
assert.deepEqual([partOf(deployed).version, record.claims.at(-1).outcome], [null, 'unknown']);
const seen = version => recordOf(root, { outcomes: {}, node: '26.15.1', deployed: version });
assert.deepEqual([partOf(deployed, seen('26.15.0')).version, seen('26.15.0').claims.map(one => one.outcome)], ['26.15.0', ['fail']]);
assert.deepEqual(seen('26.15.1').claims.map(one => [one.key, one.outcome]), [['deployed.runtime', 'pass']]);

/* Every part is there once, every check rests on parts that are there, and the two halves rest on what is theirs. */
const keys = record.components.map(one => `${one.layer} ${one.kind} ${one.name}`);
assert.equal(new Set(keys).size, keys.length);
for (const claim of record.claims) for (const need of claim.restsOn) assert(partOf(need), `${claim.key} rests on ${need.layer} ${need.name}`);
const rests = key => record.claims.find(one => one.key === key).restsOn.map(one => one.name);
assert(!rests('server.tests').includes('native') && !rests('web.pages').includes('native'));
assert(!rests('native.tests').includes('node') && !rests('native.tests').includes('apps'));
assert(Buffer.byteLength(JSON.stringify(record)) < 32_768, 'it is within what the service takes');

assert.deepEqual(readArguments(['server.tests=pass', 'deployed=26.15.1']), { deployed: '26.15.1', outcomes: { 'server.tests': 'pass' } });
assert.deepEqual(readArguments([]), { deployed: null, outcomes: {} });
for (const wrong of ['server.tests', 'server.tests=ok', 'another=pass', 'server.tests=pass=fail', 'deployed=', 'toString=pass']) assert.throws(() => readArguments([wrong]), /is not one of/, wrong);

console.log('qualification record tests passed');

'use strict';

/*
 * A qualification record of this repository (NX-7, ADR-127): what a build of it is made of, read from the checkout, and
 * what was checked of it, as whoever ran the checks says. The owner adds it on the workspace's Assurance page, where
 * each result is asked about again when something it rests on changes. It asks nobody and changes nothing.
 *
 *   node scripts/qualification-record.js server.tests=pass native.tests=pass web.pages=pass > record.json
 *   node scripts/qualification-record.js deployed=26.15.1 > deployed.json
 *
 * A check that is not named is not claimed. What is deployed is said to be not observed unless `deployed` gives the
 * version of Node that somebody saw there. Run it with the runtime that made the checks, on the commit they were made of.
 */
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const OUTCOMES = Object.freeze(['pass', 'fail', 'unknown']);
const POLICY = Object.freeze({ id: 'release-gate', version: 1 });
const FRESH_DAYS = 30;
/* The trees a check may rest on: a change of any other is no reason to ask about it again. */
const TREES = Object.freeze(['apps', 'packages', 'native', 'db', 'test', 'scripts']);

const NODE = Object.freeze({ layer: 'installed', kind: 'npm', name: 'node' });
const DEPLOYED = Object.freeze({ layer: 'deployed', kind: 'npm', name: 'node' });
const RUST = Object.freeze({ layer: 'declared', kind: 'toolchain', name: 'rust' });
const tree = name => ({ layer: 'resolved', kind: 'source', name });
const CHECKS = Object.freeze({
  'server.tests': { title: 'The server\'s tests pass', scope: 'npm run test:unit, every program.', restsOn: [NODE, ...['apps', 'packages', 'db', 'test', 'scripts'].map(tree)] },
  'native.tests': { title: 'The native core\'s tests pass', scope: 'cargo test of the workspace, on PostgreSQL 16 and 17.', restsOn: [RUST, tree('native'), tree('db')] },
  'web.pages': { title: 'The workspace\'s pages do what their tests say', scope: 'The account workspace in a browser, on a desktop and a phone.', restsOn: [NODE, tree('apps'), tree('packages'), tree('test')] }
});
const DEPLOYED_CHECK = Object.freeze({ title: 'What is deployed runs the runtime that was checked', scope: 'The version of Node alone.', restsOn: [NODE, DEPLOYED] });

const git = (root, ...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();

/*
 * What the build is made of. A base image is named by its digest, as the Dockerfile pins it:
 * "FROM node:26.15.1-bookworm-slim@sha256:9180…" is read, "FROM scratch" is not.
 * https://regex101.com/?flavor=javascript&regex=%5EFROM%20%28node%7Crust%29%3A%28%5B0-9.%5D%2B%29%5B%5E%40%5Cs%5D*%40%28sha256%3A%5B0-9a-f%5D%7B64%7D%29&testString=FROM%20scratch
 */
const PINNED = /^FROM (node|rust):([0-9.]+)[^@\s]*@(sha256:[0-9a-f]{64})/gm;
function componentsOf(root, node, deployed) {
  const recipe = path.join('deploy', 'genesis', 'Dockerfile');
  const pins = new Map([...fs.readFileSync(path.join(root, recipe), 'utf8').matchAll(PINNED)].map(([, name, version, digest]) => [name, { version, digest }]));
  const declared = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).engines.node;
  return [
    { layer: 'declared', kind: 'npm', name: 'node', version: declared, foundIn: 'package.json, engines' },
    { layer: 'resolved', kind: 'image', name: 'node', version: pins.get('node')?.digest ?? null, foundIn: recipe },
    { ...NODE, version: node, foundIn: 'the runtime that made the checks' },
    { ...DEPLOYED, version: deployed, foundIn: deployed ? 'as seen by whoever wrote this record' : 'nobody looked at what is deployed' },
    { ...RUST, version: pins.get('rust')?.version ?? null, foundIn: recipe },
    ...TREES.map(name => ({ ...tree(name), version: git(root, 'rev-parse', `HEAD:${name}`), foundIn: `${name}/ at the commit` }))
  ];
}

/* The record of the commit checked out at `root`; `outcomes` names each check that was made, and `deployed` the version of Node seen there. */
function recordOf(root, { outcomes, observedAt = new Date().toISOString(), node = process.versions.node, deployed = null, artifact = null }) {
  const engine = { name: 'node', version: node, digest: null };
  const claim = (key, { title, scope, restsOn }, outcome) => ({ key, title, scope, outcome, engine, freshDays: FRESH_DAYS, restsOn });
  const seen = deployed === node ? 'pass' : 'fail';
  return {
    schema: 'nebulavisory.qualification/1', name: 'Nebulavisory release gate', revision: git(root, 'rev-parse', 'HEAD'), artifact, observedAt, policy: POLICY,
    components: componentsOf(root, node, deployed),
    claims: [
      ...Object.entries(outcomes).map(([key, outcome]) => claim(key, CHECKS[key], outcome)),
      claim('deployed.runtime', DEPLOYED_CHECK, deployed ? seen : 'unknown')
    ]
  };
}

/* "server.tests=pass" is a check and what it came to; "deployed=26.15.1" what was seen deployed. Anything else is refused. */
function readArguments(words) {
  const pairs = words.map(word => word.split('='));
  const wrong = pairs.find(([key, value, ...rest]) => rest.length || !value || !(key === 'deployed' || (Object.hasOwn(CHECKS, key) && OUTCOMES.includes(value))));
  if (wrong) throw new Error(`${wrong.join('=')} is not one of ${Object.keys(CHECKS).join(', ')} with ${OUTCOMES.join(', ')}, or deployed=<version>`);
  const { deployed = null, ...outcomes } = Object.fromEntries(pairs);
  return { deployed, outcomes };
}

function main() {
  /* A tree that was changed since is not the one its commit names. */
  const changed = git(ROOT, 'status', '--porcelain', '--untracked-files=no');
  if (changed) throw new Error('The checkout has changes that no commit holds, so no commit says what was checked');
  process.stdout.write(`${JSON.stringify(recordOf(ROOT, readArguments(process.argv.slice(2))), null, 2)}\n`);
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { CHECKS, readArguments, recordOf };

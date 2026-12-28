'use strict';

/*
 * The documents that this product hands to others, held to the official schema of their format (test/schemas/) and to what
 * no schema asks: a repository's packages as the plane writes them (native/apps/nv-control-plane/src/dependencies.rs is held
 * to the same fixture by its own test), and the product's own (scripts/sbom.js). The assessment as SARIF is held to its
 * schema case by case in test/assessment-export.test.js.
 *
 * CycloneDX's schema takes any text for the version and follows no reference. So asked here as well: the edition is the one of
 * config/standards.json; each reference names something of the document; each package URL names its component; what
 * a component needs is told, or said to be unknown; a list that was cut is not told as whole; a version that a manifest only
 * accepts is not told as the one that is used; a licence is an expression of ids of the SPDX list; and nothing is claimed that
 * nobody looked at. Then each of these is shown to catch the fault that it is there for.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { refusals } = require('./helpers/official-schemas');
const { standards } = require('../config/standards.json');
const { buildSbom } = require('../scripts/sbom');
const { enum: LICENCES } = require('./schemas/cyclonedx-1.7/spdx.schema.json');

const ROOT = path.join(__dirname, '..');
const EDITION = standards.find(({ id }) => id === 'cyclonedx').edition;
/* An exploitability statement, an inventory of cryptography and a range for a part that somebody else provides: 1.7 has a place for each, and nothing here has the evidence. */
const NEVER_CLAIMED = ['analysis', 'cryptoProperties', 'versionRange', 'isExternal'];

/* A package URL taken apart: "pkg:npm/%40scope/name@1.0.0" is @scope/name at 1.0.0, "pkg:npm/name" a name without a version. */
function packageUrl(text) {
  const [, name, version] = /^pkg:[a-z]+\/([^@?#]+)(?:@([^@?#+]+))?$/.exec(text) ?? [];
  return name ? [decodeURIComponent(name), version && decodeURIComponent(version)] : null;
}
/* The words of an expression that are no licence: "MIT OR (Apache-2.0 WITH LLVM-exception)" has none. What follows WITH is an exception, which the list does not have. */
const strangers = expression => expression.replace(/ WITH \S+/g, '').split(/[() ]+/).filter(word => word && !['AND', 'OR'].includes(word) && !LICENCES.includes(word));
const propertiesOf = one => Object.fromEntries((one.properties ?? []).map(({ name, value }) => [name, value]));
const allKeys = value => (value && typeof value === 'object' ? Object.entries(value).flatMap(([key, one]) => [key, ...allKeys(one)]) : []);

function problemsOf(bom) {
  const said = refusals('cyclonedx', bom);
  const ask = (holds, words) => { if (!holds) said.push(words); };
  const { components, dependencies = [], compositions = [], vulnerabilities = [], metadata } = bom;
  ask(bom.specVersion === EDITION, `it says to be of ${bom.specVersion}, and the edition in use is ${EDITION}`);
  ask(bom.$schema === `http://cyclonedx.org/schema/bom-${EDITION}.schema.json`, `it names the schema ${bom.$schema}`);
  ask(metadata.lifecycles?.length, 'it does not say at which stage it was made');

  const all = [metadata.component, ...components];
  const refs = [...all, ...vulnerabilities].map(one => one['bom-ref']);
  const known = new Set(refs);
  ask(known.size === refs.length, 'two of its parts have one bom-ref');
  const named = [
    ...dependencies.flatMap(({ ref, dependsOn = [] }) => [ref, ...dependsOn]),
    ...compositions.flatMap(one => [...(one.assemblies ?? []), ...(one.dependencies ?? [])]), ...vulnerabilities.flatMap(({ affects }) => affects.map(({ ref }) => ref))
  ];
  ask(named.every(ref => known.has(ref)), `it refers to ${named.find(ref => !known.has(ref))}, which it does not have`);

  const told = new Set([...dependencies.map(({ ref }) => ref), ...compositions.filter(one => one.aggregate === 'unknown').flatMap(one => one.dependencies ?? [])]);
  const untold = all.filter(one => !told.has(one['bom-ref']));
  ask(!untold.length, `of ${untold.length} of ${all.length} components it neither tells what they need nor says that this is unknown`);

  const { 'nebulavisory:components_listed': listed, 'nebulavisory:components_kept': kept } = propertiesOf(metadata);
  ask(listed === kept || compositions.every(one => one.aggregate !== 'complete'), `it holds ${kept} of ${listed} and calls that complete`);

  components.forEach(one => {
    const [name, version] = packageUrl(one.purl ?? '') ?? [];
    const own = [one.group, one.name].filter(Boolean).join('/');
    ask(one.purl === undefined || (name === own && version === one.version), `${one.purl} is not the package URL of ${own} at ${one.version}`);
    if (propertiesOf(one)['nebulavisory:source'] === 'range') {
      ask(one.version === undefined && propertiesOf(one)['nebulavisory:lowest_accepted_version'], `${own} is only declared by a range, and ${one.version} is told as its version`);
    }
    (one.licenses ?? []).flatMap(({ expression }) => (expression ? strangers(expression) : [])).forEach(word => ask(false, `the licence of ${own} has ${word}, which is no licence of the SPDX list`));
  });
  const claimed = new Set(allKeys(bom));
  NEVER_CLAIMED.forEach(key => ask(!claimed.has(key), `it has ${key}, for which there is no evidence`));
  return said;
}

/* Cargo's view of a workspace of one member, made up: `beside` writes its licence as crates once did, and `below` has build metadata in its version and no licence. */
const REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index';
const crate = (name, version, license, over = {}) => ({ id: name, name, version, license, source: REGISTRY, targets: [{ kind: ['lib'] }], ...over });
const cargo = {
  metadata: {
    workspace_members: ['ours'],
    packages: [crate('ours', '0.1.0', null, { source: null }), crate('beside', '1.0.0', 'MIT/Apache-2.0'), crate('below', '0.11.1+preview1', null)],
    resolve: { nodes: [{ id: 'ours', dependencies: ['beside'] }, { id: 'beside', dependencies: ['below'] }, { id: 'below', dependencies: [] }] }
  },
  tree: 'ours v0.1.0 (/ours)\nbeside v1.0.0\nbelow v0.11.1+preview1\n',
  lock: [['beside', '1.0.0'], ['below', '0.11.1+preview1']].map(([name, version]) => `[[package]]\nname = "${name}"\nversion = "${version}"\nchecksum = "${'a'.repeat(64)}"\n`).join('\n')
};

const plane = JSON.parse(fs.readFileSync(path.join(ROOT, 'test', 'fixtures', 'sbom', 'cyclonedx-1.7.json'), 'utf8'));
const product = buildSbom({ root: ROOT, cargo, commit: 'a'.repeat(40) });
const found = Object.entries({ 'a repository\'s, by the plane': plane, 'the product\'s own': product })
  .flatMap(([whose, bom]) => [...new Set(problemsOf(bom))].map(problem => `${whose}: ${problem}`));
assert.deepEqual(found, [], `what is handed out holds to CycloneDX ${EDITION}:\n${found.slice(0, 40).join('\n')}`);

/* ---- Each fault is caught ------------------------------------------------------------------------------------------- */
const changed = (bom, change) => { const copy = structuredClone(bom); change(copy); return problemsOf(copy).join('\n'); };
for (const [what, change, says] of [
  ['an edition that the schema itself lets through', bom => { bom.specVersion = '9.9'; }, /^it says to be of 9\.9/],
  ['an advisory about nothing of the document', bom => { bom.vulnerabilities[0].affects[0].ref = 'nowhere'; }, /it refers to nowhere/],
  ['a dependency on nothing of the document', bom => { bom.dependencies[0].dependsOn.push('nowhere'); }, /it refers to nowhere/],
  ['a reference given twice', bom => { bom.components[1]['bom-ref'] = bom.components[0]['bom-ref']; }, /one bom-ref/],
  ['a graph that ends without a word', bom => { bom.compositions = bom.compositions.filter(one => one.aggregate !== 'unknown'); }, /neither tells what they need/],
  ['a list that was cut, told as whole', bom => { bom.compositions[0].aggregate = 'complete'; }, /holds 3 of 4 and calls that complete/],
  ['another version in the package URL', bom => { bom.components[0].purl = 'pkg:npm/lodash@4.17.21'; }, /is not the package URL of lodash at 4\.17\.20/],
  ['the lowest version of a range as the version', bom => { bom.components[2].version = '4.17.1'; bom.components[2].purl += '@4.17.1'; }, /only declared by a range, and 4\.17\.1 is told/],
  ['a licence that is on no list', bom => { bom.components[0].licenses = [{ license: { id: 'NotAnSpdxId' } }]; }, /should be equal to one of the allowed values/],
  ['a statement that nobody made', bom => { bom.vulnerabilities[0].analysis = { state: 'not_affected' }; }, /it has analysis/],
  ['a field that the edition does not have', bom => { bom.components[0].resolved = true; }, /should NOT have additional properties/]
]) assert.match(changed(plane, change), says, what);
assert.deepEqual(refusals('sarif', { version: '2.1.0', runs: [{ results: [] }] }), ['.runs[0] should have required property \'tool\''], 'and SARIF\'s schema refuses a run without its tool');

console.log(`standards documents tests passed (CycloneDX ${EDITION}: ${plane.components.length} and ${product.components.length} components)`);

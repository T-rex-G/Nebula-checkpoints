'use strict';

/*
 * The NX-0 ledger (docs/architecture/mission/NX0_LEDGER.json) stays inspectable:
 * every obligation has one of the four statuses, every surface one of the four
 * dispositions, no id repeats, and nothing is retired without naming what must
 * exist first. A superseded obligation must say whose approval superseded it.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const ledger = JSON.parse(fs.readFileSync(path.join(ROOT, 'docs/architecture/mission/NX0_LEDGER.json'), 'utf8'));

assert.strictEqual(ledger.schemaVersion, 1);
assert.match(ledger.baseline.acceptedMain, /^[0-9a-f]{40}$/);
assert.ok(fs.existsSync(path.join(ROOT, ledger.readme)), 'the ledger names a readable companion document');

const STATUSES = new Set(['completed', 'pending', 'superseded-with-approval', 'unverified']);
assert.deepStrictEqual(new Set(ledger.obligationStatuses), STATUSES);
const obligationIds = new Set();
for (const item of ledger.obligations) {
  assert.ok(STATUSES.has(item.status), `${item.id} has status ${item.status}`);
  assert.ok(!obligationIds.has(item.id), `${item.id} appears twice`);
  obligationIds.add(item.id);
  assert.ok(Array.isArray(item.sources) && item.sources.length > 0, `${item.id} cites a source`);
  assert.ok(typeof item.nx === 'string' && item.nx.length > 0, `${item.id} maps to an NX increment`);
  if (item.status === 'superseded-with-approval') {
    assert.match(JSON.stringify(item), /approv/i, `${item.id} names the approval that superseded it`);
  }
}

const DISPOSITIONS = new Set(['retain', 'retire', 'refactor', 'defer']);
/* Surfaces keep the four; 'replace' is defined for capability rows only (below). */
assert.deepStrictEqual(new Set(Object.keys(ledger.dispositions)), new Set([...DISPOSITIONS, 'replace']));
const surfaceIds = new Set();
const tally = { retain: 0, retire: 0, refactor: 0, defer: 0 };
for (const row of ledger.surfaces) {
  assert.ok(DISPOSITIONS.has(row.disposition), `${row.id} has disposition ${row.disposition}`);
  assert.ok(!surfaceIds.has(row.id), `${row.id} appears twice`);
  surfaceIds.add(row.id);
  assert.ok(typeof row.location === 'string' && row.location.length > 0, `${row.id} has a location`);
  assert.ok(typeof row.current_behavior === 'string' && row.current_behavior.length > 0, `${row.id} says what it does now`);
  if (row.disposition !== 'retain') {
    assert.ok(typeof row.replacement_or_verification === 'string' && row.replacement_or_verification.length > 0,
      `${row.id} (${row.disposition}) names its replacement or verification`);
  }
  tally[row.disposition] += 1;
}

/*
 * Capability rows: each engine's capabilities against the asset-centric
 * architecture. Every engine is present, every disposition is one of five,
 * every location is a line of a file that exists, the target boundary speaks
 * asset.rs v2's own terms, nothing is active, and nothing that needs a GitHub
 * session is kept as it is.
 */
const ENGINES = new Set(['Uranus', 'Quasar', 'Pulsar', 'Kepler', 'Corona', 'Parallax', 'Neural']);
const CAPABILITY_DISPOSITIONS = new Set([...DISPOSITIONS, 'replace']);
const assetRs = fs.readFileSync(path.join(ROOT, 'native/crates/nv-authority/src/asset.rs'), 'utf8');
/* The variants of one asset.rs enum, as serde's kebab-case writes them: `CloudAccount` is "cloud-account". */
const variants = name => {
  const body = assetRs.match(new RegExp(`pub enum ${name} \\{([^}]*)\\}`));
  assert.ok(body, `asset.rs declares ${name}`);
  return new Set(body[1].split('\n').map(line => line.trim()).filter(line => /^[A-Z]\w*,$/.test(line))
    .map(line => line.slice(0, -1).replace(/(?<!^)([A-Z])/g, '-$1').toLowerCase()));
};
const KINDS = variants('AssetKind');
const PURPOSES = variants('Purpose');
const ACTIONS = variants('Action');
const STAGES = variants('Stage');
assert.deepStrictEqual(STAGES, new Set(['admission', 'pre-action', 'pre-publication']));

assert.ok(Array.isArray(ledger.capabilities) && ledger.capabilities.length > 0, 'the ledger holds capability rows');
const capabilityIds = new Set();
const engines = new Set();
for (const row of ledger.capabilities) {
  assert.ok(typeof row.id === 'string' && !capabilityIds.has(row.id), `${row.id} is named once`);
  capabilityIds.add(row.id);
  assert.ok(ENGINES.has(row.engine), `${row.id} names a known engine (${row.engine})`);
  engines.add(row.engine);
  for (const field of ['capability', 'current_behavior', 'rationale']) {
    assert.ok(typeof row[field] === 'string' && row[field].length > 0, `${row.id} has ${field}`);
  }
  assert.ok(CAPABILITY_DISPOSITIONS.has(row.disposition), `${row.id} has disposition ${row.disposition}`);
  assert.strictEqual(row.activation, 'not active', `${row.id} is not active`);
  assert.strictEqual(typeof row.depends_on_github_session, 'boolean', `${row.id} says whether it needs a GitHub session`);
  if (row.depends_on_github_session) assert.notStrictEqual(row.disposition, 'retain', `${row.id} needs a GitHub session and cannot be kept as it is`);

  const at = /^([^:\s]+):(\d+)$/.exec(row.location);
  assert.ok(at, `${row.id} cites one path:line (${row.location})`);
  const file = path.join(ROOT, at[1]);
  assert.ok(fs.existsSync(file), `${row.id} cites an existing file (${at[1]})`);
  assert.ok(Number(at[2]) >= 1 && Number(at[2]) <= fs.readFileSync(file, 'utf8').split('\n').length, `${row.id} cites a line of ${at[1]}`);

  const target = row.target_boundary;
  assert.ok(target && typeof target.via === 'string' && target.via.length > 0, `${row.id} names where it goes next`);
  assert.ok(target.asset_kind === null || KINDS.has(target.asset_kind), `${row.id} asset kind ${target.asset_kind}`);
  assert.ok(target.purpose === null || PURPOSES.has(target.purpose), `${row.id} purpose ${target.purpose}`);
  assert.ok(Array.isArray(target.actions) && target.actions.every(action => ACTIONS.has(action)), `${row.id} actions ${target.actions}`);
  assert.ok(Array.isArray(target.stages) && target.stages.every(stage => STAGES.has(stage)), `${row.id} stages ${target.stages}`);
  assert.strictEqual(typeof target.consent_and_approval, 'boolean', `${row.id} says whether consent and approval are needed`);
  /* What sends traffic to an asset is an active assessment, which needs consent and an approval besides control (asset.rs). */
  if (target.purpose === 'active-assessment' || target.actions.includes('probe')) {
    assert.ok(target.consent_and_approval, `${row.id} is an active assessment and needs consent and approval`);
  }
  if (row.disposition === 'replace') assert.ok(target.asset_kind !== null, `${row.id} is replaced on an asset's path`);
  if (row.disposition === 'retire') assert.strictEqual(target.asset_kind, null, `${row.id} retires and goes to no asset`);
}
assert.deepStrictEqual(engines, ENGINES, 'every engine is classified');

/*
 * A deferral names a concrete missing authority, data, qualification or resource, a safe fallback, and what the
 * user is shown; so does every parity row that is not delivered.
 */
const NEEDS = new Set(['authority', 'data', 'qualification', 'resource']);
const holdsPrerequisite = (id, need) => {
  assert.ok(need && NEEDS.has(need.kind), `${id} names the kind of prerequisite it lacks`);
  for (const field of ['what', 'fallback', 'user_state']) assert.ok(typeof need[field] === 'string' && need[field].length > 0, `${id} names its ${field}`);
};
for (const row of ledger.capabilities) if (row.disposition === 'defer') holdsPrerequisite(row.id, row.prerequisite);

/* What is cited in this tree is cited by a text the file holds, path#text. A line number does not stay true: eight of these had come to point at other code. */
const citesText = (id, cited) => {
  const at = /^([^#\s]+)#(.+)$/.exec(cited);
  assert.ok(at, `${id} cites path#text (${cited})`);
  const file = path.join(ROOT, at[1]);
  assert.ok(fs.existsSync(file) && fs.readFileSync(file, 'utf8').includes(at[2]), `${id} cites a text of ${at[1]} (${at[2]})`);
};

/* Parity rows: interaction and presentation, each citing what exists, and honest about what is carried. */
const citesLine = (id, cited) => {
  const at = /^([^:\s]+):(\d+)$/.exec(cited);
  assert.ok(at, `${id} cites one path:line (${cited})`);
  const file = path.join(ROOT, at[1]);
  assert.ok(fs.existsSync(file), `${id} cites an existing file (${at[1]})`);
  assert.ok(Number(at[2]) >= 1 && Number(at[2]) <= fs.readFileSync(file, 'utf8').split('\n').length, `${id} cites a line of ${at[1]}`);
};
const PARITY_STATUSES = new Set(Object.keys(ledger.parityBasis.statuses));
assert.deepStrictEqual(PARITY_STATUSES, new Set(['delivered', 'partial', 'deferred']));
assert.ok(Array.isArray(ledger.parity) && ledger.parity.length > 0, 'the ledger holds parity rows');
const parityIds = new Set();
for (const row of ledger.parity) {
  assert.ok(typeof row.id === 'string' && !parityIds.has(row.id) && !capabilityIds.has(row.id), `${row.id} is named once`);
  parityIds.add(row.id);
  assert.ok(['interaction', 'presentation'].includes(row.kind), `${row.id} is an interaction or a presentation`);
  assert.ok(PARITY_STATUSES.has(row.status), `${row.id} has status ${row.status}`);
  for (const field of ['area', 'behaviour', 'value', 'proof']) assert.ok(typeof row[field] === 'string' && row[field].length > 0, `${row.id} has ${field}`);
  citesLine(row.id, row.legacy);
  if (row.status === 'deferred') assert.strictEqual(row.genesis, null, `${row.id} is deferred and cites nothing delivered`);
  else citesText(row.id, row.genesis);
  if (row.status === 'delivered') assert.strictEqual(row.prerequisite, undefined, `${row.id} is delivered and waits on nothing`);
  else holdsPrerequisite(row.id, row.prerequisite);
}

/*
 * The state now, beside the record of December's middle, which stays as it was written. What is written, shown here, run
 * by CI, shown on the hosted service and switched on are five answers, and none is taken for another: a row that is built
 * cites its code and its tests, one that is not cites neither, and whatever is not served says what it lacks and whose that is.
 */
const ciJobs = new Set([...fs.readFileSync(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8').matchAll(/^ {2}([a-z][\w-]*):$/gm)].map(match => match[1]));
/* The job of ci.yml that runs a test, by where the test is: a job is named only for a test of its own. */
const JOBS = [[/^test\/e2e\/.+\.spec\.js$/, 'browser'], [/^test\/integration\//, 'integration'], [/^test\/[\w-]+\.test\.js$/, 'verify'],
  [/^native\/slice\//, 'native-slice'], [/\.rs$/, 'native'], [/^test\/site-probe-namespace\.test\.js$/, 'native']];
const jobsOf = tests => [...new Set(tests.flatMap(test => JOBS.filter(([where]) => where.test(test)).map(([, job]) => job)))].sort();
const HOSTED = new Set(['shown at 042', 'not shown', 'not known']);
const STATES = new Set(['suspended with the service', 'never deployed', 'off until approved', 'operator tool', 'withdrawn', 'research only', 'not built']);
assert.match(ledger.currentBasis.recordedOn, /^\d{4}-\d{2}-\d{2}$/);
assert.match(ledger.currentBasis.hostedCommit, /^[0-9a-f]{40}$/);
const currentIds = new Set();
for (const row of ledger.current) {
  assert.ok(typeof row.id === 'string' && !currentIds.has(row.id), `${row.id} is named once`);
  currentIds.add(row.id);
  for (const field of ['system', 'what', 'record']) assert.ok(typeof row[field] === 'string' && row[field].length > 0, `${row.id} has ${field}`);
  assert.ok(STATES.has(row.state) && HOSTED.has(row.hosted), `${row.id} is ${row.state}, hosted ${row.hosted}`);
  if (row.state === 'not built') {
    assert.deepStrictEqual([row.implemented, row.tests, row.ci, row.hosted], [null, [], [], 'not shown'], `${row.id} is not built and claims nothing`);
  } else {
    citesText(row.id, row.implemented);
    assert.ok(row.tests.length > 0 && row.tests.every(test => fs.existsSync(path.join(ROOT, test))), `${row.id} names tests that exist`);
    assert.ok(row.ci.every(job => ciJobs.has(job)), `${row.id} names jobs of ci.yml (${row.ci})`);
    assert.deepStrictEqual([...row.ci].sort(), jobsOf(row.tests), `${row.id} names the jobs that run its tests`);
    assert.ok(typeof row.switch === 'string' && row.switch.length > 0, `${row.id} says what turns it on`);
  }
  assert.ok(row.missing && NEEDS.has(row.missing.kind), `${row.id} names the kind of what it lacks`);
  for (const field of ['what', 'owner', 'gate']) assert.ok(typeof row.missing[field] === 'string' && row.missing[field].length > 0, `${row.id} names its ${field}`);
}
for (const system of [...ENGINES, 'Recall']) assert.ok(ledger.current.some(row => row.system === system), `${system} has a current row`);

console.log(`nx0 ledger tests passed (${ledger.obligations.length} obligations, ${ledger.surfaces.length} surfaces: ${
  Object.entries(tally).map(([name, value]) => `${value} ${name}`).join(', ')}; ${ledger.capabilities.length} capabilities; ${ledger.parity.length} parity rows)`);

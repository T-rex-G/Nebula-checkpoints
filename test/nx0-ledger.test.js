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

console.log(`nx0 ledger tests passed (${ledger.obligations.length} obligations, ${ledger.surfaces.length} surfaces: ${
  Object.entries(tally).map(([name, value]) => `${value} ${name}`).join(', ')}; ${ledger.capabilities.length} capabilities)`);

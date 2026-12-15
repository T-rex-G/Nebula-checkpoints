'use strict';

/*
 * The capability document a deployment serves, against what its routes do
 * (NX-2 closure, A2/A3). No database.
 *
 *   - What is withdrawn is what the delta reports not offered, and only that,
 *     plus `recovery.write`, the ledger's deferred repository writes.
 *   - Every route that checks a retired feature is retired in the route
 *     table, so in every profile; every route that checks `recovery.write`
 *     is one of the ledger's deferred writes, and checks it before anything
 *     that could reach a provider.
 *   - The served document withdraws each one in every provider and profile,
 *     leaves every other feature as the release document has it, and leaves
 *     the release document itself as alpha.17 qualified it. The guard refuses
 *     a withdrawn feature, and an older page's caps read it as off.
 *   - Where accounts sign in, every feature is withdrawn: the projection an
 *     anonymous caller or an older page reads offers nothing.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const registry = require('../src/capability-registry.js');
const { WITHDRAWN_CAPABILITIES, NOT_CONNECTED, withdrawEveryCapability } = require('../apps/api/src/composition/withdrawn-capabilities.ts');
const { loadCapabilities } = require('../apps/api/src/composition/configuration.ts');
const { ACCOUNT_ROUTE_TABLE } = require('../apps/api/src/composition/account-route-table.ts');
const { currentRoutePolicy } = require('./oracles/current-route-policy');

const root = path.join(__dirname, '..');
const releaseFile = path.join(root, 'config', 'public-alpha-capabilities.json');
const release = registry.loadCapabilityDocument(releaseFile);
const delta = require('../docs/architecture/mission/NX2_RETIREMENT_DELTA.json');
const ledger = require('../docs/architecture/mission/NX0_LEDGER.json');
const HELD = 'recovery.write';
const key = rule => `${rule.method} ${rule.path}`;

/* ---- What is withdrawn ----------------------------------------------------------------------- */
const retiredFeatures = Object.keys(WITHDRAWN_CAPABILITIES).filter(feature => feature !== HELD).sort();
/* Kept offered, with why: a delta capability row whose feature also gates a read the GitHub profile still serves. */
const KEPT = Object.freeze({ lfs: 'reading LFS objects through the raw route; the upload that also checks it is retired by the route table' });
const notOffered = delta.rows.filter(row => row.surface === 'capability').map(row => row.id.split('/').pop()).sort();
assert.deepEqual(retiredFeatures, notOffered.filter(feature => !Object.hasOwn(KEPT, feature)), 'the retired features are the delta\'s capability rows, but those kept');
for (const feature of Object.keys(KEPT)) {
  assert(notOffered.includes(feature), `${feature} is kept, so it must be a delta row`);
  assert(!Object.hasOwn(WITHDRAWN_CAPABILITIES, feature), `${feature} is not withdrawn`);
}
assert(Object.hasOwn(WITHDRAWN_CAPABILITIES, HELD), 'the deferred repository writes are held');
for (const feature of retiredFeatures) assert.equal(release.providers.github['hosted-alpha'][feature][0], 'Supported', `${feature} is one the release offered`);
assert(!Object.hasOwn(release.providers.github['hosted-alpha'], HELD), `${HELD} is new: the release document never offered it`);

/* ---- Against the routes ---------------------------------------------------------------------- */
{
  const routes = currentRoutePolicy(root).sequence.filter(entry => entry.kind === 'route' && entry.path.startsWith('/api'));
  const decided = new Map(ACCOUNT_ROUTE_TABLE.map(rule => [key(rule), rule.decision]));
  const checking = feature => routes.filter(route => route.guards.includes(`capabilityAccess('${feature}')`));
  /*
   * The scanner's status is read by an older page's overview and Neural map
   * as well as its upload panel, and that page already reads a refusal. It is
   * not retired: its guard checks upload-security, which is withdrawn, so it
   * refuses in the GitHub profile, and the route policy refuses it where
   * accounts sign in.
   */
  const REFUSED_BY_GUARD = new Set(['GET /api/security/scanner-status']);
  let gated = 0;
  for (const feature of retiredFeatures) {
    for (const route of checking(feature)) {
      gated += 1;
      if (REFUSED_BY_GUARD.has(key(route))) {
        assert.equal(decided.get(key(route)), 'provider-session', `${key(route)} is refused where accounts sign in`);
        continue;
      }
      assert.equal(decided.get(key(route)), 'retired', `${key(route)} checks ${feature}, so it is retired in every profile`);
    }
  }
  assert(gated > REFUSED_BY_GUARD.size, 'the retired features gate routes');

  const held = checking(HELD);
  const deferred = ledger.surfaces.filter(row => row.surface === 'route' && row.disposition === 'defer' && row.provider_write && row.provider_write !== 'none');
  const heldKeys = held.map(key).sort();
  assert.deepEqual(heldKeys, [
    'POST /api/repo/:owner/:repo/reset', 'POST /api/repo/:owner/:repo/restore', 'POST /api/repo/:owner/:repo/restore-paths',
    'POST /api/repo/:owner/:repo/restore-refs', 'POST /api/repo/:owner/:repo/revert'
  ], 'the held routes are the repository writes of restore, reset and revert');
  for (const route of held) {
    assert(deferred.some(row => row.id === key(route)), `${key(route)} is a deferred provider write in the ledger`);
    const at = name => route.guards.findIndex(guard => guard.startsWith(name));
    assert(at(`capabilityAccess('${HELD}')`) < at('mutationContext('), `${key(route)} checks ${HELD} before its mutation context`);
    assert(at(`capabilityAccess('${HELD}')`) < at('auth'), `${key(route)} checks ${HELD} before the provider's own authorization`);
    assert(at('providerSessionAccess') === 0, `${key(route)} is still guarded by its session first`);
  }
  assert.equal(checking('recovery').filter(route => route.method !== 'GET' && /restore$|restore-paths$|reset$|restore-refs$|revert$/.test(route.path)).length, 0,
    'no repository write is left under recovery');
}

/* ---- The served document --------------------------------------------------------------------- */
{
  const before = fs.readFileSync(releaseFile, 'utf8');
  const served = loadCapabilities(root, {}).capabilityDocument;
  assert.equal(fs.readFileSync(releaseFile, 'utf8'), before, 'the release document is not written');
  assert(Object.isFrozen(served) && Object.isFrozen(served.providers.github['hosted-alpha']), 'the served document is frozen');
  for (const [provider, profiles] of Object.entries(served.providers)) {
    for (const [deployment, features] of Object.entries(profiles)) {
      for (const [feature, reason] of Object.entries(WITHDRAWN_CAPABILITIES)) {
        assert.deepEqual(features[feature], ['Unavailable', 'Unavailable', reason], `${provider}/${deployment}/${feature} is withdrawn`);
      }
      for (const [feature, tuple] of Object.entries(release.providers[provider][deployment])) {
        if (!Object.hasOwn(WITHDRAWN_CAPABILITIES, feature)) assert.deepEqual(features[feature], tuple, `${feature} is as the release has it`);
      }
    }
  }
  const context = { provider: 'github', authority: 'github.com', deployment: 'hosted-alpha' };
  for (const feature of Object.keys(WITHDRAWN_CAPABILITIES)) {
    assert.throws(() => registry.assertCapabilityAvailable(served, { ...context, feature }),
      error => error.code === 'PROVIDER_CAPABILITY_UNAVAILABLE' && error.status === 409, `the guard refuses ${feature}`);
  }
  assert.equal(registry.assertCapabilityAvailable(served, { ...context, feature: 'recovery' }).status, 'Supported', 'comparing and previewing snapshots stay offered');
  assert.equal(registry.assertCapabilityAvailable(served, { ...context, feature: 'code-audit' }).status, 'Supported');
  for (const feature of Object.keys(KEPT)) assert.equal(registry.assertCapabilityAvailable(served, { ...context, feature }).status, 'Supported', `${feature} stays offered`);
  const caps = registry.legacyCapsFor(served, context);
  const legacyRetired = Object.entries(registry.legacyCapsFor(release, context)).filter(([name, on]) => on && !caps[name]).map(([name]) => name);
  assert(legacyRetired.length > 0, 'an older page reads the retired features as off');
  const projection = registry.projectCapabilities(served, context);
  for (const feature of Object.keys(WITHDRAWN_CAPABILITIES)) assert.equal(projection.features[feature].status, 'Unavailable', `${feature} is projected Unavailable`);
  assert.throws(() => registry.withdrawCapabilities(release, { 'Not A Feature': 'x' }), /invalid capability feature/, 'a malformed withdrawal is refused');
}

/* ---- Where accounts sign in ------------------------------------------------------------------ */
{
  const served = withdrawEveryCapability(loadCapabilities(root, {}).capabilityDocument);
  const projection = registry.projectCapabilities(served, { provider: 'github', authority: 'github.com', deployment: 'hosted-alpha' });
  const features = Object.values(projection.features);
  assert.equal(features.length, Object.keys(served.providers.github['hosted-alpha']).length, 'every feature is still described');
  assert(features.every(feature => feature.status === 'Unavailable' && feature.evidenceState === 'Unavailable' && feature.reason === NOT_CONNECTED),
    'and none is offered: no GitHub account is connected where accounts sign in');
  assert(Object.values(registry.legacyCapsFor(served, { provider: 'github', authority: 'github.com', deployment: 'hosted-alpha' })).every(on => on === false),
    'an older page\'s caps are all off');
}

/* Every profile serves these words, and the 410 a retired route answers: none names a page one profile lacks (C2). */
{
  const { ROUTE_RETIRED } = require('../apps/api/src/http/pipeline/account-route-policy.ts');
  for (const words of [...Object.values(WITHDRAWN_CAPABILITIES), ROUTE_RETIRED.detail, ROUTE_RETIRED.error]) {
    assert.doesNotMatch(words, /\/workspace\b/, `served in the GitHub profile too, so it names no /workspace: ${words}`);
  }
}

console.log(`withdrawn capability tests passed (${retiredFeatures.length} retired, 1 held)`);

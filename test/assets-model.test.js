'use strict';

/*
 * Connected assets as the workspace shows them (apps/web/src/features/assets/assets-model.ts):
 *
 *   - the overview is read only as the asset service writes it: anything
 *     malformed is not an overview, never an empty one;
 *   - the installation flow is followed only to an absolute web address;
 *   - every connection state, reason and flow outcome is said in words, and a
 *     reason with no words is shown as recorded, never dropped;
 *   - the outcome is taken out of the address with the rest of it kept;
 *   - repositories sit under the connection they came through, and only a
 *     listed repository of a verified connection can be selected;
 *   - a refusal is said in the envelope's words, the three conflicts over a
 *     repository are explained, and GitHub not answering is said as that;
 *   - an answer that there is nothing here for this reader is told from a read
 *     that failed: only after the first is what was shown taken away.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const model = require('../apps/web/src/features/assets/assets-model.ts');

const {
  CONNECTION_STATES, OUTCOMES, readOverview, readStart, readVerified, stateLabel, stateSentence, reasonText, proofText, canAct, outcomeOf,
  groupByConnection, toggleOf, noToggleText, selectedRepositories, failureText, codeOf, isNothingHere, togglePath, connectionPath, accountKindLabel, selectionLabel, presenceLabel
} = model;

const connection = (over = {}) => ({
  connectionId: '0b9d6f2a-1c3e-4a5b-8c7d-9e0f1a2b3c4d', provider: 'github', installationId: 4242, accountLogin: 'acme', accountKind: 'Organization',
  repositorySelection: 'selected', state: 'verified', reason: '', verifiedAt: '2026-12-15T09:00:00.000Z', proofFresh: true, ...over
});
const repository = (over = {}) => ({
  assetId: '5c1e2d3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f', connectionId: connection().connectionId, fullName: 'acme/api', defaultBranch: 'main',
  private: true, presence: 'listed', selected: false, authorityId: null, ...over
});
const body = (over = {}) => ({ provider: { name: 'github', app: 'nebulavisory' }, connections: [connection()], repositories: [repository()], ...over });

/* Read as written. */
assert.deepEqual(readOverview(body()), body());
assert.deepEqual(readOverview(body({ connections: [], repositories: [] })), { provider: { name: 'github', app: 'nebulavisory' }, connections: [], repositories: [] },
  'an empty overview is an empty overview');
assert.deepEqual(readOverview(body({ repositories: [repository({ selected: true, authorityId: 'a1' })] })).repositories[0].authorityId, 'a1');
assert.equal(readOverview(body({ connections: [connection({ verifiedAt: null, state: 'pending' })] })).connections[0].verifiedAt, null);
const malformed = [
  null, [], 'overview', {}, body({ provider: null }), body({ provider: { name: 'gitlab', app: 'x' } }), body({ provider: { name: 'github' } }),
  body({ connections: null }), body({ repositories: {} }),
  body({ connections: [connection({ state: 'connected' })] }), body({ connections: [connection({ proofFresh: 'yes' })] }),
  body({ connections: [connection({ verifiedAt: 7 })] }), body({ connections: [connection({ installationId: -1 })] }),
  body({ connections: [connection({ connectionId: '' })] }), body({ connections: [connection({ reason: null })] }),
  body({ repositories: [repository({ presence: 'gone' })] }), body({ repositories: [repository({ private: 'no' })] }),
  body({ repositories: [repository({ authorityId: 3 })] }), body({ repositories: [repository({ fullName: '' })] }),
  body({ connections: [connection(), 'second'] })
];
for (const [at, one] of malformed.entries()) assert.equal(readOverview(one), null, `malformed overview ${at} is not an overview`);

/* The installation flow is followed only to an absolute web address. */
assert.equal(readStart({ location: 'https://github.com/apps/nebulavisory/installations/new?state=abc' }), 'https://github.com/apps/nebulavisory/installations/new?state=abc');
assert.equal(readStart({ location: 'http://127.0.0.1:9100/apps/sim/installations/new?state=abc' }), 'http://127.0.0.1:9100/apps/sim/installations/new?state=abc',
  'a test deployment names its stand-in');
for (const refused of [{ location: 'javascript:alert(1)' }, { location: '/apps/x' }, { location: '//github.com/x' }, { location: '' }, {}, null, { location: 7 }]) {
  assert.equal(readStart(refused), null, `${JSON.stringify(refused)} is not followed`);
}
assert.deepEqual(readVerified({ state: 'stale', reason: 'installation_suspended' }), { state: 'stale', reason: 'installation_suspended' });
assert.deepEqual(readVerified({ state: 'verified', reason: null }), { state: 'verified', reason: '' });
assert.equal(readVerified({ state: 'fine' }), null);

/* Every state and reason in words. */
for (const state of CONNECTION_STATES) {
  assert(stateLabel(state) && stateSentence(state), `${state} is said`);
}
assert.equal(stateLabel('revoked'), 'Disconnected');
for (const reason of ['permissions_exceed', 'all_repositories', 'installation_suspended', 'installation_unreachable', 'disconnected', 'installation_deleted', 'permissions_changed']) {
  const said = reasonText(reason);
  assert(said && !said.includes(`"${reason}"`) && !said.includes('_'), `${reason} is said in words`);
}
assert.match(reasonText('permissions_exceed'), /more than read access to contents and metadata/);
assert.equal(reasonText('something_new'), 'The service recorded the reason as "something_new".', 'a reason without words is shown as recorded');
assert.equal(reasonText(''), null);
assert.equal(accountKindLabel('Organization'), 'Organization');
assert.equal(accountKindLabel('User'), 'Personal account');
assert.equal(selectionLabel('all'), 'Every repository of the account');
assert.equal(presenceLabel('removed'), 'No longer listed by GitHub');

/* The proof, for a verified connection only. */
assert.equal(proofText(connection()), 'Verified within the last day.');
assert.match(proofText(connection({ proofFresh: false })), /more than a day ago\. Verify it again before new work/);
for (const state of ['pending', 'stale', 'revoked', 'failed']) assert.equal(proofText(connection({ state, proofFresh: false })), null);
assert.equal(canAct(connection({ state: 'revoked' })), false);
assert.equal(canAct(connection({ state: 'stale' })), true);

/* The flow's outcome: said, and taken out of the address with the rest kept. */
assert.deepEqual(outcomeOf('/workspace/management/integrations', '?connection=held'), {
  said: 'GitHub granted more than read access to contents and metadata, or every repository; the connection is held until that is narrowed and verified again.',
  address: '/workspace/management/integrations'
});
/* An organization's approval, or administering one, connects nothing: neither outcome promises that it will. */
for (const outcome of ['requested', 'account']) {
  assert.match(outcomeOf('/w', `?connection=${outcome}`).said, /Only repositories owned by your own GitHub account can be connected today/, outcome);
}
/* Every outcome the plane lands a person on has its own words here. */
{
  const plane = fs.readFileSync(path.join(__dirname, '..', 'native', 'apps', 'nv-control-plane', 'src', 'assets.rs'), 'utf8');
  const landed = [...new Set([...plane.matchAll(/land\("([a-z]+)"/g)].map(([, outcome]) => outcome)), 'account'];
  assert.deepEqual(landed.toSorted(), Object.keys(OUTCOMES).toSorted());
}
for (const outcome of Object.keys(OUTCOMES)) assert.equal(outcomeOf('/w', `?connection=${outcome}`).said, OUTCOMES[outcome]);
assert.deepEqual(outcomeOf('/w', '?a=1&connection=connected&b=2', '#top'), { said: OUTCOMES.connected, address: '/w?a=1&b=2#top' });
assert.match(outcomeOf('/w', '?connection=%3Cscript%3E').said, /without an outcome this page recognises/, 'an outcome without words is said as unknown');
assert.equal(outcomeOf('/w', '?connection=__proto__').said, outcomeOf('/w', '?connection=nope').said, 'only the outcomes this page names are words');
assert.equal(outcomeOf('/w', ''), null);
assert.equal(outcomeOf('/w', '?other=1'), null);

/* Repositories under their connections, and what each may do. */
const second = connection({ connectionId: '1c9d6f2a-1c3e-4a5b-8c7d-9e0f1a2b3c4d', accountLogin: 'octo', state: 'stale', reason: 'permissions_changed' });
const repos = [
  repository({ assetId: 'r1', fullName: 'acme/api' }), repository({ assetId: 'r2', connectionId: second.connectionId, fullName: 'octo/site' }),
  repository({ assetId: 'r3', fullName: 'acme/web', selected: true, authorityId: 'au' }), repository({ assetId: 'r4', connectionId: 'elsewhere', fullName: 'lost/one' })
];
const overview = readOverview(body({ connections: [connection(), second, connection({ connectionId: '2c9d6f2a-1c3e-4a5b-8c7d-9e0f1a2b3c4d', accountLogin: 'empty' })], repositories: repos }));
const groups = groupByConnection(overview);
assert.deepEqual(groups.map(group => [group.connection?.accountLogin ?? null, group.repositories.map(one => one.assetId)]),
  [['acme', ['r1', 'r3']], ['octo', ['r2']], ['empty', []], [null, ['r4']]]);
assert.equal(toggleOf(repository(), connection()), 'select');
assert.equal(toggleOf(repository({ selected: true }), connection()), 'deselect');
assert.equal(toggleOf(repository({ selected: true }), second), 'deselect', 'a selection can always be narrowed while its connection stands');
assert.equal(toggleOf(repository(), second), null, 'not selected over a connection that is not verified');
assert.equal(toggleOf(repository({ presence: 'removed' }), connection()), null);
assert.equal(toggleOf(repository({ selected: true }), connection({ state: 'revoked' })), null);
assert.equal(toggleOf(repository(), null), null);
assert.equal(noToggleText(repository(), connection()), null);
assert.match(noToggleText(repository(), second), /not verified/);
assert.match(noToggleText(repository({ presence: 'removed' }), connection()), /no longer lists/);
assert.match(noToggleText(repository({ selected: true }), connection({ state: 'revoked' })), /disconnected/);
assert.match(noToggleText(repository(), null), /not listed/);
assert.deepEqual(selectedRepositories(readOverview(body({ repositories: [repository({ assetId: 'a', selected: true }), repository({ assetId: 'b' }), repository({ assetId: 'c', selected: true, presence: 'removed' })] })))
  .map(one => one.assetId), ['a'], 'only a selected repository GitHub still lists can be scanned');
assert.equal(togglePath('a/b', 'select'), '/api/assets/v1/repositories/a%2Fb/select');
assert.equal(connectionPath('c', 'disconnect'), '/api/assets/v1/connections/c/disconnect');

/* Refusals in the envelope's words. */
const envelope = (status, code, error) => ({ status, body: { error, code, correlationId: 'x' } });
assert.match(failureText(envelope(409, 'ASSET_NOT_VERIFIED', 'The connection is not verified.')), /not verified\. Verify the connection again in Integrations/);
assert.match(failureText(envelope(409, 'ASSET_PROOF_STALE', 'Verify the connection again first.')), /more than a day ago/);
assert.match(failureText(envelope(409, 'ASSET_NOT_LISTED', 'x')), /no longer lists this repository/);
assert.equal(failureText(envelope(502, 'PROVIDER_UNAVAILABLE', 'GitHub could not be asked right now. Try again.')), 'GitHub could not be asked right now. Try again.');
assert.equal(failureText(envelope(503, 'ASSETS_UNAVAILABLE', 'Connected assets are unavailable right now.')), 'Connected assets are unavailable right now.');
assert.equal(failureText(envelope(409, 'ASSET_CLAIMED', 'That installation is connected to another workspace.')), 'That installation is connected to another workspace.');
assert.equal(failureText({ status: 500, body: null }), 'The request was not completed (status 500).');
assert.equal(codeOf({ code: 'X' }), 'X');
assert.equal(codeOf('X'), '');

/* What takes away what was shown, and what leaves it with a word that it may be old. */
for (const [status, code] of [[401, 'SIGNED_OUT'], [403, 'ACCESS_REVOKED'], [404, 'ASSET_NOT_FOUND'], [404, '']]) {
  assert.equal(isNothingHere(envelope(status, code, 'x')), true, `${status} ${code}: there is nothing here for this reader`);
}
assert.equal(isNothingHere({ status: 403, body: null }), true, 'whether or not the refusal says why');
assert.equal(isNothingHere(envelope(401, 'ACCOUNT_REVERIFY', 'x')), false, 'a sign-in that the account confirms by itself is not over');
for (const status of [200, 409, 429, 500, 502, 503]) assert.equal(isNothingHere(envelope(status, 'X', 'x')), false, `${status} says nothing of whether it is still there`);
assert.equal(isNothingHere(null), false, 'nor does no answer at all');

const words = [...CONNECTION_STATES.map(stateSentence), ...Object.values(OUTCOMES)].join(' ');
assert.doesNotMatch(words, /score|grade|secure|clean|soon/i, 'no score, no promise, nothing that reads as a clean result');

/* How a connection's state is drawn beside its word: only a verified connection whose proof stands is good. */
{
  const { TONES, GLYPH_NAMES, connectionLook } = model;
  for (const state of CONNECTION_STATES) {
    const look = connectionLook(connection({ state }));
    assert.ok(TONES.includes(look.tone) && GLYPH_NAMES.includes(look.glyph), `${state} is drawn in a known tone and glyph: ${JSON.stringify(look)}`);
  }
  assert.equal(new Set(CONNECTION_STATES.map(state => connectionLook(connection({ state })).tone)).size, CONNECTION_STATES.length, 'no two states share a tone');
  assert.deepEqual(connectionLook(connection()), { tone: 'good', glyph: 'check' });
  assert.notEqual(connectionLook(connection({ proofFresh: false })).tone, 'good', 'verified more than a day ago is not good');
  assert.deepEqual(connectionLook(connection({ proofFresh: false })), connectionLook(connection({ state: 'stale', proofFresh: false })));
  assert.equal(connectionLook(connection({ state: 'failed', verifiedAt: null, proofFresh: false })).tone, 'critical');
  assert.equal(connectionLook(connection({ state: 'pending', verifiedAt: null, proofFresh: false })).tone, 'pending');
}

console.log(`assets model tests passed (${malformed.length} malformed overviews refused, ${Object.keys(OUTCOMES).length} outcomes said)`);

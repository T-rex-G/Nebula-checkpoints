'use strict';

/*
 * The workspace contract (NX-2 N2.2, packages/contracts/src/workspace-contract.ts):
 *
 *   - every fixture's contract has the schema version 1 promises;
 *   - only what the deployment serves is available, and the session always is;
 *   - a kind or role the contract does not recognise leaves only the session,
 *     never anything more;
 *   - malformed facts are refused, naming the field, in a fixed order;
 *   - the contract is frozen, and holds nothing the facts did not.
 *
 * Its Rust twin is held to it by native/differential/contracts.cjs.
 */
const assert = require('node:assert/strict');
const {
  WORKSPACE_CONTRACT_VERSION, WORKSPACE_CAPABILITIES, CAPABILITY_STATES, CAPABILITY_REASONS, CAPABILITY_FAMILIES, workspaceContract
} = require('../packages/contracts/src/workspace-contract.ts');

const ID = '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90';
const AT = '2026-12-14T22:10:14.123Z';
const facts = (over = {}) => ({
  workspace: { id: ID, kind: 'personal', role: 'owner', createdAt: AT, ...(over.workspace || {}) },
  session: { expiresAt: '2026-12-15T10:10:14.123Z', verifiedUntil: '2026-12-14T22:20:14.123Z', ...(over.session || {}) },
  offered: over.offered || []
});
const stateOf = (contract, id) => contract.capabilities.find(capability => capability.id === id);
const ids = (contract, state) => contract.capabilities.filter(capability => capability.state === state).map(capability => capability.id);

/* The schema every contract must have. */
function schemaValid(contract) {
  assert.deepEqual(Object.keys(contract).sort(), ['capabilities', 'session', 'version', 'workspace']);
  assert.equal(contract.version, WORKSPACE_CONTRACT_VERSION);
  assert.deepEqual(Object.keys(contract.workspace).sort(), ['createdAt', 'id', 'kind', 'recognised', 'role']);
  assert.deepEqual(Object.keys(contract.session).sort(), ['expiresAt', 'verifiedUntil']);
  assert.deepEqual(contract.capabilities.map(capability => capability.id), WORKSPACE_CAPABILITIES.map(entry => entry.id), 'every capability, in order');
  for (const capability of contract.capabilities) {
    assert(CAPABILITY_FAMILIES.includes(capability.family), capability.id);
    assert(CAPABILITY_STATES.includes(capability.state), capability.id);
    if (capability.state === 'available') assert.deepEqual(Object.keys(capability).sort(), ['family', 'id', 'state'], `${capability.id} has no reason`);
    else assert(CAPABILITY_REASONS.includes(capability.reason), `${capability.id} says why`);
  }
  assert(Object.isFrozen(contract) && Object.isFrozen(contract.capabilities) && contract.capabilities.every(Object.isFrozen));
}

/* 1. Fixtures: what this release serves, everything served, nothing served, and an unrecognised workspace. */
{
  const release = workspaceContract(facts());
  schemaValid(release);
  assert.deepEqual(ids(release, 'available'), ['workspace.overview', 'account.session'], 'this release serves the overview and the session');
  assert(release.workspace.recognised);
  assert.deepEqual(stateOf(release, 'security.code'), { id: 'security.code', family: 'security', state: 'unavailable', reason: 'not_offered' });
  assert.deepEqual(release.session, facts().session);

  const everything = workspaceContract(facts({ offered: WORKSPACE_CAPABILITIES.map(entry => entry.feature).filter(Boolean) }));
  schemaValid(everything);
  assert.deepEqual(ids(everything, 'available'), WORKSPACE_CAPABILITIES.map(entry => entry.id), 'an owner may use everything served');

  for (const over of [{ workspace: { kind: 'team' } }, { workspace: { role: 'viewer' } }, { workspace: { kind: '' } }, { workspace: { role: 'Owner' } }]) {
    const odd = workspaceContract(facts({ ...over, offered: ['assets', 'audit', 'integrations'] }));
    schemaValid(odd);
    assert.equal(odd.workspace.recognised, false);
    assert.deepEqual(ids(odd, 'available'), ['account.session'], `an unrecognised workspace (${JSON.stringify(over)}) keeps only its session`);
    assert(odd.capabilities.filter(capability => capability.id !== 'account.session').every(capability => capability.reason === 'unrecognised_workspace'));
  }

  /* The four deployments: neither half of the connected assets, either, or both, and neither stands for the other. */
  const repositories = ['assets', 'integrations', 'code-security', 'findings', 'reports'];
  for (const [offered, available] of [
    [['sites', 'activity', 'neural'], ['workspace.sites', 'workspace.activity', 'workspace.neural']],
    [[...repositories, 'activity', 'neural'], ['workspace.assets', 'workspace.findings', 'workspace.activity', 'workspace.reports', 'workspace.neural', 'security.code', 'management.integrations']],
    [[...repositories, 'sites', 'activity', 'neural'],
      ['workspace.assets', 'workspace.sites', 'workspace.findings', 'workspace.activity', 'workspace.reports', 'workspace.neural', 'security.code', 'management.integrations']]
  ]) assert.deepEqual(ids(workspaceContract(facts({ offered })), 'available'), ['workspace.overview', ...available, 'account.session'], offered.join());

  /* Features the contract does not know are no capability at all. */
  assert.deepEqual(ids(workspaceContract(facts({ offered: ['other', 'x-1'] })), 'available'), ['workspace.overview', 'account.session']);
}

/* 2. Refusals: malformed facts are refused, naming the field, before anything is built. */
{
  const refusedFor = input => {
    try {
      workspaceContract(input);
    } catch (error) {
      assert.equal(error.code, 'INVALID_FACTS');
      assert.equal(error.status, 500, 'a server fault');
      return /malformed: (.+)$/.exec(error.message)[1];
    }
    return null;
  };
  const cases = [
    [null, 'not an object'],
    [[], 'not an object'],
    [{ ...facts(), workspace: null }, 'workspace'],
    [facts({ workspace: { id: ID.toUpperCase() } }), 'workspace.id'],
    [facts({ workspace: { id: `${ID}0` } }), 'workspace.id'],
    [facts({ workspace: { kind: 1 } }), 'workspace.kind or workspace.role'],
    [facts({ workspace: { createdAt: '2026-12-14 22:10:14Z' } }), 'workspace.createdAt'],
    [facts({ workspace: { createdAt: '2026-12-14T22:10:14.1234567Z' } }), 'workspace.createdAt'],
    [{ ...facts(), session: 'x' }, 'session'],
    [facts({ session: { expiresAt: '' } }), 'session.expiresAt'],
    [facts({ session: { verifiedUntil: '2026-12-14T22:10:14+00:00' } }), 'session.verifiedUntil'],
    [facts({ offered: ['Assets'] }), 'offered'],
    [{ ...facts(), offered: 'assets' }, 'offered'],
    [facts({ workspace: { id: 'x', createdAt: 'x' } }), 'workspace.id']
  ];
  for (const [input, field] of cases) assert.equal(refusedFor(input), field, JSON.stringify(input));
}

/* 3. The contract holds only what the facts held: nothing extra a caller passed through. */
{
  const contract = workspaceContract({ ...facts(), extra: 'x', workspace: { ...facts().workspace, owner: 'someone' } });
  schemaValid(contract);
  assert(!JSON.stringify(contract).includes('someone') && !('extra' in contract));
}

console.log(`workspace contract tests passed (${WORKSPACE_CAPABILITIES.length} capabilities, version ${WORKSPACE_CONTRACT_VERSION})`);

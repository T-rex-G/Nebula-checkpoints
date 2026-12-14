'use strict';

/*
 * The signed-in workspace's pages (apps/web/src/account/workspace-routes.ts):
 *
 *   - one page for each capability the workspace contract speaks of, in the
 *     contract's order, at an address the server serves the page at, and the
 *     navigation lists every page once, by family;
 *   - an address is a page only as the table spells it (one trailing slash
 *     aside), and a page to return to after signing in is kept only when it
 *     is one: never another origin, a protocol-relative address or a guess;
 *   - an open workspace moves the way in to the page asked for, or the
 *     overview, and a closed one moves any workspace address to the way in;
 *   - a contract is read only as the server writes it: another version is
 *     'incompatible', anything malformed is not a contract;
 *   - every state but available is said in words, none of which promises a
 *     release, counts anything or reads as a clean result.
 */
const assert = require('node:assert/strict');
const routes = require('../apps/web/src/account/workspace-routes.ts');
const { WORKSPACE_CAPABILITIES, CAPABILITY_FAMILIES, workspaceContract } = require('../packages/contracts/src/workspace-contract.ts');
const { PRODUCT_NAME } = require('../packages/contracts/src/product.ts');
const { WORKSPACE_ADDRESS } = require('../apps/api/src/modules/identity-access/http/account-page-route.ts');

const { WORKSPACE_PAGES, NAVIGATION, resolvePage, safeNext, addressWhenOpen, addressWhenClosed, readContract, capabilityOf, stateLabel, explanation, coverage, documentTitle, NOT_ASSESSED } = routes;

/* One page per capability, in the contract's order, each at an address the server serves the page at. */
assert.deepEqual(WORKSPACE_PAGES.map(page => page.capability), WORKSPACE_CAPABILITIES.map(entry => entry.id));
assert.equal(new Set(WORKSPACE_PAGES.map(page => page.path)).size, WORKSPACE_PAGES.length, 'no two pages share an address');
for (const page of WORKSPACE_PAGES) {
  assert.match(page.path, WORKSPACE_ADDRESS, `the server serves ${page.path}`);
  assert.equal(resolvePage(page.path), page);
  assert(page.label && page.purpose, `${page.path} is named and says what it is for`);
}
assert.deepEqual(NAVIGATION.map(group => group.family), [...CAPABILITY_FAMILIES]);
assert.deepEqual(NAVIGATION.flatMap(group => group.pages), [...WORKSPACE_PAGES], 'the navigation lists every page once, in order');
for (const group of NAVIGATION) {
  for (const page of group.pages) assert.equal(WORKSPACE_CAPABILITIES.find(entry => entry.id === page.capability).family, group.family);
}
for (const label of ['Overview', 'Assets', 'Findings', 'Activity', 'Reports', 'Neural', 'Code Security', 'Security Assessments', 'Cyber Defense', 'Agent Center', 'Integrations', 'AI Providers', 'Tools & Skills']) {
  assert(WORKSPACE_PAGES.some(page => page.label === label), `the blueprint's ${label} is a page`);
}

/* An address is a page only as the table spells it. */
assert.equal(resolvePage('/workspace/').path, '/workspace');
assert.equal(resolvePage('/workspace/findings/').path, '/workspace/findings');
for (const address of ['/workspace/Findings', '/workspace/findings/x', '/workspace//findings', '/workspaces', '/account', '/', '', '/workspace/findings//']) {
  assert.equal(resolvePage(address), null, `${JSON.stringify(address)} is not a page`);
}
for (const kept of ['/workspace', '/workspace/security/code']) assert.equal(safeNext(kept), kept);
for (const refused of ['https://attacker.example/workspace', '//attacker.example/workspace', '/workspace/findings/', '/workspace/../account', '/account', 'workspace', null, 7, {}]) {
  assert.equal(safeNext(refused), null, `${JSON.stringify(refused)} is not kept`);
}

/* The bar follows the state. */
assert.equal(addressWhenOpen('/account', '/workspace/findings'), '/workspace/findings', 'the page asked for, once signed in');
assert.equal(addressWhenOpen('/account/', null), '/workspace');
assert.equal(addressWhenOpen('/account', '//attacker.example'), '/workspace', 'a page to return to that is not one is the overview');
assert.equal(addressWhenOpen('/workspace/findings', '/workspace/reports'), null, 'a workspace address stays');
assert.deepEqual(addressWhenClosed('/workspace/findings'), { replace: '/account', remember: '/workspace/findings' });
assert.deepEqual(addressWhenClosed('/workspace/findings/'), { replace: '/account', remember: '/workspace/findings' });
assert.deepEqual(addressWhenClosed('/workspace/no-such-page'), { replace: '/account', remember: null }, 'an address that is no page is not kept');
for (const address of ['/account', '/', '/workspaces']) assert.equal(addressWhenClosed(address), null);

/* A contract is read only as the server writes it. */
const facts = {
  workspace: { id: '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90', kind: 'personal', role: 'owner', createdAt: '2026-12-14T10:00:00.000Z' },
  session: { expiresAt: '2026-12-14T22:00:00.000Z', verifiedUntil: '2026-12-14T10:10:00.000Z' },
  offered: []
};
const release = JSON.parse(JSON.stringify(workspaceContract(facts)));
assert.deepEqual(readContract(release), release, 'the contract this release serves is read as it is');
const everything = JSON.parse(JSON.stringify(workspaceContract({ ...facts, offered: WORKSPACE_CAPABILITIES.map(entry => entry.feature).filter(Boolean) })));
assert.deepEqual(readContract(everything), everything);
assert.equal(readContract({ ...release, version: 2 }), 'incompatible', 'another version: the page is out of date, not guessed at');
const malformed = [
  null, [], 'contract', { ...release, version: '1' }, { ...release, workspace: null }, { ...release, session: {} },
  { ...release, capabilities: release.capabilities.slice(1) },
  { ...release, capabilities: [release.capabilities[1], release.capabilities[0], ...release.capabilities.slice(2)] },
  { ...release, capabilities: release.capabilities.map((one, at) => (at === 0 ? { ...one, state: 'enabled' } : one)) },
  { ...release, capabilities: release.capabilities.map((one, at) => (at === 1 ? { ...one, reason: 'because' } : one)) },
  { ...release, capabilities: release.capabilities.map((one, at) => (at === 1 ? { ...one, family: 'security' } : one)) },
  { ...release, workspace: { ...release.workspace, recognised: 'yes' } }
];
for (const [at, body] of malformed.entries()) assert.equal(readContract(body), null, `malformed contract ${at} is not a contract`);

/* Every state is said in words; available is not explained, because the page is there to use. */
const overview = WORKSPACE_PAGES[0];
const findings = resolvePage('/workspace/findings');
assert.equal(stateLabel(capabilityOf(release, 'workspace.overview')), null);
assert.equal(explanation(overview, capabilityOf(release, 'workspace.overview')), null);
const said = {
  unavailable: [stateLabel({ state: 'unavailable', reason: 'not_offered' }), explanation(findings, { state: 'unavailable', reason: 'not_offered' })],
  unrecognised: [stateLabel({ state: 'unavailable', reason: 'unrecognised_workspace' }), explanation(findings, { state: 'unavailable', reason: 'unrecognised_workspace' })],
  owner: [stateLabel({ state: 'denied', reason: 'owner_only' }), explanation(findings, { state: 'denied', reason: 'owner_only' })],
  denied: [stateLabel({ state: 'denied' }), explanation(findings, { state: 'denied' })],
  notConfigured: [stateLabel({ state: 'not_configured' }), explanation(findings, { state: 'not_configured' })],
  unknown: [stateLabel({ state: 'unknown' }), explanation(findings, { state: 'unknown' })]
};
assert.deepEqual(said.unavailable, ['Not available', 'Findings is not available in this workspace.']);
assert.deepEqual(said.unrecognised, ['Not available', `This workspace is not one this version of ${PRODUCT_NAME} recognises, so Findings is not available in it.`]);
assert.deepEqual(said.owner, ['Owner only', 'Only this workspace\'s owner can open Findings.']);
assert.deepEqual(said.denied, ['No access', 'Your role in this workspace does not include Findings.']);
assert.deepEqual(said.notConfigured, ['Not set up', 'Findings has not been set up for this workspace.']);
assert.deepEqual(said.unknown, ['Unconfirmed', 'Whether Findings is available in this workspace could not be confirmed just now.']);
const words = [...Object.values(said).flat(), NOT_ASSESSED, ...WORKSPACE_PAGES.map(page => page.purpose)].join(' ');
assert.doesNotMatch(words, /release|coming soon|soon|\b0\b|zero findings|no findings|secure|trust score/i, 'no promise, no count, nothing that reads as a clean result');
assert.match(NOT_ASSESSED, /not the same as a clean result/);

/* Coverage is a fact about the contract: this release offers the overview and the session. */
assert.deepEqual(coverage(release), { available: 2, total: WORKSPACE_CAPABILITIES.length });
assert.deepEqual(release.capabilities.filter(one => one.state === 'available').map(one => one.id), ['workspace.overview', 'account.session']);
assert.equal(documentTitle(findings), `Findings — ${PRODUCT_NAME}`);
assert.equal(documentTitle(null), `Page not found — ${PRODUCT_NAME}`);

console.log(`workspace routes tests passed (${WORKSPACE_PAGES.length} pages, ${malformed.length} malformed contracts refused)`);

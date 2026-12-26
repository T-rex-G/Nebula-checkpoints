'use strict';

/*
 * The signed-in workspace's pages (apps/web/src/account/workspace-routes.ts):
 *
 *   - every capability the workspace contract speaks of has a page, but the
 *     server's own account settings, which no deployment serves; Code
 *     Security's four areas are pages of its one capability; every page is at
 *     an address the server serves the page at, named, with the line the rail
 *     shows under it, what it is for and what it needs;
 *   - the navigation is the customer's groups: what is open in its group,
 *     what is not open listed once in its own fold with its state, a part of
 *     a closed capability never listed apart from it, and the person's own
 *     pages never in it; before a contract is read nothing is said open or not;
 *   - an address is a page only as the table spells it (one trailing slash
 *     aside), and a page to return to after signing in is kept only when it
 *     is one: never another origin, a protocol-relative address or a guess;
 *   - an open workspace moves the way in to the page asked for, or the
 *     overview, and a closed one moves any workspace address to the way in;
 *   - a contract is read only as the server writes it: another version is
 *     'incompatible', anything malformed is not a contract;
 *   - every state but available is said in words, none of which promises a
 *     release, counts anything, calls a page retired or reads as a clean result.
 */
const assert = require('node:assert/strict');
const routes = require('../apps/web/src/account/workspace-routes.ts');
const { WORKSPACE_CAPABILITIES, workspaceContract } = require('../packages/contracts/src/workspace-contract.ts');
const { PRODUCT_NAME } = require('../packages/contracts/src/product.ts');
const { WORKSPACE_ADDRESS } = require('../apps/api/src/modules/identity-access/http/account-page-route.ts');

const {
  WORKSPACE_PAGES, NAV_GROUPS, GROUP_LABELS, PAGE_ICONS, UNDRAWN_CAPABILITIES, resolvePage, safeNext, addressWhenOpen, addressWhenClosed, readContract, capabilityOf,
  stateLabel, explanation, coverage, documentTitle, NOT_ASSESSED, navigationView, pagesOf, isOpen
} = routes;

/* Every capability has a page but the one no deployment serves; each page at an address the server serves, named and placed. */
const drawn = new Set(WORKSPACE_PAGES.map(page => page.capability));
assert.deepEqual(WORKSPACE_CAPABILITIES.map(entry => entry.id).filter(id => !drawn.has(id)), [...UNDRAWN_CAPABILITIES]);
assert.ok(WORKSPACE_PAGES.every(page => WORKSPACE_CAPABILITIES.some(entry => entry.id === page.capability)), 'no page stands for a capability the contract does not name');
assert.equal(new Set(WORKSPACE_PAGES.map(page => page.path)).size, WORKSPACE_PAGES.length, 'no two pages share an address');
for (const page of WORKSPACE_PAGES) {
  assert.match(page.path, WORKSPACE_ADDRESS, `the server serves ${page.path}`);
  assert.equal(resolvePage(page.path), page);
  assert(page.label && page.descriptor && page.purpose && page.needs, `${page.path} is named, placed and says what it is for and what it needs`);
  assert(NAV_GROUPS.includes(page.group) && PAGE_ICONS.includes(page.icon), `${page.path} has a group and a mark`);
}
/* The objectives, in their groups. */
const labels = group => WORKSPACE_PAGES.filter(page => page.group === group).map(page => page.label);
assert.deepEqual(labels('workspace'), ['Overview', 'Assets', 'Domains & sites', 'Findings', 'Activity', 'Reports', 'Neural']);
assert.deepEqual(labels('code'), ['Code review', 'Secrets & Exposure', 'Dependencies', 'Scan history', 'Assurance']);
assert.deepEqual(labels('operations'), ['Security Assessments', 'Cyber Defense']);
assert.deepEqual(labels('management'), ['Integrations', 'Policies & approvals', 'Audit', 'Workspace administration']);
assert.deepEqual(labels('personal'), ['Profile & security', 'Sessions', 'Appearance', 'Privacy']);
assert.deepEqual(pagesOf('personal').map(page => page.path), ['/workspace/account', '/workspace/account/sessions', '/workspace/account/appearance', '/workspace/account/privacy']);
assert.ok(WORKSPACE_PAGES.filter(page => page.group === 'code').every(page => page.capability === 'security.code'), 'Code Security\'s areas are its one capability\'s');
assert.deepEqual(WORKSPACE_PAGES.filter(page => page.part).map(page => page.path),
  ['/workspace/security/code/exposure', '/workspace/security/code/dependencies', '/workspace/security/code/scans', '/workspace/security/code/assurance']);
/* Domains & sites is a capability of its own: a deployment may serve it without repositories, and the reverse. */
assert.equal(resolvePage('/workspace/assets/sites').capability, 'workspace.sites');
assert.equal(resolvePage('/workspace/assets/sites').icon, 'sites');
assert.equal(GROUP_LABELS.code, 'Code Security');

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
assert.equal(readContract({ ...release, version: 1, capabilities: release.capabilities.filter(one => one.id !== 'workspace.sites') }), 'incompatible', 'the contract before sites had a capability');
assert.equal(readContract({ ...release, version: release.version + 1 }), 'incompatible', 'another version: the page is out of date, not guessed at');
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

/* ---- The navigation ------------------------------------------------------------ */
const listed = view => view.sections.flatMap(section => section.entries.map(entry => entry.page.path));
/* Before a contract is read: every group as the table has it, nothing said to be closed, nothing personal. */
const unread = navigationView(null);
assert.deepEqual(unread.closed, []);
assert.deepEqual(listed(unread), WORKSPACE_PAGES.filter(page => page.group !== 'personal').map(page => page.path));
/* The release with nothing served: the overview and the workspace's administration open; the rest once each, Code Security as one. */
const bare = navigationView(release);
assert.deepEqual(bare.sections.map(section => [section.group, section.entries.map(entry => entry.page.label)]),
  [['workspace', ['Overview']], ['management', ['Workspace administration']]]);
assert.deepEqual(bare.closed.map(one => one.label), ['Assets', 'Domains & sites', 'Findings', 'Activity', 'Reports', 'Neural', 'Code Security', 'Security Assessments', 'Cyber Defense',
  'Agent Center', 'AI Providers', 'Tools & Skills', 'Integrations', 'Policies & approvals', 'Audit']);
assert.ok(bare.closed.every(one => one.said === 'Not available'), 'each closed page says its state');
assert.ok(!bare.closed.some(one => one.page.part), 'a part of a closed capability is not listed apart from it');
/* As the hosted deployment serves it: the workspace's results, Code Security's four areas, and Integrations are open. */
const hosted = navigationView(JSON.parse(JSON.stringify(workspaceContract({ ...facts, offered: ['assets', 'integrations', 'code-security', 'findings', 'reports', 'sites', 'activity', 'neural'] }))));
assert.deepEqual(hosted.sections.map(section => section.group), ['workspace', 'code', 'management']);
assert.deepEqual(hosted.sections.find(section => section.group === 'code').entries.map(entry => entry.page.label), ['Code review', 'Secrets & Exposure', 'Dependencies', 'Scan history', 'Assurance']);
assert.deepEqual(hosted.sections.find(section => section.group === 'workspace').entries.map(entry => entry.page.label),
  ['Overview', 'Assets', 'Domains & sites', 'Findings', 'Activity', 'Reports', 'Neural']);
/* Either half of the connected assets alone: the other's pages are closed, each with what it needs, and say so on their own. */
const half = offered => navigationView(JSON.parse(JSON.stringify(workspaceContract({ ...facts, offered }))));
const inWorkspace = view => view.sections.find(section => section.group === 'workspace').entries.map(entry => entry.page.label);
const sitesAlone = half(['sites', 'activity', 'neural']);
assert.deepEqual([inWorkspace(sitesAlone), sitesAlone.sections.map(section => section.group)], [['Overview', 'Domains & sites', 'Activity', 'Neural'], ['workspace', 'management']]);
assert.deepEqual(sitesAlone.closed.map(one => one.label).filter(label => ['Assets', 'Findings', 'Reports', 'Code Security', 'Integrations'].includes(label)),
  ['Assets', 'Findings', 'Reports', 'Code Security', 'Integrations']);
const repositoriesAlone = half(['assets', 'integrations', 'code-security', 'findings', 'reports', 'activity', 'neural']);
assert.deepEqual(inWorkspace(repositoriesAlone), ['Overview', 'Assets', 'Findings', 'Activity', 'Reports', 'Neural']);
assert.ok(repositoriesAlone.closed.some(one => one.label === 'Domains & sites'));
assert.match(resolvePage('/workspace/assets/sites').needs, /no connection to GitHub/);
assert.deepEqual(hosted.closed.map(one => one.label), ['Security Assessments', 'Cyber Defense', 'Agent Center', 'AI Providers', 'Tools & Skills', 'Policies & approvals', 'Audit']);
/* Agents only when qualified: offered, Agent Center takes its own group. */
const agents = navigationView(JSON.parse(JSON.stringify(workspaceContract({ ...facts, offered: ['agent-center'] }))));
assert.deepEqual(agents.sections.find(section => section.group === 'agents').entries.map(entry => entry.page.label), ['Agent Center']);
/* A role the management pages are not open to: each says so, once. */
const ownerOnly = { ...everything, capabilities: everything.capabilities.map(one => (one.family === 'management' ? { ...one, state: 'denied', reason: 'owner_only' } : one)) };
assert.deepEqual(navigationView(ownerOnly).closed.filter(one => one.said === 'Owner only').map(one => one.label), ['AI Providers', 'Tools & Skills', 'Integrations', 'Policies & approvals', 'Audit']);
assert.equal(isOpen(everything, resolvePage('/workspace/security/code/scans')), true);
assert.equal(isOpen(release, resolvePage('/workspace/security/code/scans')), false);
/* Nothing the navigation says retires a page or promises one. */
const navWords = [...WORKSPACE_PAGES.flatMap(page => [page.label, page.descriptor, page.needs]), ...Object.values(GROUP_LABELS)].join(' ');
assert.doesNotMatch(navWords, /retired|deprecated|coming soon|soon|next release/i);

console.log(`workspace routes tests passed (${WORKSPACE_PAGES.length} pages, ${malformed.length} malformed contracts refused, the navigation in four contracts)`);

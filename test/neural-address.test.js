'use strict';

/*
 * What Neural keeps in its address (apps/web/src/features/neural/neural-address.ts): a view comes back from the address
 * it wrote; the plain page has none; and nothing in an address is taken but what it may be, so a crafted one opens the
 * plain page, asks for no more repositories than an address may open, and names no record of a shape no record has.
 */
const assert = require('node:assert/strict');
const address = require('../apps/web/src/features/neural/neural-address.ts');
const { NODE_KINDS, NO_GRAPH_FILTERS } = require('../apps/web/src/features/neural/workspace-graph.ts');
const { NO_ASSESSMENT_FILTERS } = require('../apps/web/src/features/neural/assessment-graph.ts');

const ASSET = '5a1b2c3d-0000-4000-8000-000000000001';
const plain = { ...address.PLAIN, filters: NO_GRAPH_FILTERS, opened: [], timeOf: null };

/* ---- The plain page, and a view of each experience there and back ---- */
assert.equal(address.codeSearch(plain), '');
assert.deepEqual(address.neuralAddress(''), { ...plain, experience: 'code', sites: NO_ASSESSMENT_FILTERS });
const folds = { from: 'none', turned: [`asset:${ASSET}`, `files@asset:${ASSET}`] };
const view = {
  ...address.PLAIN, timeOf: null, group: 'commit', folds, isWide: true, near: '1', byRule: true, view: 'timeline', query: 'lodash 4.17', opened: [ASSET, 'b'], node: `file:${ASSET}/${'1'.repeat(40)}/src/a b&c=d.js`, toward: `package:${ASSET}/0`,
  filters: { kinds: new Set(NODE_KINDS.filter(kind => kind !== 'file' && kind !== 'event')), severity: 'critical', assetId: ASSET, state: 'finding:open', category: 'supply-chain', inferred: false }
};
assert.deepEqual(address.neuralAddress(address.codeSearch(view)), { ...view, experience: 'code', sites: NO_ASSESSMENT_FILTERS });
const sites = { ...plain, view: 'list', query: 'spf', node: `check:${ASSET}/dns_email_policy`, sites: { severity: 'high', check: 'dns_email_policy', reading: 'old' }, timeOf: ASSET, at: '2026-12-20T06:05:09Z', against: '2026-12-18T16:20:31Z' };
assert.deepEqual(address.neuralAddress(address.assessmentsSearch(sites)), { ...sites, experience: 'assessments', filters: { ...NO_GRAPH_FILTERS, severity: 'all' } });
const { timeOf, at, against } = address.neuralAddress('?at=2026-12-20T06:05:09Z&with=2026-12-18T16:20:31Z&time=5a1b');
assert.deepEqual([timeOf, at, against], [null, null, null], 'the hub keeps no past, so no moment of it is taken from an address');
assert.deepEqual(address.neuralAddress(`?fold=${['all', 'a|b', '', 'nothing', 'asset:', ...Array.from({ length: 40 }, (_, nth) => `asset:a${nth}`)].join('%7C')}`).folds,
  { from: 'all', turned: Array.from({ length: 24 }, (_, nth) => `asset:a${nth}`) }, 'of what is folded only groups are taken, and so many');

/* ---- Anything else is dropped ---- */
const crafted = [
  '?view=globe&severity=worst&repo=../x&state=scan:exploded&category=A%20B&links=all&experience=admin', '?node=finding:&to=x', '?node=%3Cb%3E', '?node=finding:a%0Ab',
  `?node=finding:${'a'.repeat(2000)}`, `?to=finding:${ASSET}/f-1`, '?open=../x,%20,a%20b', '?hide=galaxy'
];
for (const search of crafted) assert.deepEqual(address.neuralAddress(search), { ...plain, experience: 'code', sites: NO_ASSESSMENT_FILTERS }, search);
assert.equal(address.neuralAddress(`?q=${'q'.repeat(5000)}`).query.length, 200);
const greedy = address.neuralAddress(`?open=${Array.from({ length: 40 }, (_, at) => `a${at}`).join(',')},a0`).opened;
assert.equal(greedy.length, address.OPENED_MAX, 'an address opens a few repositories, each a read of its own');
assert.deepEqual(address.neuralAddress(address.codeSearch({ ...plain, opened: ['a1', 'a2', 'a3', 'a4', 'a5', 'a6'] })).opened, ['a2', 'a3', 'a4', 'a5', 'a6'], 'the newest opened are kept');

/* But never without the repository of the record in focus, or of the one it is joined to, however early each was opened. */
const six = ['a1', 'a2', 'a3', 'a4', 'a5', 'a6'];
assert.deepEqual(address.openedFor(six, ['a2', 'a1', undefined, null, 'never-opened']), ['a3', 'a4', 'a5', 'a6', 'a1', 'a2']);
assert.deepEqual(address.neuralAddress(address.codeSearch({ ...plain, opened: address.openedFor(six, ['a1', 'a1']) })).opened, ['a3', 'a4', 'a5', 'a6', 'a1']);

/* ---- The way in: each names its record, and the repository to read it from ---- */
const read = to => { const url = new URL(to, 'https://nv.test'); assert.equal(url.pathname, '/workspace/neural'); return address.neuralAddress(url.search); };
for (const [to, node] of [
  [address.findingInNeural(ASSET, 'f-1'), `finding:${ASSET}/f-1`], [address.scanInNeural(ASSET, 's-1'), 'scan:s-1'], [address.repositoryInNeural(ASSET), `repository:${ASSET}`]
]) assert.deepEqual([read(to).experience, read(to).opened, read(to).node], ['code', [ASSET], node]);
assert.deepEqual([read(address.siteInNeural(ASSET)).experience, read(address.siteInNeural(ASSET)).node, read(address.siteInNeural(ASSET)).opened], ['assessments', `site:${ASSET}`, []]);

console.log(`neural address tests passed (${crafted.length} crafted addresses open the plain page)`);

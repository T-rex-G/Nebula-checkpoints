'use strict';

/*
 * Findings' view kept in the address (apps/web/src/features/code-security/findings-address.ts):
 *
 *   - filters and the finding opened survive the round trip from the page to the address and back;
 *   - a value at its default is not written, so the plain address is the default view;
 *   - the address is untrusted: a severity, verdict, status or "since" the page does not know, an id or category of another
 *     shape, or a finding not of the form asset/finding, is dropped and its filter left at the default; the search is
 *     bounded.
 */
const assert = require('node:assert/strict');
const { addressFilters, filtersSearch, QUERY_MAX } = require('../apps/web/src/features/code-security/findings-address.ts');
const { NO_FILTERS } = require('../apps/web/src/features/code-security/standing-model.ts');

assert.deepEqual(addressFilters(''), { filters: NO_FILTERS, finding: null }, 'no address, the default view');
assert.equal(filtersSearch(NO_FILTERS, null), '', 'and the default view writes no address');

const view = {
  filters: { query: 'sql injection', severity: 'critical', verdict: 'needs-validation', status: 'all', trend: 'new', due: 'due_soon', assetId: '5a1b2c3d-0000-4000-8000-000000000001', category: 'supply-chain' },
  finding: '5a1b2c3d-0000-4000-8000-000000000001/f-sql-orders'
};
const search = filtersSearch(view.filters, view.finding);
assert.equal(search, '?q=sql+injection&severity=critical&verdict=needs-validation&status=all&since=new&due=due_soon&repo=5a1b2c3d-0000-4000-8000-000000000001&category=supply-chain&finding=5a1b2c3d-0000-4000-8000-000000000001%2Ff-sql-orders');
assert.deepEqual(addressFilters(search), view, 'the round trip keeps the whole view');
assert.deepEqual(addressFilters('?severity=serious').filters, { ...NO_FILTERS, severity: 'serious' }, 'what is not said stays at its default');
assert.equal(filtersSearch({ ...NO_FILTERS, query: '   ' }, null), '', 'a search of nothing but spaces is not written');

/* Untrusted values are dropped, each filter left at its default. */
const hostile = addressFilters('?severity=catastrophic&verdict=certain&status=fixed&since=yesterday&due=never&repo=..%2F..%2Fetc&category=Supply%20Chain&finding=a/b/c');
assert.deepEqual(hostile, { filters: NO_FILTERS, finding: null });
assert.equal(addressFilters('?finding=%3Cscript%3E/x').finding, null, 'a finding id of another shape is not opened');
assert.equal(addressFilters('?finding=only-one-part').finding, null);
assert.equal(addressFilters('?finding=..%2Fx').finding, null, 'a path step is not an id');
/* An engine's own id the plane keeps (migration 039: ^[A-Za-z0-9_-]{1,128}$) may start with "_" or "-", and still opens. */
for (const id of ['_x', '-rule-7']) {
  const named = `5a1b2c3d-0000-4000-8000-000000000001/${id}`;
  assert.equal(addressFilters(filtersSearch(NO_FILTERS, named)).finding, named, id);
}
assert.equal(addressFilters(`?q=${'a'.repeat(QUERY_MAX + 50)}`).filters.query.length, QUERY_MAX, 'the search is bounded');
assert.equal(addressFilters('?repo=all&category=all&severity=all').filters.assetId, 'all');
/* Another default view (a part of Code Security keeps its own) is honoured both ways. */
const base = { ...NO_FILTERS, status: 'all' };
assert.equal(filtersSearch(base, null, base), '');
assert.deepEqual(addressFilters('', base).filters, base);
assert.equal(filtersSearch({ ...base, status: 'open' }, null, base), '?status=open');

console.log('findings address tests passed');

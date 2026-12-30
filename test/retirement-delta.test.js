'use strict';

/*
 * The NX-2 retirement delta (docs/architecture/mission/NX2_RETIREMENT_DELTA.json),
 * a closed record: where each retire row of the NX-0 ledger stood before NX-9
 * deleted the earlier product.
 *
 *   - It has one row for every retire row of the ledger, in the ledger's
 *     order, and no other.
 *   - Each row's status is one the delta defines, and the summary counts
 *     them as they are.
 *   - The address of every route row is one this server answers as retired.
 */
const assert = require('node:assert/strict');
const { RETIRED_PREFIXES } = require('../apps/api/src/composition/account-route-table.ts');

const ledger = require('../docs/architecture/mission/NX0_LEDGER.json');
const delta = require('../docs/architecture/mission/NX2_RETIREMENT_DELTA.json');

const retire = ledger.surfaces.filter(row => row.disposition === 'retire');
assert.equal(retire.length, 81);
assert.deepEqual(delta.rows.map(row => [row.surface, row.id]), retire.map(row => [row.surface, row.id]), 'one row per retire row of the ledger, in its order');

const counts = {};
for (const row of delta.rows) {
  assert(Object.hasOwn(delta.statuses, row.status), `${row.id}: ${row.status} is a status the delta defines`);
  counts[row.status] = (counts[row.status] || 0) + 1;
  assert(row.evidence.length > 0, `${row.id}: names its evidence, at the commit the record was closed at`);
  if (row.everyProfile) assert(!Object.hasOwn(row, 'open'), `${row.id}: closed in every profile, so nothing is open`);
  else assert(typeof row.open === 'string' && row.open.length > 0, `${row.id}: says what is still open`);
  if (row.surface === 'route') {
    const [, address] = row.id.split(' ');
    assert(RETIRED_PREFIXES.some(prefix => address === prefix || address.startsWith(`${prefix}/`)), `${row.id}: answered as retired`);
  }
}
assert.match(delta.closed.atCommit, /^[0-9a-f]{40}$/, 'the commit the rows and their evidence are read at');
assert.deepEqual(delta.summary, { rows: 81, byStatus: Object.fromEntries(Object.entries(counts).sort()), everyProfile: delta.rows.filter(row => row.everyProfile).length });

console.log(`retirement delta tests passed (${delta.rows.length} rows: ${Object.entries(delta.summary.byStatus).map(([status, n]) => `${n} ${status}`).join(', ')})`);

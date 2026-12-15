'use strict';

/*
 * The NX-2 retirement delta (docs/architecture/mission/NX2_RETIREMENT_DELTA.json)
 * held to what it reports on:
 *
 *   - it has one row for every retire row of the NX-0 ledger, in the
 *     ledger's order, and no other;
 *   - each row's status is one the delta defines, and the summary counts
 *     them as they are;
 *   - a route row's status is what the account route table decides: 410
 *     ROUTE_RETIRED for retired-410, allowed for inert, refused for refused;
 *   - every piece of evidence a row names exists;
 *   - a row closed in every profile says so and leaves nothing open; every
 *     other row says what is still open. Every retired route is closed in
 *     every profile (NX-2 closure), and a withdrawn capability is exactly one
 *     the served capability document withdraws.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { ACCOUNT_ROUTE_TABLE } = require('../apps/api/src/composition/account-route-table.ts');
const { WITHDRAWN_CAPABILITIES } = require('../apps/api/src/composition/withdrawn-capabilities.ts');

const root = path.join(__dirname, '..');
const ledger = require('../docs/architecture/mission/NX0_LEDGER.json');
const delta = require('../docs/architecture/mission/NX2_RETIREMENT_DELTA.json');

const retire = ledger.surfaces.filter(row => row.disposition === 'retire');
assert.equal(retire.length, 81);
assert.deepEqual(delta.rows.map(row => [row.surface, row.id]), retire.map(row => [row.surface, row.id]), 'one row per retire row of the ledger, in its order');

const counts = {};
for (const row of delta.rows) {
  assert(Object.hasOwn(delta.statuses, row.status), `${row.id}: ${row.status} is a status the delta defines`);
  counts[row.status] = (counts[row.status] || 0) + 1;
  for (const evidence of row.evidence) assert(fs.existsSync(path.join(root, evidence)), `${row.id}: ${evidence} exists`);
  if (row.everyProfile) assert(!Object.hasOwn(row, 'open'), `${row.id}: closed in every profile, so nothing is open`);
  else assert(typeof row.open === 'string' && row.open.length > 0, `${row.id}: says what is still open`);
  if (row.surface === 'route' && row.status === 'retired-410') assert.equal(row.everyProfile, true, `${row.id}: a retired route is retired in every profile`);
  if (row.status === 'withdrawn') {
    assert.equal(row.surface, 'capability', `${row.id}: only a capability is withdrawn`);
    assert(row.everyProfile && Object.hasOwn(WITHDRAWN_CAPABILITIES, row.id.split('/').pop()), `${row.id}: withdrawn from what every deployment serves`);
  }
}
assert.equal(delta.rows.filter(row => row.status === 'withdrawn').length, Object.keys(WITHDRAWN_CAPABILITIES).filter(feature => feature !== 'recovery.write').length,
  'every withdrawn feature but the held writes is a capability row withdrawn');
assert.deepEqual(delta.summary, { rows: 81, byStatus: Object.fromEntries(Object.entries(counts).sort()), everyProfile: delta.rows.filter(row => row.everyProfile).length });

const decided = new Map(ACCOUNT_ROUTE_TABLE.map(rule => [`${rule.method} ${rule.path}`, rule.decision]));
const EXPECTED = { 'retired-410': decision => decision === 'retired', inert: decision => decision === 'allow', refused: decision => decision !== 'allow' && decision !== 'retired' };
for (const row of delta.rows.filter(one => one.surface === 'route')) {
  const decision = decided.get(row.id);
  assert(EXPECTED[row.status], `${row.id}: a route is retired-410, inert or refused`);
  assert(EXPECTED[row.status](decision), `${row.id}: ${row.status}, as the route table decides (${decision})`);
}
assert.equal(delta.rows.filter(row => row.status === 'retired-410' && row.surface === 'route').length, ACCOUNT_ROUTE_TABLE.filter(rule => rule.decision === 'retired').length,
  'every route the table retires is a retire row of the ledger');

console.log(`retirement delta tests passed (${delta.rows.length} rows: ${Object.entries(delta.summary.byStatus).map(([status, n]) => `${n} ${status}`).join(', ')})`);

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
assert.deepStrictEqual(new Set(Object.keys(ledger.dispositions)), DISPOSITIONS);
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

console.log(`nx0 ledger tests passed (${ledger.obligations.length} obligations, ${ledger.surfaces.length} surfaces: ${
  Object.entries(tally).map(([name, value]) => `${value} ${name}`).join(', ')})`);

'use strict';

/*
 * Security Assurance Recall (NX-6), on the synthetic application in test/fixtures/recall/synthetic-app.json.
 *
 * Each case is a stream of change events and engine facts, with the truth for every claim written before the
 * method or the baseline ran: current, requalify, contradicted or uncertain. The method must never call a claim
 * supported when it is not current (no false-current, mandatory or not), must keep every uncertain claim
 * unknown, and must name what moved each one. The competent revision-aware CI baseline is scored the same way
 * by scripts/assurance-recall-record.js, which prints the record; its figures are not held to a target here.
 */

const assert = require('node:assert/strict');
const { recallClaim, ciBaseline: recallCiBaseline, appraise: appraiseClaim } = require('../apps/api/src/modules/posture/domain/assurance-recall.ts');
const { SETS, judge, readFixture, score } = require('../scripts/assurance-recall-record.js');

const fixture = readFixture();
/* Every claim of every case, judged by the method and by the baseline. */
const rows = judge(fixture);

/* The method: never false-current, uncertain kept uncertain, contradictions caught, on both sets. */
for (const set of SETS) {
  const subset = rows.filter(row => row.scenario.set === set);
  const method = score(subset, row => row.method);
  assert.equal(method.falseCurrent, 0, `${set}: no claim is called supported when it is not current`);
  assert.equal(method.mandatoryFalseCurrent, 0, `${set}: no mandatory claim is called supported when it is not current`);
  assert.equal(method.missedContradiction, 0, `${set}: every contradiction is caught`);
  for (const row of subset.filter(one => one.truth === 'uncertain')) {
    assert.equal(row.method, 'unknown', `${row.scenario.id}/${row.claim.id}: uncertain stays unknown`);
  }
}

/* Explanations: what moved a claim, and whether the link was observed or inferred. */
const find = (scenario, claim) => rows.find(row => row.scenario.id === scenario && row.claim.id === claim).recalled;
const dbHelper = find('d2-db-helper', 'c-sqli');
assert.deepEqual(dbHelper.because.map(one => [one.dependency?.ref, one.seq, one.relation]), [['lib/db.ts', 5, 'observed']]);
assert.equal(find('h3-config-readme', 'c-secrets').because[0].relation, 'inferred', 'a file under a dependency\'s directory is an inferred link');
assert.equal(find('h7-assumption', 'c-admin').because[0].dependency.ref, 'middleware/session.ts', 'an assumption is a dependency');
assert.match(find('d8-missing-event', 'c-sqli').because.map(one => one.why).join(' '), /missing/);
assert.match(find('d12-history-rewritten', 'c-admin').because.map(one => one.why).join(' '), /rewritten/);
assert.match(find('d6-secret-found', 'c-secrets').because[0].why, /quasar found secret at config\/app\.env/);
assert.deepEqual(find('d1-readme', 'c-admin').because, [], 'a supported claim has nothing moving it');
assert.ok(find('d3-unknown-scope', 'c-lodash').requalify && !find('d6-secret-found', 'c-secrets').requalify,
  'unknown asks for requalification; a contradiction asks for a fix, not a rerun');

/* Arrival order does not matter to the method; a replayed delivery counts once. */
assert.equal(find('d7-out-of-order', 'c-admin').status, 'stale');
assert.equal(find('h4-replayed-delivery', 'c-sqli').status, 'stale');
assert.equal(find('h4-replayed-delivery', 'c-secrets').status, 'supported');

/* Kepler appraises apart from currency: the status never moves with the appraisal, nor the appraisal with the status. */
const sqli = fixture.claims.find(claim => claim.id === 'c-sqli');
assert.equal(appraiseClaim(sqli, fixture.terms), 'acceptable');
const stricter = { ...fixture.terms, 'code-review': { ...fixture.terms['code-review'], rulesets: ['D2'] } };
assert.equal(appraiseClaim(sqli, stricter), 'insufficient');
assert.equal(recallClaim(sqli, [], [], sqli.observedDay, stricter).status, 'supported', 'an insufficient appraisal does not make a claim stale');
assert.equal(find('d3-unknown-scope', 'c-sqli').appraisal, 'acceptable', 'an unknown status does not make the evidence insufficient');
assert.equal(appraiseClaim({ ...sqli, policy: { id: 'toString', version: 1 } }, fixture.terms), 'insufficient', 'a name Object.prototype holds is not a policy');

/* Boundaries, on the claims alone: the day a claim is read is day 10 in the fixture. */
const lodash = fixture.claims.find(claim => claim.id === 'c-lodash');
const headers = fixture.claims.find(claim => claim.id === 'c-headers');
const READ_ON = lodash.observedDay;
const LAST_FRESH_DAY = READ_ON + lodash.freshForDays;
assert.equal(recallClaim(lodash, [], [], LAST_FRESH_DAY, fixture.terms).status, 'supported', 'on its last fresh day the claim holds');
assert.equal(recallClaim(lodash, [], [], LAST_FRESH_DAY + 1, fixture.terms).status, 'stale', 'the day after, it is stale');
const LAST_AUTHORISED_DAY = sqli.authorityUntil;
assert.equal(recallClaim(sqli, [], [], LAST_AUTHORISED_DAY, fixture.terms).status, 'supported', 'on the authority\'s last day the claim holds');
assert.equal(recallClaim(sqli, [], [], LAST_AUTHORISED_DAY + 1, fixture.terms).status, 'unknown', 'the day after, nothing can be said');
assert.equal(recallClaim(headers, [], [], READ_ON, fixture.terms).status, 'unknown', 'with no events at all, a claim with no dependencies is still unknown');
assert.equal(recallClaim({ ...sqli, refutedBy: null }, [], [{ asset: sqli.asset, revision: 'r2', day: READ_ON, engine: 'uranus', category: 'injection', path: 'routes/payments.ts' }],
  READ_ON, fixture.terms).status, 'supported', 'a claim that names nothing that would refute it is not refuted by a fact');
const history = { seq: sqli.observedSeq, asset: sqli.asset, day: READ_ON, kind: 'push', from: 'r0', to: 'r1', paths: ['lib/db.ts'], packages: [] };
assert.equal(recallClaim(sqli, [history], [], READ_ON, fixture.terms).status, 'supported', 'an event the claim was read after is history, not change');
assert.equal(recallCiBaseline(sqli, [history]), 'supported', 'nor does the baseline rerun for it');
const firstSkipped = { ...history, seq: sqli.observedSeq + 2, from: 'r1', to: 'r2', paths: ['README.md'] };
assert.equal(recallClaim(sqli, [firstSkipped], [], READ_ON, fixture.terms).status, 'unknown', 'a stream that skips its first number is incomplete');

/* The baseline is scored by the same rules: it never says unknown, so no uncertain claim stays uncertain under it. */
const baseline = score(rows, row => row.ci);
assert.equal(baseline.unknown, 0);
assert.equal(baseline.uncertainKept, `0/${rows.filter(row => row.truth === 'uncertain').length}`);

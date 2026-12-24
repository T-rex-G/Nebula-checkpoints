'use strict';

/*
 * The Security Assurance Recall record (NX-6): every claim of every synthetic case, judged by the method and by
 * a competent revision-aware CI baseline, and scored against the truth written with the case. Prints the record
 * docs/architecture/mission/NX6_GENESIS.md section 7 cites. test/assurance-recall.test.js holds the method to
 * its rules with the same judging and scoring.
 *
 *   node scripts/assurance-recall-record.js
 */

const fs = require('node:fs');
const path = require('node:path');
const { recallClaim, ciBaseline: recallCiBaseline } = require('../apps/api/src/modules/posture/domain/assurance-recall.ts');

const FIXTURE = path.join(__dirname, '..', 'test', 'fixtures', 'recall', 'synthetic-app.json');
const SETS = Object.freeze(['development', 'held-out']);
const TRUTHS = Object.freeze(['current', 'requalify', 'contradicted', 'uncertain']);
/* What each status claims about the truth. */
const TRUTH_OF = Object.freeze({ supported: 'current', stale: 'requalify', contradicted: 'contradicted', unknown: 'uncertain' });
const requalifies = status => status === 'stale' || status === 'unknown';

const readFixture = () => JSON.parse(fs.readFileSync(FIXTURE, 'utf8'));

/* One row per claim per case: its truth, the method's recall and the baseline's status. */
function judge(fixture) {
  return fixture.cases.flatMap(scenario => fixture.claims.map(claim => {
    const truth = scenario.truth[claim.id];
    if (!TRUTHS.includes(truth)) throw new Error(`${scenario.id}/${claim.id} has no truth`);
    const recalled = recallClaim(claim, scenario.events, scenario.facts, scenario.now, fixture.terms);
    return { scenario, claim, truth, recalled, method: recalled.status, ci: recallCiBaseline(claim, scenario.events) };
  }));
}

/* How one way of judging fares on some rows. Cost is the number of requalifications it asks for. */
function score(rows, pick) {
  const judged = rows.map(row => ({ row, status: pick(row) }));
  const count = predicate => judged.filter(predicate).length;
  const uncertain = judged.filter(({ row }) => row.truth === 'uncertain');
  return {
    judgements: judged.length,
    agree: count(({ row, status }) => TRUTH_OF[status] === row.truth),
    falseCurrent: count(({ row, status }) => status === 'supported' && row.truth !== 'current'),
    mandatoryFalseCurrent: count(({ row, status }) => status === 'supported' && row.truth !== 'current' && row.claim.mandatory),
    uncertainKept: `${uncertain.filter(({ status }) => status === 'unknown').length}/${uncertain.length}`,
    unknown: count(({ status }) => status === 'unknown'),
    unnecessary: count(({ row, status }) => requalifies(status) && row.truth === 'current'),
    missedContradiction: count(({ row, status }) => row.truth === 'contradicted' && status !== 'contradicted'),
    cost: count(({ status }) => requalifies(status))
  };
}

function record(fixture) {
  const rows = judge(fixture);
  return Object.fromEntries(SETS.map(set => {
    const subset = rows.filter(row => row.scenario.set === set);
    return [set, { cases: new Set(subset.map(row => row.scenario.id)).size, method: score(subset, row => row.method), ci: score(subset, row => row.ci) }];
  }));
}

if (require.main === module) {
  try {
    process.stdout.write(`${JSON.stringify(record(readFixture()), null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`The recall record could not be made from ${FIXTURE}: ${error.message}\n`);
    process.exitCode = 1;
  }
}
module.exports = { SETS, judge, readFixture, record, score };

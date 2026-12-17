'use strict';

/*
 * Workspace activity, as the page reads it: the plane's answer is taken whole or refused whole, at most its own
 * bound; every stage and reason reads as words, and one the page does not know is spelt out rather than hidden;
 * no event names a person.
 */

const assert = require('node:assert/strict');
const {
  MAX_EVENTS, readActivity, stageLabel, reasonLabel, decisionLabel, actorLabel, onlyDecision, decisionLook
} = require('../apps/web/src/features/activity/activity-model.ts');

const ASSET = '0a1b2c3d-0000-4000-8000-000000000001';
const SCAN = '0a1b2c3d-0000-4000-8000-000000000002';
const event = (overrides = {}) => ({
  at: '2026-12-17T09:30:00Z', stage: 'triage', decision: 'record', reason: 'accepted_risk', actor: 'you',
  assetId: ASSET, fullName: 'acme/app', scanId: null, ...overrides
});

/* Reading the plane's answer. */
{
  const read = readActivity({ events: [event(), event({ stage: 'scan', actor: 'service', scanId: SCAN, decision: 'allow', reason: 'admitted' })], truncated: false });
  assert.ok(read, 'a well-formed answer is read');
  assert.equal(read.events.length, 2);
  assert.equal(read.events[1].scanId, SCAN);
  assert.deepEqual(readActivity({ events: [], truncated: false }), { events: [], truncated: false }, 'an empty workspace reads empty');
  assert.equal(readActivity({ events: [event({ assetId: null, fullName: null })], truncated: true }).events[0].fullName, null,
    'an event without an asset names no repository');
}

/* Refusals: one bad part refuses the whole answer. */
for (const [why, body] of [
  ['not an object', []],
  ['no truncated flag', { events: [] }],
  ['events not a list', { events: {}, truncated: false }],
  ['an unknown decision', { events: [event({ decision: 'maybe' })], truncated: false }],
  ['an unknown actor', { events: [event({ actor: 'alice' })], truncated: false }],
  ['a principal id where an actor goes', { events: [event({ actor: ASSET })], truncated: false }],
  ['a stage that is not a code', { events: [event({ stage: 'Scan!' })], truncated: false }],
  ['a local time', { events: [event({ at: '2026-12-17 09:30' })], truncated: false }],
  ['an asset id that is not a uuid', { events: [event({ assetId: 'abc' })], truncated: false }],
  ['an empty repository name', { events: [event({ fullName: '' })], truncated: false }],
  ['a missing field', { events: [(({ reason, ...rest }) => rest)(event())], truncated: false }],
  ['more than the plane returns', { events: Array.from({ length: MAX_EVENTS + 1 }, () => event()), truncated: true }]
]) {
  assert.equal(readActivity(body), null, `refused: ${why}`);
}
assert.ok(readActivity({ events: Array.from({ length: MAX_EVENTS }, () => event()), truncated: true }), 'exactly the bound is read');

/* Words. */
assert.equal(stageLabel('triage'), 'Finding decision');
assert.equal(stageLabel('admission'), 'Scan requested');
assert.equal(stageLabel('some_new_stage'), 'some new stage', 'an unknown stage is spelt out, not hidden');
assert.equal(stageLabel('constructor'), 'constructor', 'a name Object.prototype holds is not a label');
assert.equal(reasonLabel('not_owner'), 'not the workspace owner');
assert.equal(reasonLabel('proof_stale'), 'proof stale');
assert.deepEqual(['allow', 'deny', 'record'].map(decisionLabel), ['Allowed', 'Refused', 'Recorded']);
assert.deepEqual(['you', 'member', 'service'].map(actorLabel), ['You', 'Another member', 'The service']);

/* Narrowing by outcome. */
{
  const events = [event({ decision: 'deny', reason: 'not_owner' }), event(), event({ decision: 'allow', reason: 'granted' })];
  assert.equal(onlyDecision(events, 'all').length, 3);
  assert.deepEqual(onlyDecision(events, 'deny').map(item => item.reason), ['not_owner']);
  assert.deepEqual(onlyDecision([], 'deny'), []);
}

/* How a decision is drawn beside its word: a refusal is critical, an allowance good, a record only information; each its own shape. */
assert.deepEqual(['deny', 'allow', 'record'].map(decision => decisionLook(decision).tone), ['critical', 'good', 'info']);
assert.equal(new Set(['deny', 'allow', 'record'].map(decision => decisionLook(decision).glyph)).size, 3, 'the three differ without their tone');

console.log('activity model tests passed');

'use strict';

/*
 * Workspace activity, as the page reads it: the plane's answer is taken whole or refused whole, at most its own
 * bound; every stage and reason reads as words, and one the page does not know is spelt out rather than hidden;
 * no event names a person. Each event keeps its key from one read to the next, so a read again marks as new only
 * what the read before did not hold, and the figures beside the filters count no more than was read.
 */

const assert = require('node:assert/strict');
const {
  MAX_EVENTS, readActivity, stageLabel, reasonLabel, decisionLabel, actorLabel, onlyDecision, decisionLook, decisionCounts, withKeys, arrivals, arrivalsText, shownText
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

/* The figures beside the filters: each decision's share of the events read, and all of them; never more than was read. */
{
  const events = [event({ decision: 'deny', reason: 'not_owner' }), event(), event(), event({ decision: 'allow', reason: 'granted' })];
  assert.deepEqual({ ...decisionCounts(events) }, { all: 4, deny: 1, allow: 1, record: 2 });
  assert.deepEqual({ ...decisionCounts([]) }, { all: 0, deny: 0, allow: 0, record: 0 });
  const counts = decisionCounts(events);
  assert.equal(counts.deny + counts.allow + counts.record, counts.all, 'the decisions add up to everything read');
  assert.equal(onlyDecision(withKeys(events), 'record').length, counts.record, 'a filter shows as many as its figure says');
}

/* Keys: alike events are told apart, and a read with newer records above keeps every key the read before gave. */
{
  const keysOf = events => withKeys(events).map(one => one.key);
  const older = [event({ decision: 'deny', reason: 'not_owner' }), event(), event(), event({ stage: 'scan', actor: 'service', scanId: SCAN, decision: 'allow', reason: 'admitted' })];
  const before = keysOf(older);
  assert.equal(new Set(before).size, before.length, 'two events alike in every field have keys of their own');
  assert.equal(before[1] === before[2], false);
  const newer = [event({ at: '2026-12-17T09:31:00Z', reason: 'open' }), event(), ...older];
  const after = keysOf(newer);
  assert.deepEqual(after.slice(2), before, 'the records already read keep their keys when newer ones arrive above them');
  assert.equal(new Set(after).size, after.length);
  assert.deepEqual(withKeys(older).map(({ key, ...rest }) => rest), older, 'a keyed event is the event, with its key beside it');
  assert.equal(after[1].endsWith('#2'), true, 'a third event alike to two read before is numbered after them');

  /* Arrivals: none on the first read; on a read again, only what the read before did not hold. */
  assert.equal(arrivals(null, after).size, 0, 'the first read has nothing to be new against');
  assert.deepEqual([...arrivals(new Set(before), after)], after.slice(0, 2));
  assert.equal(arrivals(new Set(after), after).size, 0, 'a read that finds nothing more marks nothing');
}

/* What a read again says it found: a figure for no more than was read. */
assert.equal(arrivalsText(0, 12, false), 'Nothing new since the last read.');
assert.equal(arrivalsText(1, 12, false), '1 new since the last read.');
assert.equal(arrivalsText(3, 3, false), '3 new since the last read.', 'every record is new, and the plane returned all it holds');
assert.equal(arrivalsText(MAX_EVENTS, MAX_EVENTS, true), `${MAX_EVENTS} or more new since the last read.`, 'every record is new and the plane holds more: more may have come');
assert.equal(arrivalsText(5, MAX_EVENTS, true), '5 new since the last read.', 'a record read before is still there, so nothing newer was left out');

/* How much a filter shows: every record only when the plane returned all it holds, otherwise every record read. */
assert.equal(shownText(12, 12, false), 'Every record shown.');
assert.equal(shownText(MAX_EVENTS, MAX_EVENTS, true), `All ${MAX_EVENTS} records read are shown.`, 'a cut-short answer is not every record');
assert.equal(shownText(3, 12, false), '3 of 12 shown.');
assert.equal(shownText(3, MAX_EVENTS, true), `3 of ${MAX_EVENTS} shown.`);

console.log('activity model tests passed');

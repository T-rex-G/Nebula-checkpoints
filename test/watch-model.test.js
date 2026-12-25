'use strict';

/*
 * What the service scans on its own, as the workspace reads and says it
 * (apps/web/src/features/code-security/watch-model.ts):
 *
 *   - the answer is read only as the plane writes it (nv-control-plane's repo_watch.rs); anything else refuses the whole answer;
 *   - off until an owner turns it on, and never said to be on when it is paused, over, or not getting through;
 *   - a push is never said to have been scanned: one arrived, and a look at the branch found what it found;
 *   - every outcome the store can record of a look reads as words;
 *   - the page asks again only while it is seen, the repository shown is scanned on its own, and no question is out.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const model = require('../apps/web/src/features/code-security/watch-model.ts');
const { reasonLabel, meaningOf, stageLabel } = require('../apps/web/src/features/activity/activity-model.ts');
const { SCAN_TRIGGERS } = require('../apps/web/src/features/code-security/scan-model.ts');

const { readWatches, readBranchEvents, nextWatchPoll, watchLabel, watchLook, watchSentence, lookText, deliveryText, outcomeText, eventOutcome, moveText, sourceText, submitLabel, triggerText } = model;

const ASSET = '6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f';
const SCAN = '0b8f5e2a-7c1d-4e3f-9a6b-5c4d3e2f1a01';
const time = at => `<${at}>`;
/* As repo_watch.rs writes one, every field there. */
const watch = (over = {}) => ({
  assetId: ASSET, fullName: 'octo/alpha', branch: 'main', onPush: true, every: 'day', state: 'active', endedReason: null, endedAt: null, approvedAt: '2026-12-20T09:00:00Z',
  expiresAt: '2027-03-20T09:00:00Z', lastLookAt: '2026-12-20T10:00:00Z', lastOutcome: 'no_new_commit', failures: 0, nextLookAt: '2026-12-20T11:00:00Z',
  lastDeliveryAt: null, pending: 0, liveScanId: null, ...over
});
const queue = { workers: true, workerAskedAt: '2026-12-20T10:00:01Z', full: false, atOnce: 4 };
const answer = (watches, over = {}) => ({ watches, most: 50, looks: true, queue, ...over });
const one = over => readWatches(answer([watch(over)])).watches[0];
/* A service that looks; one its operator switched off; one with no scanner. */
const service = { looks: true, queue };
const off = { looks: false, queue };
const bare = { looks: false, queue: { ...queue, workers: false } };

/* Read as written, or not at all. */
assert.deepEqual(readWatches(answer([])), { watches: [], most: 50, looks: true, queue });
const { fullName: _, ...kept } = watch();
assert.deepEqual(one(), kept);
assert.equal(one({ state: 'ended', endedReason: 'owner', endedAt: '2026-12-21T09:00:00Z' }).endedReason, 'owner');
for (const [why, body] of [
  ['no list', { most: 50, looks: true, queue }], ['no bound', { watches: [], looks: true, queue }], ['not whether it looks at all', { watches: [], most: 50, queue }], ['a queue that is not one', answer([], { queue: { workers: 'yes' } })],
  ['a state it does not know', answer([watch({ state: 'on' })])], ['a schedule it does not know', answer([watch({ every: 'hour' })])],
  ['ended with no reason', answer([watch({ state: 'ended' })])], ['a reason while it is on', answer([watch({ endedReason: 'owner' })])],
  ['a count below nought', answer([watch({ pending: -1 })])], ['no end to the approval', answer([watch({ expiresAt: null })])], ['one of two broken', answer([watch(), watch({ branch: '' })])]
]) assert.equal(readWatches(body), null, why);

const event = (over = {}) => ({
  eventId: 'e1', source: 'delivery', branch: 'main', before: 'a'.repeat(40), after: 'b'.repeat(40), occurredAt: null, receivedAt: '2026-12-20T10:00:00Z',
  state: 'settled', outcome: 'scan_queued', settledAt: '2026-12-20T10:00:03Z', scanId: SCAN, ...over
});
const events = over => readBranchEvents({ assetId: ASSET, events: [event(over)] });
assert.equal(events()[0].scanId, SCAN);
assert.equal(events({ state: 'pending', outcome: null, settledAt: null, scanId: null })[0].outcome, null);
for (const [why, over] of [['another source', { source: 'person' }], ['settled with nothing said', { outcome: null }], ['waiting with an outcome', { state: 'pending' }]]) {
  assert.equal(events(over), null, why);
}
assert.equal(readBranchEvents({}), null);

/* Off until turned on; paused, over and failing are never "On" alone. */
const all = [null, one(), one({ state: 'paused' }), one({ state: 'ended', endedReason: 'expired' }), one({ failures: 2, lastOutcome: 'provider_timeout' })];
assert.deepEqual(all.map(each => watchLabel(each, service)), ['Off', 'On', 'Paused', 'Off', 'On, not getting through']);
assert.equal(watchLook(one(), service).tone, 'good');
assert.notEqual(watchLook(one({ failures: 1 }), service).tone, 'good');
assert.equal(watchSentence(null, service, time), 'Off. This repository is scanned only when you ask.');
/* A schedule scans its commit again; pushes alone never do. */
assert.equal(watchSentence(one(), service, time), 'Scanned when main moves, and every day, until <2027-03-20T09:00:00Z>.');
assert.equal(watchSentence(one({ every: null }), service, time), 'Scanned when main moves, until <2027-03-20T09:00:00Z>. A new commit is scanned once.');
assert.equal(watchSentence(one({ onPush: false, every: 'week' }), service, time), 'Scanned every week, until <2027-03-20T09:00:00Z>.');
assert.match(watchSentence(one({ state: 'paused' }), service, time), /^Paused: nothing is scanned on its own until you resume it\./);
/* Where the service looks at nothing, what is turned on is never said to run, nor a look or an hour promised. */
for (const at of [off, bare]) {
  assert.deepEqual(all.map(each => watchLabel(each, at)), ['Off', 'On, not running', 'Paused', 'Off', 'On, not running']);
  assert.notEqual(watchLook(one(), at).tone, 'good');
  assert.match(watchSentence(one(), at, time), /^Turned on, but this service makes no automatic scans at present\./);
  assert.match(lookText(one(), at, time), /nothing is looked at until/);
  assert.equal(deliveryText(one(), at, time), 'GitHub has told of no push yet.');
}
assert.match(lookText(one(), off, time), /operator has switched automatic scans off/);
assert.match(lookText(one(), bare, time), /^No scanner is set up/);
for (const endedReason of ['owner', 'access_ended', 'expired', 'approver_not_owner', 'one_from_later']) {
  const said = watchSentence(one({ state: 'ended', endedReason }), service, time);
  assert.match(said, /^(Turned off|Ended)/, endedReason);
  assert.match(said, /scanned only when you ask\.$/, endedReason);
}

/* What the form's button does. */
assert.equal(submitLabel(null, { onPush: true, every: null }), 'Turn on for 90 days');
assert.equal(submitLabel(one(), { onPush: true, every: 'day' }), 'Renew for 90 days');
assert.equal(submitLabel(one(), { onPush: true, every: 'week' }), 'Save, for 90 days');

/* Where the looks stand. */
assert.equal(lookText(one(), service, time), 'Last look at main, <2026-12-20T10:00:00Z>: nothing new, its commit is already scanned. Next look: <2026-12-20T11:00:00Z>.');
assert.equal(lookText(one({ lastLookAt: null, lastOutcome: null }), service, time), 'main has not been looked at yet. Next look: <2026-12-20T11:00:00Z>.');
assert.match(lookText(one({ liveScanId: SCAN, nextLookAt: null }), service, time), /^A scan is under way\./);
assert.equal(lookText(one({ failures: 1, lastOutcome: 'provider_timeout' }), service, time), 'The last look did not get through: GitHub did not answer in time. Next look: <2026-12-20T11:00:00Z>.');
assert.match(lookText(one({ failures: 3, lastOutcome: 'provider_forbidden' }), service, time), /^The last 3 looks did not get through: GitHub refused access\./);
assert.match(lookText(one({ failures: 1, lastOutcome: 'look_lost' }), service, time), /^The last look did not get through: the service stopped before it was answered\./);
/* Waiting for room is that, whether or not it was ever looked at; and what failed before it waited is not hidden by it, as the mark beside it says too. */
for (const [over, label, said] of [
  [{}, 'On', /^main waits to be looked at, for want of room: /], [{ lastLookAt: null }, 'On', /^main waits to be looked at, for want of room: /],
  [{ failures: 2 }, 'On, not getting through', /^The last 2 looks did not get through, and the next waits, for want of room: /]
]) {
  const waiting = one({ lastOutcome: 'no_room', ...over });
  assert.match(lookText(waiting, service, time), said, JSON.stringify(over));
  assert.match(lookText(waiting, service, time), /half of the workspace's places.*five minutes apart.*24 times a day.*in an hour\. Next look: </, 'every bound that may hold it is named');
  assert.equal(watchLabel(waiting, service), label);
}
/* On a schedule alone, the end of a scan brings no look. */
assert.equal(lookText(one({ onPush: false, liveScanId: SCAN, nextLookAt: null }), service, time), 'A scan is under way.');
for (const state of ['paused', 'ended']) assert.equal(lookText(one({ state, endedReason: state === 'ended' ? 'owner' : null }), service, time), null);

/* Whether pushes arrive: one told of is never said to be scanned. */
assert.match(deliveryText(one(), service, time), /^GitHub has told of no push yet\. .*about once an hour\.$/);
assert.equal(deliveryText(one({ lastDeliveryAt: '2026-12-20T10:00:00Z', pending: 2 }), service, time), 'GitHub last told of a push <2026-12-20T10:00:00Z>. 2 pushes wait for the next look.');
assert.equal(deliveryText(one({ onPush: false }), service, time), null);
assert.equal(moveText(events()[0]), 'main went from aaaaaaa to bbbbbbb');
assert.equal(moveText(events({ before: null })[0]), 'main went to bbbbbbb');
assert.notEqual(sourceText(events()[0]), sourceText(events({ source: 'look' })[0]));
/* What a move led to is said of where the branch then was: a later push may have moved it on. */
assert.equal(eventOutcome(events()[0]), 'A scan was queued, of the commit the branch was then at.');
assert.match(eventOutcome(events({ outcome: 'no_new_commit' })[0]), /^The branch was then at/);
assert.equal(eventOutcome(events({ state: 'pending', outcome: null, scanId: null })[0]), 'Waiting for the next look.');
assert.deepEqual([null, ...SCAN_TRIGGERS].map(triggerText), [null, null, 'after a push', 'on its schedule', 'after the branch had moved']);

/* Every outcome and reason the store and the plane write for a look or an approval has words of its own here. */
const native = (...file) => fs.readFileSync(path.join(__dirname, '..', 'native', ...file), 'utf8');
const store = native('crates', 'nv-authority-pg', 'src', 'watch.rs');
const written = [...new Set([...store.matchAll(/(?:Nothing|Later)\("([a-z_]+)"|"(scan_queued|watch_[a-z_]+)"/g)].map(match => match[1] ?? match[2]).filter(code => code !== 'watch_id'))];
assert.ok(written.length >= 14, `the store's codes are found: ${written.join(' ')}`);
const spelt = code => code.replaceAll('_', ' ');
for (const code of ["'look_lost'", "'no_room'"]) assert.ok(store.includes(code), `the store writes ${code}`);
/* What became of a watch is the last look's to say, or the activity's; `watch_ended` is an event's alone, where it is read below. */
for (const code of [...written, 'look_lost']) assert.notEqual(outcomeText(code), spelt(code), `${code} has words`);
/* What settles an event: a look's answer, or the end of the approval. */
const settles = [...new Set([...store.matchAll(/(?:Nothing\(|settle_events\(c, &watch, None, )"([a-z_]+)"/g)].map(match => match[1])), 'scan_queued'];
assert.ok(settles.length >= 6, `what settles an event is found: ${settles.join(' ')}`);
for (const outcome of settles) assert.notEqual(eventOutcome({ outcome }).toLowerCase(), `${reasonLabel(outcome)}.`, `${outcome} says what became of the move`);
/* Why a look is refused is the authority's to say (connection.rs): each of its reasons has words. */
const denials = [...native('crates', 'nv-authority', 'src', 'connection.rs').matchAll(/AssetDenial::\w+(?:\(_\))? => "([a-z_]+)"/g)].map(match => match[1]);
assert.ok(denials.length >= 20, `the authority's reasons are found: ${denials.join(' ')}`);
for (const code of denials) assert.notEqual(reasonLabel(code), spelt(code), `${code} has words`);
const loop = native('apps', 'nv-control-plane', 'src', 'repo_watch.rs');
for (const code of ['proof_stale', 'store_unavailable']) {
  assert.ok(loop.includes(`"${code}"`), `the loop writes ${code}`);
  assert.notEqual(reasonLabel(code), spelt(code), `${code} has words`);
}
for (const code of ['admitted_push', 'admitted_schedule', 'admitted_catch_up']) assert.notEqual(reasonLabel(code), spelt(code), `${code} has words`);
assert.equal(stageLabel('watch'), 'Automatic scans');
const record = over => ({ at: '2026-12-20T10:00:00Z', stage: 'watch', decision: 'deny', reason: 'provider_unavailable', actor: 'service', assetId: ASSET, fullName: 'octo/alpha', scanId: null,
  eventId: SCAN, scanStage: null, findingId: null, ...over });
assert.match(meaningOf(record()), /tried again/, 'a look that failed is not said to be a scan that never began');
assert.match(meaningOf(record({ decision: 'record', reason: 'watch_access_ended' })), /does not turn automatic scans back on/);

/* Asked again only while it is seen, scanned on its own, and not already being asked. */
const at = over => nextWatchPoll({ watch: { state: 'active', liveScanId: null }, failed: false, visible: true, asking: false, ...over });
/* Whatever may change unasked: what stands, paused too; a scan that outlasts its approval; and an answer that did not come. */
for (const over of [{}, { watch: { state: 'paused', liveScanId: null } }, { watch: { state: 'ended', liveScanId: SCAN } }, { watch: null, failed: true }]) {
  assert.equal(at(over), model.WATCH_POLL_MS, JSON.stringify(over));
}
for (const over of [{ visible: false }, { asking: true }, { watch: { state: 'ended', liveScanId: null } }, { watch: null }, { failed: true, visible: false }, { failed: true, asking: true }]) {
  assert.equal(at(over), null, JSON.stringify(over));
}

console.log('watch-model.test: ok');

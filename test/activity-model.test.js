'use strict';

/*
 * Workspace activity, as the page reads it: the plane's answer is taken whole or refused whole, at most its own
 * bound; every stage and reason reads as words, and one the page does not know is spelt out rather than hidden;
 * no event names a person. Each event keeps its key from one read to the next, so a read again marks as new only
 * what the read before did not hold, and the figures beside the filters count no more than was read.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  MAX_EVENTS, readActivity, stageLabel, reasonLabel, decisionLabel, actorLabel, decisionLook, decisionCounts, isStep, withKeys, arrivals, arrivalsText, shownText,
  activityPath, activityStream, readFollowed, followingView, withNewer, withOlder, olderStillApplies, stageNote, ACTIVITY_STAGES, NO_FACETS, narrowed, facetCounts, byDay, dayHeading, meaningOf, eventLink
} = require('../apps/web/src/features/activity/activity-model.ts');
const { addressFilters } = require('../apps/web/src/features/code-security/findings-address.ts');

const ASSET = '0a1b2c3d-0000-4000-8000-000000000001';
const SCAN = '0a1b2c3d-0000-4000-8000-000000000002';
/* Each record its own id, as the plane gives it. */
let serial = 0;
const nextId = () => `0a1b2c3d-0000-4000-8000-${String((serial += 1)).padStart(12, '0')}`;
const event = (overrides = {}) => ({
  at: '2026-12-17T09:30:00Z', stage: 'triage', decision: 'record', reason: 'accepted_risk', actor: 'you',
  assetId: ASSET, fullName: 'acme/app', scanId: null, eventId: nextId(), scanStage: null, findingId: null, ...overrides
});
const CURSOR = `1766256000123456_${ASSET}`;
const COMMIT = '3f9a1c2d'.repeat(5);
const CHANGE = Object.freeze({ findings: 6, complete: true, since: COMMIT, added: 2, gone: 1, alike: true });

/* Reading the plane's answer. */
{
  const read = readActivity({ events: [event(), event({ stage: 'scan', actor: 'service', scanId: SCAN, decision: 'allow', reason: 'admitted' })], truncated: false });
  assert.ok(read, 'a well-formed answer is read');
  assert.equal(read.events.length, 2);
  assert.equal(read.events[1].scanId, SCAN);
  assert.deepEqual(readActivity({ events: [], truncated: false }), { events: [], truncated: false, nextCursor: null, liveCursor: null }, 'an empty workspace reads empty');
  assert.equal(readActivity({ events: [], truncated: false, liveCursor: CURSOR }).liveCursor, CURSOR, 'where to follow from');
  assert.equal(readActivity({ events: [event()], truncated: true, nextCursor: CURSOR }).nextCursor, CURSOR, 'where the older page starts');
  assert.equal(readActivity({ events: [event({ stage: 'scan', scanStage: 'reading' })], truncated: false }).events[0].scanStage, 'reading');
  assert.equal(readActivity({ events: [event({ stage: 'triage', findingId: 'f-sql_orders' })], truncated: false }).events[0].findingId, 'f-sql_orders',
    'the finding a triage decision was about');
  assert.equal(readActivity({ events: [event({ stage: 'triage' })], truncated: false }).events[0].findingId, null, 'an earlier triage row names none');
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
  ['more than the plane returns', { events: Array.from({ length: MAX_EVENTS + 1 }, () => event()), truncated: true }],
  ['no id', { events: [event({ eventId: undefined })], truncated: false }],
  ['an id that is not a uuid', { events: [event({ eventId: 'e1' })], truncated: false }],
  ['a scan stage that is not a code', { events: [event({ scanStage: 'Reading!' })], truncated: false }],
  ['no finding id said', { events: [event({ findingId: undefined })], truncated: false }],
  ['a finding id migration 045 refuses', { events: [event({ stage: 'triage', findingId: 'f sql' })], truncated: false }],
  ['an empty finding id', { events: [event({ stage: 'triage', findingId: '' })], truncated: false }],
  ['a finding id too long', { events: [event({ stage: 'triage', findingId: 'f'.repeat(129) })], truncated: false }],
  ['a cursor the plane would not write', { events: [], truncated: true, nextCursor: 'yesterday' }],
  ['nowhere to follow from', { events: [], truncated: false, liveCursor: 'now' }],
  ['a commit that is not one', { events: [event({ commit: 'main' })], truncated: false }],
  ['a change without its figures', { events: [event({ change: { ...CHANGE, added: undefined } })], truncated: false }],
  ['a change since something that is no commit', { events: [event({ change: { ...CHANGE, since: 'before' } })], truncated: false }],
  ['a change that does not say whether the two are alike', { events: [event({ change: { ...CHANGE, alike: 'yes' } })], truncated: false }]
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
assert.equal(reasonLabel('some_new_reason'), 'some new reason', 'a reason without words is shown as recorded');
assert.deepEqual(['allow', 'deny', 'record'].map(decisionLabel), ['Allowed', 'Refused', 'Recorded']);
assert.deepEqual(['you', 'member', 'service'].map(actorLabel), ['You', 'Another member', 'The service']);

/* Narrowing what was read: by stage, decision and repository together; each facet's figures are what choosing a value would show. */
{
  const OTHER = '0a1b2c3d-0000-4000-8000-0000000000ff';
  const events = [
    event({ decision: 'deny', reason: 'not_owner', stage: 'admission' }), event(), event({ decision: 'allow', reason: 'granted', stage: 'select' }),
    event({ stage: 'scan', decision: 'record', reason: 'published', assetId: OTHER, fullName: 'acme/other' }), event({ stage: 'scan', decision: 'deny', reason: 'source_unavailable' })
  ];
  assert.equal(narrowed(events, NO_FACETS).length, 5);
  assert.deepEqual(narrowed(events, { ...NO_FACETS, decision: 'deny' }).map(one => one.reason), ['not_owner', 'source_unavailable']);
  assert.deepEqual(narrowed(events, { stage: 'scan', decision: 'deny', assetId: ASSET }).map(one => one.reason), ['source_unavailable'], 'facets narrow together');
  assert.deepEqual(narrowed([], { ...NO_FACETS, decision: 'deny' }), []);
  /* A stage's figure keeps the other facets: with refusals chosen, scan holds one and select none (absent, not a nought). */
  assert.deepEqual([...facetCounts(events, { ...NO_FACETS, decision: 'deny' }, 'stage')], [['admission', 1], ['scan', 1]]);
  assert.deepEqual([...facetCounts(events, { ...NO_FACETS, stage: 'scan' }, 'stage')], [['admission', 1], ['triage', 1], ['select', 1], ['scan', 2]],
    'a facet\'s own choice does not narrow its own figures');
  assert.deepEqual([...facetCounts(events, NO_FACETS, 'assetId')], [[ASSET, 4], [OTHER, 1]]);
  const counts = decisionCounts(narrowed(events, { ...NO_FACETS, stage: 'scan' }));
  assert.equal(narrowed(events, { ...NO_FACETS, stage: 'scan', decision: 'deny' }).length, counts.deny, 'a decision shows as many as its figure says');
}

/* By day: each day once, newest first as read, with a heading in words. */
{
  const utcDay = at => at.slice(0, 10);
  const days = byDay([event({ at: '2026-12-20T09:00:00Z' }), event({ at: '2026-12-20T01:00:00Z' }), event({ at: '2026-12-19T23:00:00Z' }), event({ at: '2026-12-17T08:00:00Z' })], utcDay);
  assert.deepEqual(days.map(one => [one.day, one.events.length]), [['2026-12-20', 2], ['2026-12-19', 1], ['2026-12-17', 1]]);
  assert.deepEqual(byDay([], utcDay), []);
  assert.equal(dayHeading('2026-12-20', '2026-12-20', '2026-12-19'), 'Today');
  assert.equal(dayHeading('2026-12-19', '2026-12-20', '2026-12-19'), 'Yesterday');
  assert.match(dayHeading('2026-12-17', '2026-12-20', '2026-12-19'), /17/, 'an older day is its date');
}

/* What a record means and where it leads: a failure says what followed, a refusal that nothing was done; ids only in the address. */
{
  assert.match(meaningOf(event({ stage: 'scan', decision: 'record', reason: 'attempts_spent' })), /failed with no result.*still stands, marked not current/);
  assert.match(meaningOf(event({ stage: 'admission', decision: 'deny', reason: 'provider_unavailable' })), /no scan was started/);
  assert.equal(meaningOf(event({ stage: 'connect', decision: 'deny', reason: 'some_new_reason' })), 'Refused, so nothing it asked for was done.');
  assert.equal(meaningOf(event({ stage: 'select', decision: 'allow', reason: 'granted' })), null, 'a reason that says it all gets nothing more');
  assert.deepEqual(eventLink(event({ stage: 'scan', scanId: SCAN })), { to: `/workspace/security/code?asset=${ASSET}&scan=${SCAN}`, text: 'Open the scan' });
  assert.deepEqual(eventLink(event({ stage: 'triage' })), { to: `/workspace/findings?repo=${ASSET}&status=all`, text: 'Open its findings' },
    'a triage row that names no finding leads to its repository\'s decisions, never to a finding');
  /* A triage decision that names its finding opens that finding, by the address the findings page reads, whatever its status. */
  const decided = eventLink(event({ stage: 'triage', findingId: 'f-md5-token' }));
  assert.deepEqual(decided, { to: `/workspace/findings?status=all&repo=${ASSET}&finding=${ASSET}%2Ff-md5-token`, text: 'Open the finding' });
  assert.equal(addressFilters(decided.to.slice(decided.to.indexOf('?'))).finding, `${ASSET}/f-md5-token`, 'the findings page opens it');
  /* Every id activity accepts (migration 045) is one the findings page opens, an engine's own "_x" and "-x" included. */
  for (const id of ['_x', '-x', 'A'.repeat(128)]) {
    const link = eventLink(event({ stage: 'triage', findingId: id }));
    assert.equal(addressFilters(link.to.slice(link.to.indexOf('?'))).finding, `${ASSET}/${id}`, id);
  }
  assert.equal(eventLink(event({ stage: 'triage', findingId: 'f-1', assetId: null, fullName: null })), null, 'no repository, no address for the finding');
  assert.equal(eventLink(event({ stage: 'select', reason: 'granted' })).to, `/workspace/security/code?asset=${ASSET}`);
  assert.deepEqual(eventLink(event({ stage: 'verify', assetId: null, fullName: null })), { to: '/workspace/management/integrations', text: 'Open Integrations' });
  assert.equal(eventLink(event({ stage: 'some_new_stage', assetId: null, fullName: null })), null, 'nowhere to lead, no link');
  /* A site is no repository: its record opens the site, while the workspace keeps it. */
  const seen = event({ stage: 'site', reason: 'site_verified', fullName: 'example-fixture.com' });
  assert.deepEqual(eventLink(seen), { to: `/workspace/assets/sites?site=${ASSET}`, text: 'Open the site' });
  assert.equal(eventLink({ ...seen, fullName: null }), null, 'a site whose history was deleted is nowhere to open');
  assert.ok(readActivity({ events: [event({ stage: 'site', fullName: 'a'.repeat(253) })], truncated: false }), 'the longest name DNS allows');
}

/* Every reason a connection, a repository or a lookup can be recorded with has words here, read from where the plane names them. */
{
  const crates = path.join(__dirname, '..', 'native', 'crates');
  const source = (...file) => fs.readFileSync(path.join(crates, ...file), 'utf8');
  const connection = source('nv-authority', 'src', 'connection.rs');
  const store = source('nv-authority-pg', 'src', 'assets.rs');
  const codes = text => [...text.matchAll(/"([a-z]+(?:_[a-z]+)*)"/g)].map(([, code]) => code);
  /* The body of the function or impl that starts at `head`, up to the brace that closes it at its own indentation. */
  const body = (text, head, close) => {
    const from = text.indexOf(head);
    assert.ok(from >= 0, head);
    return text.slice(from, text.indexOf(close, from));
  };
  const recorded = new Set([
    ...codes(body(connection, 'impl Refusal {', '\n}\n')),
    ...codes(body(connection, 'impl ProviderFailure {', '\n}\n')),
    ...codes(body(connection, 'pub fn effect(', '\n}\n')),
    ...codes(body(store, 'impl Refused {', '\n}\n')),
    ...[...source('nv-authority-pg', 'src', 'lookups.rs').matchAll(/["'](lookup_(?!id\b)[a-z_]+)["']/g)].map(([, code]) => code),
    'recorded', 'reverify', 'provider_removed', 'worker_failed', 'token_scope_mismatch'
  ]);
  assert.ok(recorded.size > 35, [...recorded].join(', '));
  for (const reason of recorded) assert.notEqual(reasonLabel(reason), reason.replaceAll('_', ' '), `${reason} has words`);
}

/* Every reason the site store can audit has words here: its own literals, and what the domain's rules answer. */
{
  const crates = path.join(__dirname, '..', 'native', 'crates');
  const store = ['sites.rs', path.join('sites', 'schedule.rs')].map(file => fs.readFileSync(path.join(crates, 'nv-authority-pg', 'src', file), 'utf8')).join('\n');
  const rules = fs.readFileSync(path.join(crates, 'nv-authority', 'src', 'site.rs'), 'utf8');
  /* What a request is refused with before anything is written, so never a record. */
  const unwritten = ['site_exists', 'site_limit', 'site_daily_limit', 'site_verification_under_way', 'site_reads_under_way', 'site_method_unfit', 'site_policy_terms',
    'site_not_verified', 'site_ticket_used'];
  const audited = [...new Set([...`${store}${rules}`.matchAll(/"(site_[a-z_]+)"/g)].map(([, reason]) => reason))].filter(reason => !unwritten.includes(reason));
  assert.ok(audited.length > 25, audited.join(', '));
  for (const reason of audited) assert.notEqual(reasonLabel(reason), reason.replaceAll('_', ' '), `${reason} has words`);
  assert.equal(stageLabel('site'), 'Domain or site');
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
  assert.equal(narrowed(withKeys(events), { ...NO_FACETS, decision: 'record' }).length, counts.record, 'a filter shows as many as its figure says');
}

/* A step on the way is told from what came of it; a refusal, a changed result and a record of a kind not known here never pass for a step. */
{
  const scan = over => event({ stage: 'scan', actor: 'service', scanId: ASSET, ...over });
  const same = { ...CHANGE, added: 0, gone: 0 };
  const steps = [scan({ reason: 'tree_listed' }), scan({ stage: 'admission', decision: 'allow', reason: 'admitted' }), event({ stage: 'verify', decision: 'allow', reason: 'verified' }), scan({ reason: 'published', change: same })];
  const news = [event({ stage: 'connect', decision: 'allow', reason: 'verified' }), scan({ reason: 'attempts_spent' }), scan({ stage: 'admission', decision: 'deny', reason: 'admitted' }), scan({ reason: 'published', change: null }),
    scan({ reason: 'published', change: { ...same, added: 1 } }), scan({ reason: 'published', change: { ...same, gone: 1 } }), scan({ reason: 'published', change: { ...same, alike: false } }),
    event(), event({ stage: 'advisory', reason: 'advisory_changed' }), event({ stage: 'later', reason: 'something_else' })];
  assert.deepEqual(steps.map(isStep), steps.map(() => true));
  assert.deepEqual(news.map(isStep), news.map(() => false));
}

/* Keys: each record's own id, so alike events are told apart and a read with newer records above keeps every key the read before gave. */
{
  const keysOf = events => withKeys(events).map(one => one.key);
  const older = [event({ decision: 'deny', reason: 'not_owner' }), event(), event(), event({ stage: 'scan', actor: 'service', scanId: SCAN, decision: 'allow', reason: 'admitted' })];
  const before = keysOf(older);
  assert.equal(new Set(before).size, before.length, 'two events alike in every field have keys of their own');
  assert.deepEqual(before, older.map(one => one.eventId), 'the key is the record\'s own id');
  const newer = [event({ at: '2026-12-17T09:31:00Z', reason: 'open' }), event(), ...older];
  const after = keysOf(newer);
  assert.deepEqual(after.slice(2), before, 'the records already read keep their keys when newer ones arrive above them');
  assert.equal(new Set(after).size, after.length);
  assert.deepEqual(withKeys(older).map(({ key, ...rest }) => rest), older, 'a keyed event is the event, with its key beside it');

  /* Arrivals: none on the first read; on a read again, only what the read before did not hold. */
  assert.equal(arrivals(null, after).size, 0, 'the first read has nothing to be new against');
  assert.deepEqual([...arrivals(new Set(before), after)], after.slice(0, 2));
  assert.equal(arrivals(new Set(after), after).size, 0, 'a read that finds nothing more marks nothing');
}

/* What a read again says it found: a figure for no more than was read. */
assert.equal(arrivalsText(0, 12, false), 'Nothing new since the last refresh.');
assert.equal(arrivalsText(0, 12, false, 2), 'Nothing new is listed since the last refresh; 2 steps on the way were recorded.', 'what is not listed is not told as marked in the list');
assert.equal(arrivalsText(1, 12, false, 2), '1 new since the last refresh.');
assert.equal(arrivalsText(1, 12, false), '1 new since the last refresh.');
assert.equal(arrivalsText(3, 3, false), '3 new since the last refresh.', 'every record is new, and the plane returned all it holds');
assert.equal(arrivalsText(MAX_EVENTS, MAX_EVENTS, true), `${MAX_EVENTS} or more new since the last refresh.`, 'every record is new and the plane holds more: more may have come');
assert.equal(arrivalsText(5, MAX_EVENTS, true), '5 new since the last refresh.', 'a record read before is still there, so nothing newer was left out');

/* How much a filter shows: every record only when the plane returned all it holds, otherwise every record read. */
assert.equal(shownText(12, 12, false), 'Every record shown.');
assert.equal(shownText(MAX_EVENTS, MAX_EVENTS, true), `All ${MAX_EVENTS} records read are shown.`, 'a cut-short answer is not every record');
assert.equal(shownText(3, 12, false), '3 of 12 shown.');
assert.equal(shownText(3, MAX_EVENTS, true), `3 of ${MAX_EVENTS} shown.`);

/* Pages and filters: asked of the plane in a fixed order, older pages added below, each record once. */
{
  assert.equal(activityPath(), '/api/assets/v1/activity');
  assert.equal(activityPath({ stage: 'scan', decision: null, assetId: ASSET, scanId: SCAN, before: CURSOR }),
    `/api/assets/v1/activity?before=${CURSOR}&stage=scan&assetId=${ASSET}&scanId=${SCAN}`);
  assert.equal(activityPath({ decision: 'deny' }), '/api/assets/v1/activity?decision=deny');
  const first = readActivity({ events: [event(), event()], truncated: true, nextCursor: CURSOR });
  const overlap = first.events[1];
  const second = readActivity({ events: [overlap, event()], truncated: false, nextCursor: null });
  const both = withOlder(first, second);
  assert.deepEqual(both.events.map(one => one.eventId), [first.events[0].eventId, overlap.eventId, second.events[1].eventId], 'each record once, older below');
  assert.deepEqual([both.truncated, both.nextCursor], [false, null], 'the older page says what remains');
  assert.ok(ACTIVITY_STAGES.includes('scan') && ACTIVITY_STAGES.includes('cancel'));
  assert.equal(stageLabel('cancel'), 'Scan cancellation');
}

/* Where a scan stood, said only where it stopped or was refused. */
{
  assert.equal(stageNote(event({ stage: 'scan', reason: 'lease_lapsed', scanStage: 'analysing' })), 'at analysing the code');
  assert.equal(stageNote(event({ stage: 'scan', decision: 'deny', reason: 'proof_stale', scanStage: 'reading' })), 'at reading files');
  assert.equal(stageNote(event({ stage: 'scan', reason: 'tree_listed', scanStage: 'listing' })), null, 'a step that went on is not a stop');
  assert.equal(stageNote(event({ stage: 'scan', reason: 'lease_lapsed', scanStage: 'pondering' })), null, 'a stage with no words here is not said');
  assert.equal(reasonLabel('attempts_spent'), 'no attempts left');
  assert.equal(reasonLabel('provider_unavailable'), 'GitHub could not be asked');
}

/* What came while the page was open: each once, by its time, above what was read; and where the page stands with older records is left alone. */
{
  assert.equal(activityStream('w-1', null), '/api/assets/v1/activity/stream?workspace=w-1');
  assert.equal(activityStream('w-1', CURSOR), `/api/assets/v1/activity/stream?workspace=w-1&after=${CURSOR}`);
  const at = minute => `2026-12-17T09:${minute}:00Z`;
  const read = readActivity({ events: [event({ at: at(30) }), event({ at: at(28) })], truncated: true, nextCursor: CURSOR, liveCursor: CURSOR });
  const [late, first, second] = [event({ at: at(29) }), event({ at: at(31) }), event({ at: at(31) })];
  const now = withNewer(read, readFollowed(JSON.stringify({ events: [read.events[0], late, first, second] })));
  assert.deepEqual(now.events.map(one => one.eventId), [second, first, read.events[0], late, read.events[1]].map(one => one.eventId));
  assert.deepEqual([now.truncated, now.nextCursor, now.liveCursor], [true, CURSOR, CURSOR]);
  assert.equal(withNewer(now, readFollowed(JSON.stringify({ events: [first, late] }))), now, 'what came already changes nothing');
  const older = withOlder(now, readActivity({ events: [event({ at: at(20) })], truncated: false }));
  assert.deepEqual([older.events.length, older.truncated, older.nextCursor, older.liveCursor], [6, false, null, CURSOR]);
  /* What is not what the server writes brings nothing. */
  for (const text of [undefined, '', '{', '[]', '{"events":{}}', JSON.stringify({ events: [event({ actor: 'alice' })] }), JSON.stringify({ events: Array.from({ length: MAX_EVENTS + 1 }, () => event()) })]) {
    assert.equal(readFollowed(text), null, String(text).slice(0, 40));
  }
  assert.deepEqual(['live', 'connecting', 'off'].map(state => followingView(state).label), ['Live', 'Connecting', 'Not live']);
  assert.match(followingView('off').sentence, /Refresh/, 'a page that is not told says what to do');
}

/* What a result changed: new and no longer found are said only where the two scans looked at the same things. */
{
  const LATER = 'e5a7c9b1'.repeat(5);
  const said = (change, commit = LATER) => meaningOf(readActivity({ events: [event({ stage: 'scan', decision: 'allow', reason: 'published', commit, change: { ...CHANGE, ...change } })], truncated: false }).events[0]);
  assert.equal(said({}), 'The scan finished and its result was published. 6 findings. New since 3f9a1c2: 2. Verified resolved since 3f9a1c2: 1.');
  assert.match(said({ findings: 0, added: 0 }), /published\. No findings\. Verified resolved since 3f9a1c2: 1\.$/, 'only what there is');
  assert.match(said({ gone: 0 }), /published\. 6 findings\. New since 3f9a1c2: 2\.$/);
  assert.match(said({ findings: 1, added: 0, gone: 0 }), /1 finding, the same as at 3f9a1c2\.$/);
  assert.match(said({ added: 0, gone: 0, alike: false }), /6 findings, the same as at 3f9a1c2\. The two scans did not look at the same things, or one is from before waived findings were listed\.$/, 'the same figures, and not the same scan');
  /* One commit scanned twice: whatever differs, it is not the code. */
  assert.match(said({ gone: 0 }, COMMIT), /6 findings\. New since 3f9a1c2: 2\. It is the same commit, so this is no change in the code\.$/);
  assert.match(said({ added: 0, alike: false }, COMMIT), /, and not here: 1\. It is the same commit, so this is no change in the code\.$/);
  assert.match(said({ since: null, added: 0, gone: 0, alike: false }), /6 findings, in the repository's first result\.$/);
  assert.match(said({ since: null, added: 0, gone: 0, alike: false, complete: false }), /first result\. Not every file was read\.$/);
  const unlike = said({ alike: false, complete: false });
  assert.match(unlike, /6 findings\. Not in the result at 3f9a1c2: 2\. In the result at 3f9a1c2, and not here: 1\. The two scans .*need not be a change in the code\. Not every file was read\.$/);
  assert.doesNotMatch(unlike, /New since|Verified resolved/);
  assert.equal(meaningOf(event({ stage: 'scan', decision: 'allow', reason: 'published' })), 'The scan finished and its result was published.', 'one of before it was kept');
}

/* A repository judged again by the feed of advisories: how many, that the code is not what changed, and where to see it. */
{
  const judged = (advisories, reason = 'advisory_changed') => readActivity({ events: [event({ stage: 'advisory', actor: 'service', reason, scanId: SCAN, advisories })], truncated: false })?.events[0];
  assert.equal(meaningOf(judged({ begun: 1, ended: 2 })),
    '1 new match between an advisory and a version it uses, or may use. 2 no longer stand. The advisories changed; its code was not read again.');
  assert.equal(meaningOf(judged({ begun: 3, ended: 0 }, 'inventory_changed')), '3 new matches between an advisory and a version it uses, or may use.', 'a scan\'s own inventory');
  assert.equal(meaningOf(judged({ begun: 0, ended: 1 }, 'inventory_changed')), '1 match between an advisory and a version it uses, or may use, no longer stands.');
  assert.deepEqual(eventLink(judged({ begun: 1, ended: 0 })), { to: `/workspace/security/code/dependencies?repo=${ASSET}`, text: 'Open its dependencies' });
  for (const wrong of [{ begun: 1 }, { begun: -1, ended: 0 }, [], 2]) assert.equal(judged(wrong), undefined, `${JSON.stringify(wrong)} is not what the plane writes`);
}

/* A repository's earlier results asked about again: how many, and where to see why. What each came to is not said to have changed. */
{
  const asked = (claims, more = {}) => readActivity({ events: [event({ stage: 'assurance', actor: 'service', reason: 'claims_changed', claims, ...more })], truncated: false })?.events[0];
  assert.equal(meaningOf(asked({ recalled: 1, restored: 2, changed: 3 })), '1 earlier result can no longer be relied on as it stands. 2 earlier results stand again.');
  assert.equal(meaningOf(asked({ recalled: 2, restored: 0, changed: 2 })), '2 earlier results can no longer be relied on as they stand.');
  assert.equal(meaningOf(asked({ recalled: 0, restored: 1, changed: 1 })), '1 earlier result stands again.', 'one of a record among them, which is its author\'s word');
  /* One that did not hold and still does not, for another reason, or was checked again and failed. */
  assert.equal(meaningOf(asked({ recalled: 1, restored: 0, changed: 3 })), '1 earlier result can no longer be relied on as it stands. Of 2 more, something else is said now.');
  assert.equal(meaningOf(asked({ recalled: 0, restored: 0, changed: 1 })), 'Of 1 earlier result, something else is said now.');
  assert.equal(meaningOf(asked({ recalled: 0, restored: 0, changed: 2 })), 'Of 2 earlier results, something else is said now.');
  assert.deepEqual(eventLink(asked({ recalled: 1, restored: 0, changed: 1 })), { to: `/workspace/security/code/assurance?repo=${ASSET}`, text: 'See what still holds' });
  assert.deepEqual(eventLink(asked(null, { reason: 'policy_revoked', actor: 'you', assetId: null, fullName: null })), { to: '/workspace/security/code/assurance', text: 'See what still holds' });
  const wrongs = [{ recalled: 1 }, { recalled: 0.5, restored: 0, changed: 1 }, { recalled: 1, restored: 0 }, { recalled: 1, restored: 1, changed: 1 }, { recalled: 0, restored: 0, changed: 0 }, [], 1];
  for (const wrong of wrongs) assert.equal(asked(wrong), undefined, `${JSON.stringify(wrong)} is not what the plane writes`);
}

/* An older page joins only the list it was asked under: another filter or a newer read of the same drops it. */
{
  const asked = { path: '/v1/activity?decision=deny', generation: 3 };
  assert.equal(olderStillApplies(asked, { ...asked }), true);
  assert.equal(olderStillApplies(asked, { ...asked, generation: 4 }), false, 'a newer read replaced the list');
  assert.equal(olderStillApplies(asked, { ...asked, path: '/v1/activity' }), false, 'the filter changed');
}

/* What the page's address narrows it to (NX-8, ADR-128): the same view again, and nothing that it could not have written itself. */
{
  const { listedOf, stepsText, viewAddress, viewNamed } = require('../apps/web/src/features/activity/activity-model.ts');
  const PLAIN = { facets: NO_FACETS, scanId: null, everything: false };
  assert.deepEqual(viewNamed(''), PLAIN);
  assert.equal(viewAddress(PLAIN), '', 'the plain address is the plain view');
  for (const view of [
    { ...PLAIN, everything: true }, { ...PLAIN, scanId: SCAN }, { facets: { stage: 'scan', decision: 'deny', assetId: ASSET }, scanId: null, everything: false },
    { facets: { ...NO_FACETS, decision: 'record' }, scanId: SCAN, everything: true }
  ]) assert.deepEqual(viewNamed(viewAddress(view)), view, viewAddress(view));
  for (const untrusted of [
    '?decision=toString', '?decision=constructor', '?decision=Deny', '?stage=__proto__', '?stage=nothing-of-the-kind', '?repo=../../admin', `?repo=${ASSET}%2F..`, '?scan=%3Cscript%3E', '?show=everything'
  ]) assert.deepEqual(viewNamed(untrusted), PLAIN, untrusted);
  /* Steps on the way are left out and counted; of one scan, or where every record is asked for, none is. */
  const events = [
    event({ stage: 'scan', reason: 'attempt_started' }), event({ stage: 'scan', reason: 'published', change: { ...CHANGE } }), event({ stage: 'scan', decision: 'deny', reason: 'attempt_started' }), event()
  ];
  assert.deepEqual([listedOf(events, PLAIN).listed.length, listedOf(events, PLAIN).steps], [3, 1], 'what was refused is never a step');
  for (const view of [{ ...PLAIN, everything: true }, { ...PLAIN, scanId: SCAN }]) assert.deepEqual(listedOf(events, view), { listed: events, steps: 0 });
  assert.deepEqual([stepsText(1), stepsText(4)], ['1 step on the way is not listed: All events has it.', '4 steps on the way are not listed: All events has them.']);
}

console.log('activity model tests passed');

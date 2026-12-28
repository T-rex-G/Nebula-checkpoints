'use strict';

/*
 * One question followed, as the web reads and tells it (apps/web/src/features/neural/investigation-model.ts,
 * investigation-graph.ts and neural-address.ts, ADR-129): a document of the plane's own shape is taken whole and
 * anything else is refused; everything the plane can write has a word; a moment shows what was so then and says where
 * that is not told; two moments are compared without a word more than the answer gives; what it comes to is said no surer
 * than it is known; a record keeps its place on the map while newer answers come; and an address brings back the question
 * as it was looked at, or is not taken.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const model = require('../apps/web/src/features/neural/investigation-model.ts');
const graph = require('../apps/web/src/features/neural/investigation-graph.ts');
const address = require('../apps/web/src/features/neural/neural-address.ts');
const { recordWords } = require('../apps/web/src/features/neural/relationships-model.ts');
const { pathBetween } = require('../apps/web/src/features/neural/workspace-graph.ts');
const { CHANGE_LANES, USUAL_FOLDS, groupsOf } = require('../apps/web/src/features/neural/bench-model.ts');
const { GRID, drawingOf, placesOf, reveal, stemLine } = require('../apps/web/src/features/neural/map-layout.ts');

/* The documents as the plane wrote them: an advisory that names a version, the same once it was corrected, and a finding that was accepted as a risk and opened again. */
const NAMED = require('./fixtures/neural/investigation-named.json');
const CORRECTED = require('./fixtures/neural/investigation-corrected.json');
const FINDING = require('./fixtures/neural/investigation-finding.json');
const clone = document => JSON.parse(JSON.stringify(document));
const story = document => graph.storyOf(model.readInvestigation(clone(document)));
const when = at => at;

/* ---- Read whole, or not at all ---- */

for (const [name, document] of Object.entries({ NAMED, CORRECTED, FINDING })) {
  const read = model.readInvestigation(clone(document));
  assert.ok(read, `${name} is read`);
  assert.deepEqual([read.nodes.length, read.edges.length], [document.nodes.length, document.edges.length], `${name} is read whole`);
}
const first = (document, kind) => document.nodes.find(one => one.kind === kind);
const kindOf = (document, kind) => document.nodes.filter(one => one.kind === kind);
const refusals = {
  'another schema': document => { document.schema = 'nv.investigation/2'; },
  'another view': document => { document.view = 'assessments'; },
  'no moment': document => { delete document.asOf; },
  'a start that is not here': document => { document.root = 'advisory:CVE-2000-1'; },
  'a start that is neither an advisory nor a finding': document => { document.root = first(document, 'repository').id; },
  'a record of no known kind': document => { document.nodes[1].kind = 'galaxy'; },
  'a record whose id is of another kind': document => { first(document, 'scan').id = 'claim:x'; },
  'a record twice': document => { document.nodes.push(clone(document.nodes[0])); },
  'a state its kind has not': document => { first(document, 'dependency').state = 'exploitable'; },
  'a state where its kind has none': document => { first(document, 'revision').state = 'listed'; },
  'a severity of another scale': document => { document.nodes[0].severity = 'warning'; },
  'a fact nobody knows': document => { document.nodes[0].facts.reachable = true; },
  'a fact of another type': document => { first(document, 'claim').facts.stated = 'yes'; },
  'a result that does not say what it came to': document => { delete first(document, 'claim').facts.outcome; },
  'an advisory of a repository': document => { document.nodes[0].assetId = first(document, 'repository').assetId; },
  'an earlier text of a repository': document => { document.nodes.push({ ...clone(kindOf(CORRECTED, 'text')[0]), assetId: first(document, 'repository').assetId }); },
  'a moment that is none': document => { document.nodes[1].at = 'yesterday'; },
  'a relation nobody knows': document => { document.edges[0].relation = 'attacks'; },
  'a relation twice': document => { document.edges.push(clone(document.edges[0])); },
  'a relation to no record': document => { document.edges[0].target = 'claim:nowhere'; },
  'an inferred relation without its rule': document => { Object.assign(document.edges[0], { basis: 'inferred', rule: null }); },
  'an observed relation with a rule': document => { Object.assign(document.edges.find(one => one.basis === 'observed'), { rule: 'same day' }); },
  'evidence that is not a path of this service': document => { document.edges[0].evidence.path = 'https://example.test'; },
  'a gap without its reason': document => { delete document.unknown[0].reason; },
  'a bound read below zero': document => { document.limits[0].read = -1; }
};
for (const [what, change] of Object.entries(refusals)) {
  const document = clone(NAMED);
  change(document);
  assert.equal(model.readInvestigation(document), null, `refused: ${what}`);
}
for (const nothing of [null, [], 'text', {}]) assert.equal(model.readInvestigation(nothing), null);

/* ---- Everything the plane can write has a word ---- */

const SOURCE = path.join(__dirname, '../native/crates/nv-authority-pg/src');
const source = [path.join(SOURCE, 'investigation.rs'), ...fs.readdirSync(path.join(SOURCE, 'investigation')).map(file => path.join(SOURCE, 'investigation', file))].map(file => fs.readFileSync(file, 'utf8')).join('\n');
/* A name that stands for a word, as `const FOLLOWS: &str = "followed"` does, read as that word. */
const words = new Map([...source.matchAll(/const ([A-Z_]+): &str = "([a-z_]+)";/g)].map(([, name, word]) => [name, word]));
const plane = source.replace(/\b[A-Z][A-Z_]+\b/g, name => (words.has(name) ? `"${words.get(name)}"` : name));
const all = (pattern, of = plane) => [...of.matchAll(pattern)].map(match => match.slice(1).join(':'));
/* The names given to facts([("name", value), ...]). */
const facts = new Set(all(/facts\(\[([\s\S]*?)\n\s*\]\)/g).flatMap(block => all(/\(\s*"([A-Za-z]+)",/g, block)));
assert.ok(facts.size >= 60 && facts.has('touched'), `the plane's facts are found in its source: ${facts.size}`);
assert.deepEqual([...facts].filter(name => !Object.hasOwn(model.FACTS, name)), [], 'a fact without a word');
assert.deepEqual(Object.keys(model.FACTS).filter(name => !facts.has(name)), [], 'a word for a fact that nobody writes');
/* The first word given to link(), and the six that are chosen before they are given to it. */
const relations = new Set([...all(/\blink\(\s*"([a-z_]+)"/g), ...all(/"(became|followed_by|shown_by|then|names|may_name)"/g)]);
assert.deepEqual([...relations].sort(), [...model.RELATION_NAMES].sort(), 'each relation is known here, and only those');
for (const relation of relations) {
  const { out, back, step } = model.relationWords(relation, 'claim');
  assert.ok([out, back, step].every(Boolean), `${relation} has words`);
  assert.doesNotMatch(`${out} ${back} ${step}`, /_|\b(commit|finding|decision|file|package|advisory|repository|version)\b/, `${relation} names no kind`);
}
const gaps = all(/unknown\(\s*"([a-z_]+)",\s*"([a-z_]+)"/g);
assert.ok(gaps.length >= 12, `the plane's gaps are found in its source: ${gaps.length}`);
assert.deepEqual([...new Set(gaps)].sort(), Object.keys(model.GAPS).sort(), 'each gap has a sentence, and only those');
assert.match(model.gapText({ part: 'weather', reason: 'not_asked' }), /^The service does not know weather/, 'an unknown gap still says what is missing');
assert.deepEqual([...new Set(all(/limit\(\s*"([a-z_]+)"/g))].sort(), Object.keys(model.BOUNDS).sort(), 'each bound has words, and only those');
const records = new Set(all(/\b(?:evidence|told)\(\s*"(nv_[a-z_]+)"/g));
assert.ok(records.has('nv_workspace_advisory_texts') && records.size >= 12, `the plane's records are found in its source: ${[...records].join(' ')}`);
for (const record of records) assert.doesNotMatch(recordWords(record), /^nv/, `${record} is said in words`);
/* The reasons why a result is in doubt are the plane's own list: the match that holds AccessEnded. */
const [reasonsIn = ''] = all(/match self \{([^}]*Self::AccessEnded => [^}]*)\}/g, fs.readFileSync(path.join(__dirname, '../native/crates/nv-authority/src/assurance.rs'), 'utf8'));
assert.deepEqual(all(/=> "([a-z_]+)"/g, reasonsIn).sort(), Object.keys(model.REASONS).sort(), 'each reason has words, and only those');

/* ---- No word of an attack, and none that promises ---- */

const say = document => {
  const told = story(document);
  const shown = [null, ...told.steps.map(step => step.at)].flatMap(at => graph.shownAt(told, at).nodes);
  return [graph.answerText(told, when), ...told.steps.map(step => step.said), ...shown.flatMap(one => [one.word, one.status, ...(one.what === 'advisory' ? [] : [one.detail]), ...one.facts.map(([label]) => label)]), ...told.edges.flatMap(edge => Object.values(edge.words))];
};
const FORBIDDEN = /attack|exploit|reachable|vulnerab|secure\b|\bsafe\b|protected|\bfixed by\b|repaired/i;
for (const line of [...say(NAMED), ...say(CORRECTED), ...say(FINDING), ...Object.values(model.GAPS), ...Object.values(model.RELATIONS).flatMap(Object.values)]) assert.doesNotMatch(line, FORBIDDEN);

/* ---- A moment ---- */

const corrected = story(CORRECTED);
const at = moment => new Map(graph.shownAt(corrected, moment).nodes.map(one => [one.id, one]));
const dependency = CORRECTED.nodes.find(one => one.kind === 'dependency');
const isTold = one => one.kind === 'claim' && one.facts.touched === 'before' && one.facts.stated === false;
const claim = CORRECTED.nodes.find(isTold);
const answers = CORRECTED.nodes.filter(one => one.kind === 'standing' && one.id.startsWith(`standing:${claim.id.slice('claim:'.length)}/`)).sort((a, b) => a.facts.seq - b.facts.seq);
assert.deepEqual(answers.map(one => one.state), ['current', 'stale', 'current'], 'the fixture holds a result that stood, was in doubt, and stands again');
assert.equal(at(null).get(dependency.id).status, 'Advisory corrected', 'with no moment a match that is over says why');
assert.equal(at(dependency.at).get(dependency.id).status, 'Affected', 'while it was so it says what it said');
assert.ok(!at(dependency.until).has(dependency.id), 'at the moment it ended it is there no more');
assert.deepEqual(answers.map(one => at(one.at).get(claim.id).status), ['Current', 'Requalification required', 'Current'], 'a result is what the answer of then says');
const before = CORRECTED.nodes.filter(one => one.at).map(one => one.at).sort()[0];
assert.ok(!at(before).has(claim.id), 'a result is not there before it was written down');
/* The same answer with something else in it; and in it the records of a kind, or the one of an id. */
const otherwise = (document, change) => { const next = clone(document); change(next); return story(next); };
const recordIn = (document, id) => document.nodes.find(one => one.id === id);
const statusOf = (told, id, moment) => graph.shownAt(told, moment).nodes.find(one => one.id === id)?.status;
/* While it is to be asked about again, what it is and since when are withheld: now that is said, and of before what was answered, or that it is not told. */
const awaited = otherwise(CORRECTED, document => kindOf(document, 'claim').forEach(one => { one.state = 'unasked'; delete one.facts.since; }));
const untouched = kindOf(CORRECTED, 'claim').find(one => one.facts.touched === 'never');
assert.equal(statusOf(awaited, claim.id, awaited.asOf), 'Pending reassessment', 'its last answer is not said of it now');
assert.equal(statusOf(awaited, claim.id, answers[1].at), 'Requalification required', 'an answer of before stays what it was');
assert.equal(statusOf(awaited, untouched.id, answers[1].at), 'Not told here', 'and it is not said that nobody had asked about it');
for (const moment of [null, awaited.asOf]) assert.equal(statusOf(awaited, answers[2].id, moment), 'Pending reassessment', 'nor does the last answer say by itself that the result holds');
assert.equal(statusOf(awaited, answers[2].id, answers[2].at), 'Current', 'at its own moment it is what was answered');
for (const { at: moment } of corrected.steps) {
  for (const edge of graph.shownAt(corrected, moment).edges) assert.ok((edge.at === null || edge.at <= moment) && (edge.until === null || edge.until > moment), 'a relation is there only while it was so');
}
assert.deepEqual([...corrected.steps].map(one => one.at), [...corrected.steps].map(one => one.at).sort(), 'the instants are in order');
/*
 * Whose word a result is: by a record that somebody signed it says who, with a mark that is neither the one of what was
 * checked here nor the one of what a record only states. Where that signature counts no more it says so, and what it said
 * while it did stays what it was.
 */
const word = kindOf(CORRECTED, 'claim').find(one => one.facts.stated === true && one.facts.outcome === 'pass');
const wordSteps = kindOf(CORRECTED, 'standing').filter(one => one.id.startsWith(`standing:${word.id.slice('claim:'.length)}/`)).sort((a, b) => a.facts.seq - b.facts.seq);
const [stoodThen, standsNow] = [wordSteps.find(one => one.state === 'current'), wordSteps.at(-1)];
const signedAs = (signature, state, because) => otherwise(CORRECTED, document => {
  for (const one of [recordIn(document, word.id), first(document, 'record')]) Object.assign(one.facts, { signer: 'Release builder', signature });
  for (const one of [recordIn(document, word.id), recordIn(document, standsNow.id)]) Object.assign(one, { state });
  if (because) recordIn(document, standsNow.id).facts.because = because;
});
const nowOf = (told, id) => graph.shownAt(told, null).nodes.find(one => one.id === id);
const vouched = signedAs('trusted', 'current');
assert.deepEqual([nowOf(vouched, word.id).status, nowOf(vouched, word.id).look], ['Current, signed by Release builder', { tone: 'info', glyph: 'key' }]);
assert.match(nowOf(vouched, word.id).detail, /^Passed, as a record says that Release builder signed/);
/* What nobody signed is as a record states, and not as checked by anybody; so are the parts of a build, each in the layer that it was seen in. */
assert.match(nowOf(corrected, word.id).detail, /^Passed, as a record states/);
for (const layer of ['declared', 'resolved', 'installed', 'deployed']) {
  const seen = otherwise(CORRECTED, document => { first(document, 'part').facts.layer = layer; });
  const { status, look, detail } = nowOf(seen, first(CORRECTED, 'part').id);
  assert.deepEqual([status, look.glyph, detail.startsWith(`${layer} in the build`)], ['As a record states', 'dot', true], layer);
}
assert.deepEqual(['declared', 'resolved', 'installed', 'deployed'].map(model.FACTS.layer.say), ['Declared', 'Resolved', 'Installed', 'Deployed']);
assert.equal(nowOf(vouched, first(CORRECTED, 'record').id).status, 'Signed by Release builder');
assert.equal(nowOf(corrected, first(CORRECTED, 'record').id).status, 'Its author\'s word', 'one that nobody signed is only that');
const uncounted = signedAs('revoked', 'unknown', 'signature_uncounted');
assert.match(nowOf(uncounted, word.id).detail, /^Passed, as a record says that was signed with a key of Release builder/, 'by whom is not said where that is not known');
assert.equal(nowOf(uncounted, word.id).status, 'Unknown', 'a pass by a signature that counts no more does not hold, and is not called stated');
assert.equal(nowOf(uncounted, first(CORRECTED, 'record').id).status, 'Its signature does not count now');
assert.match(nowOf(uncounted, standsNow.id).detail, /^Because the signature it was taken by does not count now/);
assert.equal(statusOf(uncounted, word.id, stoodThen.at), 'Current, signed by Release builder', 'what was said then is not said otherwise');
const wordStarts = graph.compared(vouched, before, vouched.asOf).nodes.find(one => one.id === word.id);
assert.deepEqual([wordStarts.change, wordStarts.status], ['began', 'Appeared: current, signed by Release builder'], 'a name stays as it is written, wherever it stands');
/*
 * The advisory in the words that this workspace was told it in then, so far as they are kept, and never in those of now:
 * how it was rated, what it said, whether it was withdrawn. Which feed has it so is known of now alone.
 */
const [advised] = kindOf(CORRECTED, 'advisory'), [earlier] = kindOf(CORRECTED, 'text');
const advisoryAt = (told, moment) => graph.shownAt(told, moment).nodes.find(one => one.id === advised.id);
const saysOf = one => [one.status, one.detail, one.facts.filter(([label]) => ['Feed', 'Its source read as of', 'Last changed'].includes(label)).map(([, value]) => value)];
assert.deepEqual(saysOf(advisoryAt(corrected, earlier.at)), ['Critical', earlier.facts.summary, [earlier.facts.modified]], 'then it says what it said then');
for (const moment of [null, corrected.asOf]) assert.deepEqual(saysOf(advisoryAt(corrected, moment)), ['High', advised.facts.summary, [advised.facts.modified, 'Security team feed', advised.facts.feedAsOf]], 'and now what it says now');
assert.deepEqual(saysOf(advisoryAt(corrected, earlier.until)), ['High', advised.facts.summary, [advised.facts.modified]], 'told otherwise, it says that from then on');
assert.deepEqual(saysOf(advisoryAt(corrected, before)), ['Not told yet', '', []], 'before the first text this workspace was told nothing');
/* Where the first of them are not here, by the plane's word or for the bound, it is not said that nothing was. */
const notWhole = otherwise(CORRECTED, document => { document.unknown.push({ part: 'advisory', reason: 'texts_not_kept', assetId: null }); });
const cutOff = otherwise(CORRECTED, document => { document.limits.find(one => one.part === 'texts').truncated = true; });
for (const told of [notWhole, cutOff]) assert.deepEqual(saysOf(advisoryAt(told, before)), ['Not told here', '', []]);
assert.ok(!graph.shownAt(corrected, earlier.at).nodes.some(one => one.what === 'text'), 'and the words are said once');
const kept = graph.shownAt(corrected, null).nodes.find(one => one.id === earlier.id);
assert.deepEqual([kept.word, kept.label, kept.status, kept.kind], ['Earlier text', earlier.facts.summary, 'Critical', 'advisory'], 'with all that is kept each of them stands beside the advisory');
const recalledAt = otherwise(CORRECTED, document => { const { facts } = first(document, 'text'); Object.assign(first(document, 'text'), { state: 'withdrawn' }); facts.withdrawnAt = facts.modified; });
assert.equal(advisoryAt(recalledAt, earlier.at).status, 'Withdrawn', 'one that was withdrawn for a while says so then');
/* Of one that this workspace was told of before its texts were kept nothing says since when: what it says now is said, and beside it that what came before is not kept. */
const undated = otherwise(CORRECTED, document => { delete first(document, 'advisory').facts.toldSince; });
assert.deepEqual([advisoryAt(undated, before).status, model.gapText({ part: 'advisory', reason: 'texts_not_kept' })],
  ['High', 'What this workspace was told of the advisory was not kept from the start, so it may have been told otherwise before the first text that is shown.']);
assert.equal(corrected.steps.find(step => step.at === earlier.until).said.includes('1 advisory told otherwise'), true, 'the moment at which it was told otherwise says that');

/* The finding: what the decision in force made it, and not in a scan that did not have it. */
const finding = story(FINDING);
const root = FINDING.nodes.find(one => one.id === FINDING.root);
const rootAt = moment => graph.shownAt(finding, moment).nodes.find(one => one.id === root.id)?.status;
const accepted = FINDING.nodes.find(one => one.kind === 'decision' && one.state === 'accepted_risk');
assert.equal(rootAt(accepted.at), 'Accepted risk');
assert.equal(rootAt(accepted.until), 'Open', 'opened again, it is open from then on');
const without = FINDING.nodes.find(one => one.kind === 'scan' && one.facts.hasIt === false);
assert.equal(rootAt(without.at), 'Not in the scan of then', 'it is not said to be open where the scan of then did not have it');
const decisionAt = moment => graph.shownAt(finding, moment).nodes.find(one => one.id === accepted.id)?.status;
assert.equal(decisionAt(accepted.at), 'In force', 'a decision that is over now was in force then');

/* ---- Two moments ---- */

const stale = answers[1];
const doubted = graph.compared(corrected, before, stale.at);
assert.equal(doubted.nodes.find(one => one.id === dependency.id).change, 'began');
const changed = graph.compared(corrected, answers[0].at, stale.at).nodes.find(one => one.id === claim.id);
assert.deepEqual([changed.change, changed.status], ['changed', 'Current → Requalification required'], 'what changed says from what to what');
const over = graph.compared(corrected, stale.at, corrected.asOf);
assert.equal(over.nodes.find(one => one.id === dependency.id).change, 'ended');
assert.ok(over.nodes.every(one => one.what !== 'standing'), 'an answer is not compared for itself');
const round = graph.compared(corrected, answers[0].at, corrected.asOf);
assert.ok(round.count.passed > 0, 'what came and went between two moments is counted, since neither shows it');
assert.match(graph.comparedText(round), /came and went in between/);
const { changed: none, began, ended } = graph.compared(corrected, corrected.asOf, corrected.asOf).count;
assert.deepEqual([none, began, ended], [0, 0, 0], 'a moment beside itself shows no change');
const changeOf = (comparison, id) => { const { change, status } = comparison.nodes.find(one => one.id === id); return [change, status]; };
assert.deepEqual(changeOf(round, claim.id), ['same', 'Current'], 'a result that was answered anew and says the same is as it was');
/* The list has a group for each record of a comparison, so what the map alone would hold is in it too. */
for (const comparison of [doubted, over, round]) assert.ok(comparison.nodes.every(one => CHANGE_LANES.kinds.includes(one.change)), 'each is in a group of the list');
assert.deepEqual(CHANGE_LANES.kinds.map(kind => CHANGE_LANES.label(kind)), ['Changed', 'Appeared', 'Ended', 'Unchanged', 'Not known']);
assert.ok(['changed', 'began', 'ended'].every(graph.isChange) && !['same', 'untold'].some(graph.isChange), 'what stands out is what changed');
/* In doubt before and after, and for the advisory too since then. */
const reasoned = otherwise(CORRECTED, document => {
  Object.assign(recordIn(document, answers[0].id), { state: 'stale', facts: { ...answers[0].facts, because: 'revision_moved' } });
  recordIn(document, answers[1].id).facts.because = 'advisory_affects revision_moved';
});
const reasons = graph.compared(reasoned, answers[0].at, answers[1].at);
assert.deepEqual(changeOf(reasons, claim.id), ['changed', 'Requalification required, for other reasons'], 'a further reason is a change, though the word is the same');
/* Told since when it is as it is now alone: of two moments before that nothing is known, and it is not said to be as it was. */
const later = otherwise(CORRECTED, document => { recordIn(document, untouched.id).facts.since = CORRECTED.asOf; });
const unknown = graph.compared(later, answers[0].at, answers[1].at);
assert.deepEqual([changeOf(unknown, untouched.id)[0], unknown.count.untold], ['untold', 1]);
assert.match(graph.comparedText(unknown), /How 1 record stood at these moments is not told here\./);
/* The advisory is compared by what it said: rated otherwise it says from what to what, and with the same rating that its words are others. Its earlier texts are not compared for themselves. */
assert.deepEqual(changeOf(graph.compared(corrected, earlier.at, earlier.until), advised.id), ['changed', 'Critical → High']);
assert.ok(graph.compared(corrected, earlier.at, corrected.asOf).nodes.every(one => one.what !== 'text'));
const reworded = otherwise(CORRECTED, document => { first(document, 'text').severity = advised.severity; });
assert.deepEqual(changeOf(graph.compared(reworded, earlier.at, earlier.until), advised.id), ['changed', 'High, in other words']);
assert.deepEqual(changeOf(graph.compared(corrected, earlier.until, corrected.asOf), advised.id), ['same', 'High']);
assert.deepEqual(changeOf(graph.compared(corrected, before, before), advised.id), ['same', 'Not told yet']);
assert.deepEqual(changeOf(graph.compared(notWhole, before, before), advised.id), ['untold', 'Not told here'], 'of two moments of which nothing is kept it is not said to be as it was');
/* Beside now, a result is what may be said of it now. */
assert.deepEqual(changeOf(graph.compared(awaited, answers[2].at, awaited.asOf), claim.id), ['changed', 'Current → Pending reassessment']);

/* ---- What it comes to ---- */

const comesTo = told => graph.answerText(told, when);
const [listed] = kindOf(NAMED, 'dependency'), [payments] = kindOf(NAMED, 'repository');
/* The same version, or another, in a repository more for each label; and for each a version that is named no more. */
const inOthers = labels => document => labels.forEach((label, nth) => {
  const assetId = `5a1b2c3d-0000-4000-8000-00000000010${nth}`;
  document.nodes.push({ ...clone(payments), id: `repository:${assetId}`, label: `octo-owner/other-${nth}`, assetId }, { ...clone(listed), id: `dependency:0a1b2c3d-0000-4000-8000-00000000010${nth}`, label, assetId });
});
const namedTwice = document => { document.nodes.push({ ...clone(dependency), id: 'dependency:0a1b2c3d-0000-4000-8000-000000000200', facts: { ...dependency.facts, endedReason: 'restated' } }); };
const gap = (part, reason) => document => { document.unknown.push({ part, reason, assetId: null }); };
const notCompared = gap('repositories', 'not_compared');
const noAccess = document => { kindOf(document, 'repository').forEach(one => { one.facts.access = false; }); };
const nothingListed = document => {
  const ids = new Set(kindOf(document, 'dependency').map(one => one.id));
  document.nodes = document.nodes.filter(one => !ids.has(one.id));
  document.edges = document.edges.filter(one => !ids.has(one.source) && !ids.has(one.target));
};
for (const [what, told, said] of [
  ['a version in one repository', story(NAMED), /^It names node@26\.15\.0 in octo-owner\/payments-api\. /],
  ['one version in four repositories is one', otherwise(NAMED, inOthers([listed.label, listed.label, listed.label])), /^It names node@26\.15\.0 in 4 repositories\. /],
  ['two in four are two', otherwise(NAMED, inOthers([listed.label, listed.label, 'node@26.14.0'])), /^It names 2 versions in 4 repositories\. /],
  ['one that was named twice is one', otherwise(CORRECTED, namedTwice), /^It names no version that is listed here now\. It named node@26\.15\.0 before\. /],
  ['another repository is still to be compared', otherwise(NAMED, notCompared), /^It names node@26\.15\.0 at least in octo-owner\/payments-api\. /],
  ['and nothing is named', otherwise(CORRECTED, notCompared), /^Whether it names a version that is listed here now is not known yet\. It named node@26\.15\.0 in octo-owner\/payments-api until /],
  ['or ever was', otherwise(NAMED, document => { nothingListed(document); notCompared(document); }), /^Whether it names a version that a scan listed here is not known yet\. /],
  ['the repository may not be read any more', otherwise(NAMED, noAccess), /^It names no version of a repository that may be read now\. As last known, it names node@26\.15\.0 in octo-owner\/payments-api, which may not be read now\. /],
  ['one of two may not be', otherwise(NAMED, document => { inOthers(['node@26.14.0'])(document); recordIn(document, payments.id).facts.access = false; }),
    /^It names node@26\.14\.0 in octo-owner\/other-0\. As last known, it names node@26\.15\.0 in octo-owner\/payments-api, which may not be read now\. /]
]) assert.match(comesTo(told), said, what);
/* Results that had it among their reasons before are no longer in doubt only where they stand. `newerIs` is what took the place of one, where that is no check that failed. */
const former = (states, newerIs = {}) => otherwise(CORRECTED, document => {
  const those = kindOf(document, 'claim').filter(one => one.facts.touched === 'before');
  assert.equal(those.length, states.length, 'the fixture holds as many such results');
  those.forEach((one, nth) => {
    one.state = states[nth];
    if (one.state !== 'replaced') return;
    const { state = untouched.state, ...facts } = Array.isArray(newerIs) ? newerIs[nth] : newerIs;
    const newer = { ...clone(untouched), id: `claim:0a1b2c3d-0000-4000-8000-00000000030${nth}`, state, facts: { ...clone(untouched).facts, outcome: 'fail', touched: 'unsaid', ...facts } };
    document.nodes.push(newer);
    document.edges.push({ ...clone(document.edges.find(edge => edge.relation === 'claimed')), id: `replaced_by:${one.id}>${newer.id}`, source: one.id, target: newer.id, relation: 'replaced_by' });
  });
});
for (const [states, said] of [
  [['current', 'current'], '2 earlier results were in doubt because of it, and are no longer.'],
  [['replaced', 'current'], '1 earlier result was in doubt because of it, and is no longer. 1 earlier result was in doubt because of it, and another check has taken its place: it failed.'],
  [['replaced', 'replaced'], '2 earlier results were in doubt because of it, and other checks have taken their place: 2 failed.'],
  [['unasked', 'unasked'], '2 earlier results were in doubt because of it, and are being asked about.'],
  [['stale', 'unknown'], '2 earlier results had it among their reasons, and do not stand now for other reasons.']
]) {
  const told = comesTo(former(states));
  assert.ok(told.includes(said), `${states.join(' and ')}: ${told}`);
  if (!states.includes('current')) assert.doesNotMatch(told, /and (is|are) no longer\./, `${states.join(' and ')}: none is said to be no longer in doubt`);
}

/*
 * The check of a scan's packages by the feed is no pass by itself: that none was named is what a feed says that may have
 * left some out. So it is told by how it stands now, as Assurance tells it, and never as passed.
 */
const BY_FEED = { key: 'scan.dependencies', outcome: 'pass' };
for (const [state, one, two] of [
  ['current', 'it holds', '2 hold'], ['unknown', 'it is not known to hold', '2 are not known to hold'], ['stale', 'it is to be checked again', '2 are to be checked again'],
  ['requalifying', 'it is being checked again', '2 are being checked again'], ['unasked', 'it is being asked about', '2 are being asked about'], ['replaced', 'it was replaced as well', '2 were replaced as well']
]) {
  assert.ok(comesTo(former(['replaced', 'current'], { ...BY_FEED, state })).includes(`and another check has taken its place: ${one}.`), state);
  assert.ok(comesTo(former(['replaced', 'replaced'], { ...BY_FEED, state })).includes(`and other checks have taken their place: ${two}.`), state);
}
/* Two of them that stand differently are told each for itself. */
assert.ok(comesTo(former(['replaced', 'replaced'], [{ ...BY_FEED, state: 'current' }, { ...BY_FEED, state: 'unknown' }])).includes('and other checks have taken their place: 1 holds, 1 is not known to hold.'));
assert.ok(comesTo(former(['replaced', 'current'], { key: 'scan.code', outcome: 'pass' })).includes('has taken its place: it passed.'), 'another check that passed did');
const byFeed = (document, change = () => {}) => {
  const told = otherwise(document, next => change(kindOf(next, 'claim').find(one => one.facts.key === BY_FEED.key), next));
  const { nodes: all } = graph.shownAt(told, null);
  const shown = all.find(one => one.what === 'claim' && told.records.find(({ id }) => id === one.id).facts.key === BY_FEED.key);
  const its = all.filter(one => one.id.startsWith(`${shown.id.replace('claim:', 'standing:')}/`));
  assert.ok(its.length > 0, 'its answers are told');
  assert.doesNotMatch([shown, ...its].flatMap(one => [one.detail, ...one.facts.flat()]).join(' '), /\bpassed\b/i, 'it is said nowhere that it passed, and of none of its answers');
  return [shown.detail, shown.facts.find(([label]) => label === 'It came to')[1]];
};
/* What it came to is of the day it was made. An advisory may have named one of its packages since, so nothing is said of when it was compared last: neither where that put it in doubt, nor once it is compared no more. */
for (const [what, told] of Object.entries({
  'in doubt': byFeed(NAMED), 'and replaced': byFeed(NAMED, one => { one.state = 'replaced'; }), 'and given up': byFeed(NAMED, (_, document) => noAccess(document)), 'holds again': byFeed(CORRECTED)
})) assert.deepEqual(told, ['None was named when it was made', 'None was named then, which is no pass by itself: the feed may have left some out'], what);
assert.match(graph.shownAt(story(NAMED), null).nodes.find(one => one.what === 'claim' && one.label === untouched.label).detail, /^Failed when checked by /, 'what another check came to is said');
/* An answer says how a result stood from then on, and what the check itself had come to is said by the check alone. */
for (const document of [NAMED, CORRECTED]) for (const one of graph.shownAt(story(document), null).nodes) if (one.kind === 'standing') assert.ok(one.facts.every(([label]) => label !== 'It came to'), one.id);

/* Whose word an advisory is: neither of the two that no feed of now has is said to be the word of the feed as it is now, or to stand. */
for (const reason of ['told_before', 'of_unnamed_source']) assert.match(model.gapText({ part: 'advisory', reason }), /not (?:told as )?the word of the feed as it is now\..* not known here\.$/, reason);
assert.doesNotMatch(Object.values(model.GAPS).join(' '), /as the feed has them now|word stands/);
/* A feed may leave it out, be read in part, or be about packages that are not named here: none of these is said to be otherwise, and none of them alone to be the reason. */
assert.match(model.gapText({ part: 'advisory', reason: 'told_before' }), /leaves it out, or is not known to have been read whole, or it is about packages that this workspace does not name/);
const toldBefore = otherwise(NAMED, document => { Object.assign(document.nodes[0], { state: 'told_before' }); delete document.nodes[0].facts.feedName; });
assert.equal(graph.shownAt(toldBefore, null).nodes[0].status, 'As told before', 'its rating of then is not said of it now');
assert.match(model.gapText({ part: 'advisory', reason: 'others_go_by_it' }), /^More than one advisory goes by the id that was asked for/);
/* Which repositories were looked at decides whether it is known. The advisory is told by the first answer, and so is that; what else a further answer does not know is told. */
const oneMore = clone(NAMED);
oneMore.unknown = [['advisory', 'told_before'], ['claims', 'not_asked']].map(([part, reason]) => ({ ...clone(NAMED.unknown[0]), part, reason }));
const wider = graph.storyOf(model.readInvestigation(clone(NAMED)), [model.readInvestigation(oneMore)]);
assert.deepEqual(wider.unknown.map(one => one.reason).filter(reason => ['told_before', 'not_asked'].includes(reason)), ['not_asked']);

/* What the service is still to settle: a page that shows it asks again by itself. */
assert.ok(NAMED.unknown.some(one => one.reason === 'once_not_looked_for'));
assert.equal(graph.isAwaited(story(NAMED)), false, 'what is never looked for is not waited for');
assert.equal(graph.isAwaited(awaited), true, 'a result that is to be asked about again');
for (const [part, reason] of [['repositories', 'not_compared'], ['claims', 'not_asked'], ['claims', 'not_compared']]) assert.equal(graph.isAwaited(otherwise(NAMED, gap(part, reason))), true, `${part} ${reason}`);

/* ---- Another advisory of the same id, a version it may name, and one named twice ---- */

const [start] = NAMED.nodes, OTHER = 'advisory:PYSEC-2026-1';
const relation = (document, name, like) => ({ ...clone(document.edges.find(one => one.relation === 'names')), id: `${name}:${like.join('>')}`, relation: name, source: like[0], target: like[1] });
const beside = otherwise(NAMED, document => {
  document.nodes.push({ ...clone(start), id: OTHER, label: 'PYSEC-2026-1' });
  document.edges.push({ ...relation(document, 'goes_by', [start.id, OTHER]), at: null, until: null });
  Object.assign(document.edges.find(one => one.relation === 'names' && one.target === listed.id), { id: `may_name:${start.id}>${listed.id}`, relation: 'may_name' });
  Object.assign(recordIn(document, listed.id), { state: 'possible', facts: { ...listed.facts, match: 'possible', uncertain: 'declared' } });
});
const seen = graph.shownAt(beside, null);
assert.deepEqual(seen.nodes.filter(one => one.kind === 'advisory').map(one => one.label), [start.label, 'PYSEC-2026-1'], 'the other stands beside the one that is followed');
assert.deepEqual([OTHER, listed.id].map(id => pathBetween(seen.nodes, seen.edges, start.id, id).edges[0].words.step), ['goes by the same id as', 'may name']);
assert.match(comesTo(beside), /^It may name node@26\.15\.0 in octo-owner\/payments-api\. Whether it does is not known\. /);
/* A part that is named, then is not, and is named again has a relation for each time. */
const again = otherwise(CORRECTED, document => {
  const held = document.edges.find(one => one.relation === 'names' && one.target.startsWith('part:'));
  document.edges.push({ ...clone(held), id: held.id.replace('@2', '@4'), evidence: { ...held.evidence, key: held.evidence.key.replace('/2', '/4') }, at: CORRECTED.asOf, until: null });
});
const namedAt = moment => graph.shownAt(again, moment).edges.filter(one => one.relation === 'names' && one.target.startsWith('part:')).map(one => one.evidence.key.split('/')[1]);
assert.deepEqual([answers[1].at, answers[2].at, CORRECTED.asOf].map(namedAt), [['2'], [], ['4']], 'each is there only in its own time');

/* ---- In order ---- */

const everything = new Set(corrected.records.map(one => one.id));
const entries = graph.entriesOf(corrected, everything, null, null);
assert.deepEqual(entries.map(one => one.at), entries.map(one => one.at).sort());
assert.equal(entries.find(one => one.node.id === dependency.id && one.change === 'began').node.status, 'Affected', 'where it begins it says what it was then');
assert.equal(entries.find(one => one.node.id === dependency.id && one.change === 'ended').node.status, 'Advisory corrected', 'where it ends it says why');
assert.ok(graph.entriesOf(corrected, everything, stale.at, null).every(one => one.at > stale.at), 'between two moments the first is left out');

/* ---- The way from one record to another ---- */

const { nodes, edges } = graph.shownAt(corrected, null);
const way = pathBetween(nodes, edges, corrected.root.id, stale.id);
assert.ok(way && way.edges.every(edge => edge.rule === null), 'the way is of recorded relations');
assert.deepEqual([way.nodeIds[0], way.nodeIds.at(-1)], [corrected.root.id, stale.id]);

/* ---- Places ---- */

/* Every record by itself, so that each has a place of its own. */
const alone = one => groupsOf(graph.shownAt(one, null).nodes, { ...graph.tellingOf(one), heapOf: new Map() });
const placed = (one, before) => placesOf(graph.shownAt(one, null).nodes, graph.columnsOf(one), alone(one), graph.besideOf, before);
const places = placed(corrected);
const more = clone(CORRECTED);
const added = { ...clone(claim), id: 'claim:0a1b2c3d-0000-4000-8000-00000000abcd', label: 'A result that came later', at: CORRECTED.asOf };
more.nodes.splice(3, 0, added);
more.nodes = more.nodes.filter(one => one.id !== dependency.id);
more.edges = more.edges.filter(edge => edge.source !== dependency.id && edge.target !== dependency.id);
const next = placed(story(more), places);
for (const [id, spot] of places.spots) assert.deepEqual(next.spots.get(id), spot, `${id} keeps its place`);
assert.ok(next.spots.has(added.id), 'what is new has a place of its own');
const spots = drawingOf(graph.shownAt(story(more), null).nodes, graph.columnsOf(story(more)), alone(story(more)), USUAL_FOLDS, next).cards.map(one => `${one.x} ${one.y}`);
assert.equal(new Set(spots).size, spots.length, 'no two records stand in one place');

/* ---- The camera goes to a record that is out of sight, and stays where it is for one that is in it ---- */

const stage = { width: 640, height: 480 }, camera = { zoom: 1, panX: -296, panY: -184 };
const cardAt = (x, y) => ({ minX: x, minY: y, maxX: x + 168, maxY: y + 60 });
assert.deepEqual(reveal(camera, stage, cardAt(0, 0)), camera, 'in sight, it is not moved');
const gone = reveal(camera, stage, cardAt(900, 0));
assert.equal(gone.panY, camera.panY, 'out of sight across, it moves across alone');
assert.equal(stage.width / 2 + gone.panX + 900 + 168, stage.width - 24, 'and no further than to have the record in sight');
const wide = reveal(camera, stage, { minX: 900, minY: 0, maxX: 2000, maxY: 60 });
assert.equal(stage.width / 2 + wide.panX + 900, 24, 'of what does not fit the beginning is shown');

/* ---- A line passes behind no record that it does not join, and is level or upright all along ---- */

const { width, height, columnGap, rowGap } = GRID;
const spot = (column, row) => ({ x: column * (width + columnGap), y: row * (height + rowGap) });
/* Where a line begins, turns and ends: M x y, the first pair of each Q x y x y, and the last L x y. */
const cornersOf = line => {
  const steps = [...line.matchAll(/([MLQ])([^MLQ]*)/g)].map(([, verb, rest]) => [verb, ...rest.trim().split(/\s+/).map(Number)]);
  return steps.filter(([verb], at) => verb !== 'L' || at === steps.length - 1).map(([, x, y]) => ({ x, y }));
};
const every = [0, 1, 2, 3, 4].flatMap(column => [0, 1, 2, 3, 4].map(row => spot(column, row)));
for (const source of every) for (const target of every) {
  if (source === target) continue;
  const line = stemLine(source, target), corners = cornersOf(line);
  assert.deepEqual([corners[0].y, corners.at(-1).y], [source.y + height / 2, target.y + height / 2], 'from the middle of one side to the middle of another');
  corners.slice(1).forEach((to, at) => {
    const from = corners[at];
    assert.ok(from.x === to.x || from.y === to.y, `level or upright: ${line}`);
    const [left, right, top, foot] = [Math.min(from.x, to.x), Math.max(from.x, to.x), Math.min(from.y, to.y), Math.max(from.y, to.y)];
    const behind = every.filter(one => one !== source && one !== target && right > one.x && left < one.x + width && foot > one.y && top < one.y + height);
    assert.deepEqual(behind, [], `${JSON.stringify(source)} to ${JSON.stringify(target)}: ${line}`);
  });
}
/* Two records in rows beside each other leave on two stems, and two in one row pass a third on two levels: neither line reads as the other's. */
const turnOf = (source, target) => cornersOf(stemLine(source, target))[1].x;
assert.notEqual(turnOf(spot(0, 0), spot(1, 2)), turnOf(spot(0, 1), spot(1, 2)));
const levelOf = (source, target) => cornersOf(stemLine(source, target))[2].y;
assert.notEqual(levelOf(spot(0, 0), spot(4, 0)), levelOf(spot(1, 0), spot(4, 0)));

/* ---- Repositories followed further ---- */

const further = clone(NAMED);
const twice = graph.storyOf(model.readInvestigation(clone(NAMED)), [model.readInvestigation(further)]);
assert.equal(twice.records.length, story(NAMED).records.length, 'a record told by two answers is there once');

/* ---- The address ---- */

const A = '5a1b2c3d-0000-4000-8000-000000000001', B = '5a1b2c3d-0000-4000-8000-000000000002';
const whole = {
  question: { of: 'advisory', id: 'GHSA-synt-hetc-node' }, repo: null, opened: [A, B], at: '2026-12-20T06:05:09Z', against: '2026-12-18T16:20:31Z', view: 'timeline', query: 'node 26',
  filters: { hidden: new Set(['revision', 'event']), severity: 'critical', state: 'dependency:affected', inferred: false }, node: claim.id, near: '2', toward: dependency.id, byRule: true,
  group: 'commit', folds: { from: 'all', turned: [`asset:${A}`, `replaced@asset:${A}`] }, isWide: true
};
assert.deepEqual(address.investigationAddress(address.investigationSearch(whole)), whole, 'what is looked at comes back from its address');
assert.deepEqual(address.investigationAddress(new URL(address.investigateFinding(A, 'f-1'), 'http://x').search).question, { of: 'finding', assetId: A, findingId: 'f-1' });
assert.equal(address.investigationAddress(new URL(address.investigateAdvisory('CVE-2026-1', A), 'http://x').search).repo, A, 'a link from a repository keeps it');
assert.deepEqual(address.investigationAddress(new URL(address.investigateClaim(A, B), 'http://x').search).question, { of: 'claim', assetId: A, claimId: B });
assert.equal(model.investigationPath({ of: 'claim', assetId: A, claimId: B }, null), `/api/code-security/v1/investigation?assetId=${A}&claimId=${B}`);
for (const one of [`claim:${A}`, `claim:${A}/x`, `claim:x/${B}`, `claim:${A}/${B}/${B}`]) assert.equal(address.investigationAddress(`?investigate=${one}`), null, `no question in: ${one}`);
const crafted = ['', '?investigate=advisory:GH', '?investigate=advisory:a/b', '?investigate=finding:x/y', `?investigate=finding:${A}/a/b`, `?investigate=finding:${A}/`, '?investigate=scan:1', '?investigate=GHSA-abcd'];
for (const one of crafted) assert.equal(address.investigationAddress(one), null, `no question in: ${one}`);
const plain = address.investigationAddress(`?investigate=advisory:CVE-1&repo=../x&open=a,${A},${A}&at=yesterday&with=2026-13-01T00:00:00Z&view=globe&severity=high&state=claim:x&hide=galaxy,scan&node=%3Cb&near=9&to=finding:x`);
assert.deepEqual([plain.repo, plain.opened, plain.at, plain.against, plain.view, plain.filters.severity, plain.filters.state, [...plain.filters.hidden], plain.node, plain.near, plain.toward],
  [null, [A], null, null, null, 'all', 'all', ['scan'], null, 'all', null], 'a value that is none is left out, and the question stays');
assert.equal(address.neuralAddress('?investigate=advisory:CVE-2026-1').experience, 'code', 'the page without the question is as it was');
assert.equal(model.advisoryTyped('  cve-2026-12345 '), 'CVE-2026-12345');
assert.equal(model.advisoryTyped('ghsa-ab12-cd34-ef56'), 'GHSA-ab12-cd34-ef56');
assert.equal(model.advisoryTyped('what is this'), null);

console.log(`investigation model tests passed (${Object.keys(refusals).length} malformed documents refused, ${facts.size} facts, ${relations.size} relations and ${Object.keys(model.GAPS).length} gaps with words)`);

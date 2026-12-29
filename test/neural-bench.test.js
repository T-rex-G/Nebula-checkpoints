'use strict';

/*
 * Neural's workbench without a page (apps/web/src/features/neural/): the groups that records are told in and what is
 * folded (bench-model.ts), where each card stands and where the camera goes (map-layout.ts), what somebody else wrote
 * made safe to read (record-text.ts), a site at an earlier moment (site-history.ts), and what is kept of how the
 * workbench is laid out (bench-kept.ts). Asked of the generated answers of about 100, 500 and 2,000 records, and of
 * answers that are cut, hostile or odd.
 */
const assert = require('node:assert/strict');
const at = file => require(`../apps/web/src/features/${file}`);
const bench = at('neural/bench-model.ts'), layout = at('neural/map-layout.ts'), kept = at('neural/bench-kept.ts'), text = at('neural/record-text.ts');
const model = at('neural/investigation-model.ts'), graph = at('neural/investigation-graph.ts'), hub = at('neural/workspace-graph.ts'), address = at('neural/neural-address.ts');
const sitesOf = at('neural/assessment-graph.ts'), past = at('neural/site-history.ts'), sitesModel = at('sites/sites-model.ts');
const { readRelationships } = at('neural/relationships-model.ts'), { readOverview } = at('assets/assets-model.ts');
const made = require('./e2e/neural-fixtures.js');

const storyFrom = document => { const read = model.readInvestigation(document); assert.ok(read, 'the made answer is read by the page\'s own reader'); return graph.storyOf(read); };
const drawn = (nodes, columns, telling, beside, folds = bench.USUAL_FOLDS, before = undefined, ever = nodes) => {
  const groups = bench.groupsOf(ever, telling), places = layout.placesOf(ever, columns, groups, beside, before);
  return { groups, places, ...layout.drawingOf(nodes, columns, groups, folds, places) };
};
const spots = cards => cards.map(one => `${one.x} ${one.y}`);

/* ---- No record is lost, and no two cards stand in one place, however many there are and however they are grouped ---- */
for (const size of [100, 500, 2000]) {
  const story = storyFrom(made.sized(size)), { nodes, edges } = graph.shownAt(story, null);
  for (const by of bench.GROUPINGS) for (const from of ['usual', 'all', 'none']) {
    const folds = { from, turned: [] }, { groups, cards, left, places } = drawn(nodes, graph.columnsOf(story), graph.tellingOf(story, by), graph.besideOf, folds);
    const name = `${size} by ${by}, ${from}`;
    assert.equal(new Set(spots(cards)).size, cards.length, `${name}: two cards in one place`);
    assert.ok(cards.length <= layout.MAP_CARDS, `${name}: more cards than a map draws`);
    /* Each record has a card, or is in one that is folded, or is counted among those that only the list has. */
    const standing = new Set(cards.map(one => one.key)), told = nodes.filter(one => standing.has(bench.standsFor(one.id, groups, folds))).length;
    assert.equal(told + [...left.values()].reduce((sum, count) => sum + count, 0), nodes.length, `${name}: a record is nowhere, or counted twice`);
    assert.equal(cards.filter(one => one.group && !one.group.isHeap).every(one => one.held.length > 1), true, `${name}: a group of one is no group`);
    /* The same places again for the same records, and for the same records with more. */
    assert.deepEqual([...layout.placesOf(nodes, graph.columnsOf(story), groups, graph.besideOf, places).spots], [...places.spots], `${name}: read again, a record moved`);
    /* A line joins two cards that are there, and never one to itself. */
    const lines = bench.joinedOf(edges, id => { const card = bench.standsFor(id, groups, folds); return standing.has(card) ? card : null; });
    assert.ok(lines.every(line => line.source !== line.target && standing.has(line.source) && standing.has(line.target)), `${name}: a line to nowhere`);
  }
}

/* ---- Groups: what was replaced starts folded, a card says the gravest and how many, and opening it shows what it holds ---- */
{
  const story = storyFrom(made.findingInvestigation()), { nodes } = graph.shownAt(story, null), telling = graph.tellingOf(story);
  const first = drawn(nodes, graph.columnsOf(story), telling, graph.besideOf);
  const heap = first.cards.find(one => one.group?.key.startsWith('replaced@'));
  assert.ok(heap && heap.held.length > 1, 'the results that another check took the place of are one card');
  assert.equal(heap.group.label(heap.held.length), `${heap.held.length} results that another took the place of`);
  assert.equal(heap.group.label(1), '1 result that another took the place of');
  assert.equal(bench.gistOf(heap.held).said, `Another check took its place ×${heap.held.length}`);
  const folds = bench.turned(bench.USUAL_FOLDS, heap.group.key), open = drawn(nodes, graph.columnsOf(story), telling, graph.besideOf, folds, first.places);
  for (const one of heap.held) assert.ok(open.cards.some(card => card.key === one.id), 'opened, each of them stands on the map');
  assert.deepEqual(open.cards.find(one => one.key === heap.key).y, heap.y, 'and its card stays where it was pressed');
  assert.deepEqual(bench.turned(folds, heap.group.key), bench.USUAL_FOLDS, 'pressed again, it is as before');
  /* A record in the address opens what holds it, and nothing else. */
  const wanted = heap.held[0].id, sought = bench.opened(bench.USUAL_FOLDS, first.groups, [wanted]);
  assert.deepEqual(sought.turned, [heap.group.key]);
  assert.equal(bench.standsFor(wanted, first.groups, sought), wanted);
  assert.equal(bench.opened(sought, first.groups, [wanted]), sought, 'one in sight changes nothing');
  assert.equal(bench.standsFor('claim:nowhere', first.groups, sought), 'claim:nowhere');
  const many = Array.from({ length: bench.TURNED_MAX + 3 }, (_, nth) => `asset:${nth}`).reduce(bench.turned, bench.USUAL_FOLDS);
  assert.deepEqual([many.turned.length, many.turned.at(-1)], [bench.TURNED_MAX, `asset:${bench.TURNED_MAX + 2}`], 'an address holds so many, and the last of them');
}
/* The gravest is told by severity and state alike; what is over is grave no more, and a kind that has no words says nothing. */
{
  const node = (status, tone, more = {}) => ({ status, look: { tone, glyph: 'dot' }, severity: null, isOver: false, ...more });
  assert.equal(bench.gistOf([node('Open', 'neutral', { severity: 'warning' }), node('Open', 'neutral', { severity: 'critical' }), node('Failed', 'serious')]).severity, 'critical');
  assert.equal(bench.gistOf([node('Affected', 'serious', { isOver: true }), node('Holds', 'good')]).said, 'Holds');
  assert.equal(bench.gistOf([node('Affected', 'serious', { isOver: true })]).said, 'Affected');
  assert.equal(bench.gistOf([node('', 'critical')]), null);
}
/* A record that two groups could claim is of neither, and a rule gives nothing on. */
{
  const edge = (source, target, basis = 'observed') => ({ id: `${source}>${target}`, source, target, relation: 'found', basis });
  const known = new Map([['scan:1', 'commit:a'], ['scan:2', 'commit:b']]);
  assert.deepEqual(bench.passedOn([edge('scan:1', 'f:1'), edge('scan:1', 'f:2'), edge('scan:2', 'f:2'), edge('scan:2', 'f:3', 'inferred')], 'found', known), [['f:1', 'commit:a']]);
}

/* ---- Time: a record keeps its place at every moment, and what a comparison shows is in the list as well ---- */
{
  const story = storyFrom(made.sized(100)), ever = graph.shownAt(story, null).nodes, telling = graph.tellingOf(story), open = { from: 'none', turned: [] };
  const all = drawn(ever, graph.columnsOf(story), telling, graph.besideOf, open), places = new Map(all.cards.map(one => [one.key, `${one.x} ${one.y}`]));
  for (const { at: moment } of story.steps) {
    const then = drawn(graph.shownAt(story, moment).nodes, graph.columnsOf(story), telling, graph.besideOf, open, undefined, ever);
    for (const card of then.cards.filter(one => one.node)) assert.equal(`${card.x} ${card.y}`, places.get(card.key), `${card.key} moved at ${moment}`);
  }
  const [first, last] = [story.steps[2].at, story.steps.at(-1).at];
  assert.deepEqual(bench.bothMoments('2026-12-20T00:00:00Z', null, first), [first, '2026-12-20T00:00:00Z'], 'where one moment is named the other is now');
  assert.deepEqual([bench.bothMoments('x', last, first), bench.bothMoments('x', first, last)], [[first, last], [first, last]], 'the earlier first, however they are named');
  assert.ok(graph.compared(story, first, last).nodes.every(one => bench.CHANGE_LANES.kinds.includes(one.change)));
  const between = bench.momentsWith(story.steps, '2026-12-16T11:11:11Z');
  assert.equal(between.length, story.steps.length + 1);
  assert.deepEqual(between.map(one => one.at), between.map(one => one.at).sort(), 'a moment between two stands between them');
  assert.equal(bench.momentsWith(story.steps, story.steps[0].at), story.steps, 'one of them adds nothing');
}

/* ---- The camera: a map that is only too long shows all of its columns, and what is cut is counted ---- */
{
  const size = { width: 1168, height: 672 }, heads = [0, 1, 2, 3, 4].map(nth => ({ x: nth * 252 }));
  const long = { minX: 0, minY: 0, maxX: 1220, maxY: 9000 }, first = { minX: 0, minY: 0, maxX: 200, maxY: 68 };
  const camera = layout.fitTo(size, long, first), sides = layout.beyond(camera, size, heads, long);
  assert.deepEqual([sides.left, sides.right, sides.up, sides.down], [0, 0, false, true]);
  assert.ok(camera.zoom >= 0.9, 'and its smallest words stand at 11 pixels');
  const phone = { width: 390, height: 520 }, cut = layout.beyond(layout.fitTo(phone, long, first), phone, heads, long);
  assert.deepEqual([cut.left, cut.right], [0, 4], 'a phone says how many columns are past its edge');
  const whole = layout.beyond(layout.fitAll(phone, long), phone, heads, long);
  assert.deepEqual([whole.left, whole.right, whole.down], [0, 0, false], 'all of it asked for is all of it');
  const lost = layout.heldTo({ zoom: 1, panX: 90000, panY: -90000 }, size, long);
  assert.ok(Math.abs(lost.panX) < 5000 && Math.abs(lost.panY) < 20000, 'no drag loses the map');
  /* The arrow keys: the nearest column and in it what is most level; up and down stay in the column. */
  const cards = [[0, 0], [252, 0], [252, 84], [504, 84]].map(([x, y]) => ({ x, y, key: `${x} ${y}` }));
  assert.equal(layout.nextOf(cards[0], cards, 'right').key, '252 0');
  assert.equal(layout.nextOf(cards[3], cards, 'left').key, '252 84');
  assert.equal(layout.nextOf(cards[1], cards, 'down').key, '252 84');
  assert.equal(layout.nextOf(cards[0], cards, 'up'), null);
}
/* A lane that is full draws so many cards and says how many more the list has. */
{
  const nodes = Array.from({ length: layout.MAP_ROWS + 5 }, (_, nth) => ({ id: `finding:a/${nth}`, kind: 'finding' }));
  const { cards, left } = drawn(nodes, [{ label: 'Findings', kinds: ['finding'] }], { groups: new Map(), groupOf: new Map(), heaps: {}, heapOf: new Map(), isOpen: () => true, unknown: new Map() }, () => null);
  assert.deepEqual([cards.length, left.get('finding')], [layout.MAP_ROWS, 5]);
}

/* ---- What somebody else wrote ---- */
{
  assert.equal(text.readable('evil\u202Egnp.js'), 'evil\u2039U+202E\u203Agnp.js', 'a mark that turns the direction is shown as one');
  assert.equal(text.readable('a\u200Bb\u2066c\u2069'), 'a\u2039U+200B\u203Ab\u2039U+2066\u203Ac\u2039U+2069\u203A');
  assert.equal(text.readable('مشروع/repo <b>x</b>'), 'مشروع/repo <b>x</b>', 'another direction is no mark, and markup is text');
  assert.deepEqual(['', ' \t', '\u200B'].map(text.nameFor), [text.NAMELESS, text.NAMELESS, '\u2039U+200B\u203A'], 'a card is never without a name');
  const story = storyFrom(made.hostile(made.sized(100))), labels = graph.shownAt(story, null).nodes.map(one => one.label);
  assert.ok(labels.every(label => label && !/[\u202A-\u202E\u2066-\u2069]/.test(label)), 'no name on the page turns the words after it');
}
/* Records twice, relations to nowhere and a ring of them: read whole or refused whole, and never a loop without end. */
{
  const twice = made.sized(100), again = { ...twice, nodes: [...twice.nodes, twice.nodes[3]] }, read = model.readInvestigation(again);
  if (read) assert.equal(new Set(graph.storyOf(read).records.map(one => one.id)).size, graph.storyOf(read).records.length, 'a record told twice is there once');
  const nowhere = model.readInvestigation({ ...twice, edges: [...twice.edges, { ...twice.edges[0], id: 'x', target: 'claim:nowhere' }] });
  assert.equal(nowhere, null, 'a relation to what is not there is no answer');
  const edge = (source, target) => ({ id: `${source}>${target}`, source, target, relation: 'then', basis: 'observed', rule: null }), ring = [edge('a', 'b'), edge('b', 'c'), edge('c', 'a')];
  assert.deepEqual([...graph.around(ring, 'a', 2)].sort(), ['a', 'b', 'c']);
  assert.deepEqual(hub.pathBetween([{ id: 'a' }, { id: 'b' }, { id: 'c' }], ring, 'a', 'c').nodeIds, ['a', 'c']);
}

/* ---- The hub: an opened repository is a group, open; what no advisory names is folded ---- */
{
  const overview = readOverview(made.overview(7)), document = readRelationships(made.relationships(0)), assetId = made.asset(0);
  const whole = hub.buildWorkspaceGraph({ overview, documents: new Map([[assetId, document]]) }), nodes = hub.inOrder(whole.nodes, 'repository', ['critical', 'serious', 'warning']);
  const { cards, frames, groups } = drawn(nodes, hub.CODE_COLUMNS, hub.hubTelling(whole), () => null);
  assert.deepEqual(frames.map(one => one.key), [`asset:${assetId}`]);
  assert.equal(new Set(spots(cards)).size, cards.length);
  assert.ok([...groups.all.values()].some(one => one.key.startsWith('packages@') && !one.isOpen), 'packages that no advisory names are one card');
  assert.ok(whole.nodes.every(one => one.word && one.icon && hub.knownBy(one)), 'every record says what it is and how it is known');
  const byCommit = bench.groupsOf(nodes, hub.hubTelling(whole, 'commit'));
  assert.ok(byCommit.order.every(key => key.startsWith('commit:')));
}

/* ---- A site over time, from the recorded tries of its checks ---- */
{
  const seen = (id, day, rules, state = 'recorded') => ({
    observationId: id, state, scheduled: true, admittedAt: `2026-12-${day}T08:00:00Z`, endedAt: `2026-12-${day}T08:00:05Z`, result: state === 'recorded' ? { spf: 'v=spf1' } : null, unjudged: [],
    findings: rules.map(rule => ({ findingId: `dns_email_policy/${rule}`, observationId: id, observedAt: `2026-12-${day}T08:00:05Z`, class: 'dns_email_policy', rule, severity: 'medium', subject: null, evidence: {}, currentSince: null }))
  });
  const [site] = sitesModel.readSiteList(made.sites(1)).sites;
  /* The latest first, as they are read: found, found with one more, a try that came to nothing, and one without the first. */
  const tries = [seen('4', '10', ['dmarc_missing']), seen('3', '08', [], 'unavailable'), seen('2', '05', ['spf_missing', 'dmarc_missing']), seen('1', '02', ['spf_missing'])];
  const time = past.pastOf({ site, of: new Map([['dns_email_policy', tries]]), cut: [] });
  assert.deepEqual(time.steps.map(one => [one.at.slice(8, 10), one.came, one.went]), [['02', 0, 0], ['05', 1, 0], ['08', 0, 0], ['10', 0, 1]]);
  assert.match(time.steps[0].said, /the oldest read kept, with 1 found$/, 'whether it began with that read no try that is kept says');
  const became = (day, rule) => time.happened.find(one => one.at.slice(8, 10) === day && one.node.id.endsWith(`/${rule}`))?.change;
  assert.deepEqual([became('02', 'spf_missing'), became('05', 'dmarc_missing'), became('10', 'spf_missing')], ['untold', 'began', 'ended']);
  assert.ok(time.happened.filter(one => one.at.slice(8, 10) === '02').every(one => one.change === 'untold'), 'nor of the check itself');
  assert.match(time.steps[2].said, /could not be read/);
  const found = moment => time.at(moment).nodes.filter(one => one.kind === 'finding').map(one => one.id.split('/').at(-1)).sort();
  assert.deepEqual([found('2026-12-01T00:00:00Z'), found('2026-12-06T00:00:00Z'), found('2026-12-11T00:00:00Z')], [[], ['dmarc_missing', 'spf_missing'], ['dmarc_missing']]);
  const changeOf = (first, second, rule) => time.between(first, second).nodes.find(one => one.id.endsWith(`/${rule}`))?.change;
  assert.equal(changeOf('2026-12-06T00:00:00Z', '2026-12-11T00:00:00Z', 'spf_missing'), 'ended', 'a later read that succeeded did not show it');
  assert.equal(changeOf('2026-12-06T00:00:00Z', '2026-12-09T00:00:00Z', 'spf_missing'), 'untold', 'a try that came to nothing ends nothing: how it stood then is not known');
  assert.equal(changeOf('2026-12-03T00:00:00Z', '2026-12-06T00:00:00Z', 'dmarc_missing'), 'began');
  assert.equal(changeOf('2026-12-06T00:00:00Z', '2026-12-07T00:00:00Z', 'dmarc_missing'), 'same');
  /* Nothing found, a try that came to nothing, and then a finding: it began since the read, and since the try nobody knows. */
  const late = past.pastOf({ site, of: new Map([['dns_email_policy', [seen('3', '10', ['spf_missing']), seen('2', '08', [], 'unavailable'), seen('1', '05', [])]]]), cut: [] });
  const lateOf = first => late.between(first, '2026-12-11T00:00:00Z').nodes.find(one => one.id.endsWith('/spf_missing'))?.change;
  assert.deepEqual(['06', '09', '01'].map(day => lateOf(`2026-12-${day}T00:00:00Z`)), ['began', 'untold', 'untold']);
  /* The same of one that a later read did not show: from the try on nobody knows whether it was there still. And where the second moment is not known, neither is that it appeared or ended by then. */
  const gone = past.pastOf({ site, of: new Map([['dns_email_policy', [seen('3', '10', []), seen('2', '08', [], 'unavailable'), seen('1', '05', ['spf_missing'])]]]), cut: [] });
  const shown = past.pastOf({ site, of: new Map([['dns_email_policy', [seen('3', '10', [], 'unavailable'), seen('2', '08', ['spf_missing']), seen('1', '05', [])]]]), cut: [] });
  const between = (told, first, second) => told.between(`2026-12-${first}T00:00:00Z`, `2026-12-${second}T00:00:00Z`).nodes.find(one => one.id.endsWith('/spf_missing'))?.change;
  assert.deepEqual([between(gone, '06', '11'), between(gone, '09', '11'), between(shown, '06', '09'), between(shown, '06', '11')], ['ended', 'untold', 'began', 'untold']);
  assert.match(late.steps[0].said, /with nothing found$/);
  assert.ok(time.limits.some(one => /90 days/.test(one)));
  const cutTries = past.pastOf({ site, of: new Map([['dns_email_policy', tries]]), cut: ['dns_email_policy'] });
  assert.ok(cutTries.limits.some(one => /latest 50 tries/.test(one)), 'older tries that are not read are said to be left out');
  assert.match(cutTries.steps[0].said, /the oldest read here, with 1 found$/, 'and the first of these is not the oldest one kept');
  assert.equal(past.triesPath('a/b', 'dns_email_policy'), '/api/assets/v1/sites/a%2Fb/observations?class=dns_email_policy&limit=50');
  assert.ok(time.at('2026-12-11T00:00:00Z').nodes.every(one => sitesOf.knownBy(one)));
}

/* ---- How it is laid out is kept beside the workspace's other settings, and read back as only what it may be ---- */
{
  const memory = start => { const held = new Map(Object.entries(start)); return { getItem: key => held.get(key) ?? null, setItem: (key, value) => held.set(key, value), removeItem: key => held.delete(key) }; };
  assert.deepEqual(kept.readKept(null), { view: null, side: 360 });
  for (const nv_settings of ['{spoiled', '[]', '{"neural":7}', '{"neural":{"view":"globe","side":"wide"}}']) assert.deepEqual(kept.readKept(memory({ nv_settings })), { view: null, side: 360 }, nv_settings);
  const store = memory({ nv_settings: '{"motion":false,"neural":{"side":9000}}' });
  assert.equal(kept.readKept(store).side, 560);
  kept.keepLayout(store, { view: 'list' });
  assert.deepEqual(JSON.parse(store.getItem('nv_settings')), { motion: false, neural: { side: 560, view: 'list' } }, 'the reader\'s other choices stay');
  kept.keepLayout({ getItem: () => { throw new Error('no store'); }, setItem: () => { throw new Error('no store'); } }, { view: 'map' });
}
/* Every relation, and every kind of a claim's own answer, is there for the third root as for the others. */
{
  const story = storyFrom(made.claimInvestigation());
  assert.equal(story.of, 'claim');
  assert.match(graph.answerText(story, one => one), /^Passed, as a record states\. Now: /);
  const { nodes } = graph.shownAt(story, null);
  assert.ok(nodes.every(one => one.kind && graph.lanesOf(story).kinds.includes(one.kind)), 'each record has a lane');
  assert.ok(nodes.every(one => graph.knownBy(story, one.id)), 'and says how it is known');
  assert.equal(address.investigationAddress(new URL(address.investigateClaim(story.root.assetId, story.root.id.slice(6)), 'https://nv.test').search).question.of, 'claim');
}

/* What is not known of the advisory asked for is said on its card, now and at no other moment; and whose word a record is, where somebody signed it. */
for (const [state, reason, status] of [['not_in_feed', 'id_only', 'Only its id was kept'], ['told_before', 'to_compare', 'Told before, still to be compared'], ['told_before', 'told_before', 'As told before']]) {
  const told = made.sized(100), [root] = told.nodes;
  root.state = state;
  told.unknown.push({ part: 'advisory', reason, assetId: null });
  const story = graph.storyOf(told);
  assert.equal(graph.shownAt(story, null).nodes.find(one => one.id === story.root.id).status, status, reason);
  assert.ok(graph.unknownOf(story, story.root.id).length, 'and is among what is not known of it');
}
for (const [signature, says] of [['trusted', /signed it, and that signature counts\. What it states was not checked here\./], ['revoked', /that signature does not count now/], ['unsaid', /whether that signature counts is not known/], [null, /its author's word/]]) {
  const told = made.sized(100), record = told.nodes.find(one => one.kind === 'record');
  if (signature) Object.assign(record.facts, { signer: 'fixture-builder', signature });
  assert.match(graph.knownBy(graph.storyOf(told), record.id), says, `${signature}`);
}

console.log('neural workbench tests passed');

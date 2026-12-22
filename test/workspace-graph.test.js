'use strict';

/*
 * Neural for a workspace (apps/web/src/features/neural/workspace-graph.ts, ADR-116), built from the overview the
 * browser tests use (test/e2e/workspace-fixtures.js) and the plane's relationship documents of the repositories a
 * reader opened (test/fixtures/neural):
 *
 *   - the hub alone is the connection and the repositories it lists, every edge observed;
 *   - an opened repository adds only the records its document names, with the document's basis: the access the
 *     plane verified replaces the overview's observed edge, and the only inferred edge is the same-rule chain, with
 *     its rule; nothing is joined by time;
 *   - each repository's note says what its document left out or does not know, a disconnected one included;
 *   - focus, search, paths and filters work over those records, and no label shows an internal id.
 */
const assert = require('node:assert/strict');
const graphModel = require('../apps/web/src/features/neural/workspace-graph.ts');
const { readRelationships } = require('../apps/web/src/features/neural/relationships-model.ts');
const { readOverview } = require('../apps/web/src/features/assets/assets-model.ts');
const fixtures = require('./e2e/workspace-fixtures.js');

const overview = readOverview(fixtures.OVERVIEW);
const payments = readRelationships(require('./fixtures/neural/relationships.json'));
const website = readRelationships(require('./fixtures/neural/relationships-disconnected.json'));
assert.ok(overview && payments && website, 'the fixtures are read by the page\'s own readers');
const [paymentsRepo, websiteRepo] = fixtures.REPOSITORIES;
const kinds = nodes => Object.fromEntries(graphModel.NODE_KINDS.map(kind => [kind, nodes.filter(one => one.kind === kind).length]));
const none = Object.fromEntries(graphModel.NODE_KINDS.map(kind => [kind, 0]));
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-/;

/* ---- The hub alone ------------------------------------------------------------------------------------------- */
{
  const hub = graphModel.buildWorkspaceGraph({ overview, documents: new Map() });
  assert.deepEqual(kinds(hub.nodes), { ...none, connection: 1, repository: 5 }, 'one connection and the five repositories it lists');
  assert.equal(hub.edges.length, 5);
  assert(hub.edges.every(edge => edge.basis === 'observed' && edge.relation === 'lists'), 'the overview observes what a connection lists');
  assert.deepEqual(hub.notes, [], 'no document, nothing left out to say');
  assert.deepEqual(graphModel.buildWorkspaceGraph({ overview: null, documents: new Map() }).nodes, [], 'no overview, no graph');
}

/* ---- Opened repositories ------------------------------------------------------------------------------------- */
const graph = graphModel.buildWorkspaceGraph({ overview, documents: new Map([[paymentsRepo.assetId, payments], [websiteRepo.assetId, website]]) });
const node = id => graph.nodes.find(one => one.id === id);
{
  assert.deepEqual(kinds(graph.nodes), {
    connection: 1, repository: 5, revision: 4, scan: 2, finding: 6, decision: 2, file: 4, package: 3, advisory: 2, event: 3
  }, 'the records the two documents name, and the hub');
  const paymentsId = `repository:${paymentsRepo.assetId}`;
  const access = graph.edges.filter(edge => edge.source.startsWith('connection:') && edge.target === paymentsId);
  assert.deepEqual(access.map(edge => [edge.basis, edge.relation]), [['verified', 'lists']], 'the plane\'s verified access replaces the observed edge, once');
  const inferred = graph.edges.filter(edge => edge.basis === 'inferred');
  assert(inferred.length > 0 && inferred.every(edge => edge.relation === 'same_rule' && edge.rule), 'the only inference is the same rule, said');
  assert(graph.edges.every(edge => edge.evidence.record && edge.evidence.key && edge.evidence.path.startsWith('/api/')), 'every edge names the record that holds it');
  assert(graph.edges.some(edge => edge.at !== null), 'and when that came to be, where it says');
  /* A fact is said in words: no stored code, and an instant is marked as one, so the page draws it as the reader's time. */
  for (const one of graph.nodes) for (const [label, value, as] of one.facts) {
    assert.equal(/^\d{4}-\d{2}-\d{2}T/.test(value), as === 'time', `${one.kind} ${label}: ${value}`);
    if (as !== 'code') assert.doesNotMatch(value, /^[a-z]+(?:[_-][a-z]+)+$/, `${one.kind} ${label} is a stored code: ${value}`);
  }
  assert(graph.edges.filter(edge => edge.basis !== 'inferred').every(edge => edge.rule === null || edge.rule === undefined), 'an observed edge carries no rule');
  assert(!graph.edges.some(edge => edge.relation === 'records'), 'nothing is joined by time');
  assert(graph.nodes.every(one => !UUID.test(one.label) && !UUID.test(one.detail ?? '')), 'no label or detail shows an internal id');
}

/* ---- What each document left out ----------------------------------------------------------------------------- */
{
  const notes = Object.fromEntries(graph.notes.map(note => [note.assetId, note]));
  const unknown = note => note.unknown.map(one => `${one.part}/${one.reason}`);
  assert.deepEqual(notes[paymentsRepo.assetId].cut, [], 'payments-api read whole');
  assert(unknown(notes[paymentsRepo.assetId]).includes('findings/coverage_incomplete'), 'an incomplete coverage is said');
  assert(unknown(notes[websiteRepo.assetId]).includes('authority/no_verified_authority'), 'a disconnected repository says its history is all that is known');
  assert(!unknown(notes[paymentsRepo.assetId]).includes('authority/no_verified_authority'));
}

/* ---- Search, focus, paths and filters ------------------------------------------------------------------------ */
{
  const lodash = [...graphModel.searchNodes(graph.nodes, 'lodash')];
  assert.equal(lodash.length, 1, 'the package is found by its name');
  assert.equal(node(lodash[0]).kind, 'package');
  /* What a record says and its identifiers are searched too: a full commit, a package's URL, a rule. */
  for (const [query, kind] of [['1111111111111111111111111111111111111111', 'revision'], ['pkg:npm/lodash@4.17.20', 'package'], ['js/sql', 'finding']]) {
    assert([...graphModel.searchNodes(graph.nodes, query)].some(id => node(id).kind === kind), `${query} finds its ${kind}`);
  }

  const finding = graph.nodes.find(one => one.kind === 'finding' && one.assetId === paymentsRepo.assetId);
  const focus = graphModel.focusOf(graph.nodes, graph.edges, finding.id);
  const focused = kinds([...focus.nodes].map(node));
  assert(focused.scan >= 1 && focus.nodes.has(`repository:${paymentsRepo.assetId}`), `a finding's focus holds its scan and repository: ${JSON.stringify(focused)}`);
  assert(focused.connection === 1, 'and the connection that lists the repository');
  assert.deepEqual(graphModel.focusOf(graph.nodes, graph.edges, 'finding:nowhere/f-0').nodes, new Set(), 'nothing focuses on what is not there');

  /* A finding the filters hide stays hidden in focus, though a rule joins it to the one in focus. */
  const pair = graph.edges.find(edge => edge.basis === 'inferred' && [edge.source, edge.target].every(id => node(id).kind === 'finding'));
  assert(graphModel.focusOf(graph.nodes, graph.edges, pair.source).nodes.has(pair.target), 'a rule joins the two');
  assert(!graphModel.focusOf(graph.nodes.filter(one => one.id !== pair.target), graph.edges, pair.source).nodes.has(pair.target), 'of the records given, and no other');

  const route = graphModel.pathBetween(graph.nodes, graph.edges, finding.id, lodash[0]);
  assert.ok(route, 'a finding and a package of the same repository are joined');
  assert.equal(route.edges.length, route.nodeIds.length - 1);
  assert.equal(graphModel.pathBetween(graph.nodes, graph.edges, finding.id, 'package:nowhere/0'), null);
  /* A longer way by records is taken before a shorter one by a rule; joined by a rule alone, two are not joined until that is asked for. */
  const ends = ['a', 'b', 'c'].map(id => ({ id }));
  const edge = (source, target, basis) => ({ id: `${source}>${target}`, source, target, basis });
  const mixed = [edge('a', 'c', 'inferred'), edge('a', 'b', 'observed'), edge('b', 'c', 'observed')];
  assert.deepEqual(graphModel.pathBetween(ends, mixed, 'a', 'c').nodeIds, ['a', 'b', 'c']);
  assert.equal(graphModel.pathBetween(ends, mixed.slice(0, 1), 'a', 'c'), null);
  assert.deepEqual(graphModel.pathBetween(ends, mixed.slice(0, 1), 'a', 'c', true).nodeIds, ['a', 'c']);

  const critical = graphModel.visibleGraph(graph, { ...graphModel.NO_GRAPH_FILTERS, severity: 'critical' });
  assert(critical.nodes.filter(one => one.kind === 'finding').every(one => one.severity === 'critical'), 'a severity keeps only its findings');
  const noScans = graphModel.visibleGraph(graph, { ...graphModel.NO_GRAPH_FILTERS, kinds: new Set(graphModel.NODE_KINDS.filter(kind => kind !== 'scan')) });
  assert(!noScans.nodes.some(one => one.kind === 'scan'));
  assert(noScans.edges.every(edge => noScans.nodes.some(one => one.id === edge.source) && noScans.nodes.some(one => one.id === edge.target)), 'no edge is left without its ends');

  const category = graph.nodes.find(one => one.category).category;
  const oneCategory = graphModel.visibleGraph(graph, { ...graphModel.NO_GRAPH_FILTERS, category });
  assert(oneCategory.nodes.some(one => one.kind === 'finding') && oneCategory.nodes.every(one => one.kind !== 'finding' || one.category === category));
  assert(!graphModel.visibleGraph(graph, { ...graphModel.NO_GRAPH_FILTERS, category: 'none-such' }).nodes.some(one => ['finding', 'scan', 'decision', 'file'].includes(one.kind)), 'what hangs from a finding hidden goes with it');
  const recorded = graphModel.visibleGraph(graph, { ...graphModel.NO_GRAPH_FILTERS, inferred: false });
  assert(recorded.nodes.length === graph.nodes.length && recorded.edges.length < graph.edges.length && recorded.edges.every(one => one.basis !== 'inferred'), 'recorded only hides no record');
  assert.equal(graphModel.filtersSet(graphModel.NO_GRAPH_FILTERS), 0);
  assert.equal(graphModel.filtersSet({ ...graphModel.NO_GRAPH_FILTERS, category, inferred: false, kinds: new Set(['scan']) }), 3);

  const layout = graphModel.layoutColumns(graph.nodes);
  const placed = layout.placed.map(one => one.node.id);
  assert.equal(new Set(placed).size, placed.length, 'each node is placed once');
}

/* ---- A column that is full, and all of it framed ---------------------------------------------------------------- */
{
  const many = Array.from({ length: graphModel.MAP_ROWS + 5 }, (_, at) => ({ id: `finding:a/${at}`, kind: 'finding', label: `f${String(at).padStart(2, '0')}`, assetId: 'a', at: null, severity: 'warning' }));
  const last = many.at(-1).id;
  assert(!graphModel.layoutColumns(many).placed.some(one => one.node.id === last), 'the last is past the rows a column draws');
  const { placed, hidden, box } = graphModel.layoutColumns(many, undefined, new Set([last]));
  assert.equal(placed[0].node.id, last, 'what a search matched is drawn first');
  assert.equal(hidden.finding, 5);
  const size = { width: 340, height: 420 };
  const { zoom, panX, panY } = graphModel.frameMap(size, box, true);
  const [left, right] = [box.minX, box.maxX].map(x => x * zoom + panX + size.width / 2);
  const [top, bottom] = [box.minY, box.maxY].map(y => y * zoom + panY + size.height / 2);
  assert(left >= 0 && right <= size.width && top >= 0 && bottom <= size.height, `all of a full column is inside a phone's stage: ${[left, right, top, bottom]}`);
  assert(graphModel.frameMap(size, box, false).zoom > zoom, 'and unasked it is never drawn too small to read');
}

/* ---- A line is drawn beside every node it does not join ---------------------------------------------------------- */
{
  const { COLUMN_W, ROW_H, NODE_W, NODE_H, edgeLine } = graphModel;
  const at = (column, row) => ({ x: column * COLUMN_W, y: row * ROW_H });
  /* The points of a line, each bend walked in steps: M x y, then C with three points or L with one. */
  const walk = line => {
    const numbers = [...line.matchAll(/([MCL])([^MCL]*)/g)].map(([, verb, rest]) => [verb, rest.trim().split(/\s+/).map(Number)]);
    let last = null;
    return numbers.flatMap(([verb, n]) => {
      const from = last;
      last = n.slice(-2);
      if (verb === 'M') return [last];
      const [c1, c2] = verb === 'C' ? [n.slice(0, 2), n.slice(2, 4)] : [from, last];
      return Array.from({ length: 40 }, (_, i) => (i + 1) / 40).map(t => [0, 1].map(axis =>
        (1 - t) ** 3 * from[axis] + 3 * (1 - t) ** 2 * t * c1[axis] + 3 * (1 - t) * t ** 2 * c2[axis] + t ** 3 * last[axis]));
    });
  };
  const every = [0, 1, 2, 3, 4].flatMap(column => [0, 1, 2, 3].map(row => at(column, row)));
  for (const source of every) for (const target of every) {
    if (source === target) continue;
    const points = walk(edgeLine(source, target));
    assert.deepEqual([points[0][1], points.at(-1)[1]], [source.y + NODE_H / 2, target.y + NODE_H / 2], 'from the middle of one side to the middle of another');
    const crossed = every.filter(one => one !== source && one !== target && points.some(([x, y]) => x > one.x && x < one.x + NODE_W && y > one.y && y < one.y + NODE_H));
    assert.deepEqual(crossed, [], `${JSON.stringify(source)} to ${JSON.stringify(target)}: ${edgeLine(source, target)}`);
  }
}

/* ---- When each came to be ---------------------------------------------------------------------------------------- */
{
  const { days, undated } = graphModel.timelineOf(graph.nodes, at => at.slice(0, 10));
  const dated = days.flatMap(one => one.events);
  assert.equal(dated.length + undated.length, graph.nodes.length, 'none is lost or told twice');
  assert(undated.length > 0 && undated.every(one => one.at === null), 'one whose record gives no time is not dated by another');
  assert.deepEqual(dated.map(one => one.at), [...dated.map(one => one.at)].sort().reverse(), 'newest first');
  assert.deepEqual(days.map(one => one.day), [...new Set(days.map(one => one.day))], 'each day once');
  const same = ['b', 'a'].map(label => ({ id: label, label, at: '2026-12-20T09:00:00Z' }));
  assert.deepEqual(graphModel.timelineOf(same, at => at).days[0].events.map(one => one.label), ['a', 'b'], 'equal times keep one order');
}

console.log(`workspace graph tests passed (${graph.nodes.length} nodes, ${graph.edges.length} edges from the hub and two documents)`);

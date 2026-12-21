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
  assert(inferred.length > 0 && inferred.every(edge => edge.relation === 'has the same rule as' && edge.rule), 'the only inference is the same rule, said');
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

  const finding = graph.nodes.find(one => one.kind === 'finding' && one.assetId === paymentsRepo.assetId);
  const focus = graphModel.focusOf(graph.nodes, graph.edges, finding.id);
  const focused = kinds([...focus.nodes].map(node));
  assert(focused.scan >= 1 && focus.nodes.has(`repository:${paymentsRepo.assetId}`), `a finding's focus holds its scan and repository: ${JSON.stringify(focused)}`);
  assert(focused.connection === 1, 'and the connection that lists the repository');
  assert.deepEqual(graphModel.focusOf(graph.nodes, graph.edges, 'finding:nowhere/f-0').nodes, new Set(), 'nothing focuses on what is not there');

  const route = graphModel.pathBetween(graph.nodes, graph.edges, finding.id, lodash[0]);
  assert.ok(route, 'a finding and a package of the same repository are joined');
  assert.equal(route.edges.length, route.nodeIds.length - 1);
  assert.equal(graphModel.pathBetween(graph.nodes, graph.edges, finding.id, 'package:nowhere/0'), null);

  const critical = graphModel.visibleGraph(graph, { ...graphModel.NO_GRAPH_FILTERS, severity: 'critical' });
  assert(critical.nodes.filter(one => one.kind === 'finding').every(one => one.severity === 'critical'), 'a severity keeps only its findings');
  const noScans = graphModel.visibleGraph(graph, { ...graphModel.NO_GRAPH_FILTERS, kinds: new Set(graphModel.NODE_KINDS.filter(kind => kind !== 'scan')) });
  assert(!noScans.nodes.some(one => one.kind === 'scan'));
  assert(noScans.edges.every(edge => noScans.nodes.some(one => one.id === edge.source) && noScans.nodes.some(one => one.id === edge.target)), 'no edge is left without its ends');

  const layout = graphModel.layoutColumns(graph.nodes);
  const placed = layout.placed.map(one => one.node.id);
  assert.equal(new Set(placed).size, placed.length, 'each node is placed once');
}

console.log(`workspace graph tests passed (${graph.nodes.length} nodes, ${graph.edges.length} edges from the hub and two documents)`);

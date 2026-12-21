'use strict';

/*
 * Neural for a workspace (apps/web/src/features/neural/workspace-graph.ts), built from the populated synthetic
 * workspace the browser tests use (test/e2e/workspace-fixtures.js), read through the page's own readers:
 *
 *   - every node is a record a read returned, and every edge says whether a field of the data names both ends
 *     (observed) or a stated rule joined them (inferred);
 *   - a read that failed adds nothing and takes nothing from the others; what a read left out is said;
 *   - the filters narrow the kind they are about and take with them what hangs from what they hide;
 *   - a finding focused shows its scan, repository, connection, decision and the records of its scan and decision;
 *   - a path between two nodes is the fewest relations, walked either way;
 *   - the columns place each node once, at most MAP_ROWS a column, and say how many more the list holds.
 */
const assert = require('node:assert/strict');
const graphModel = require('../apps/web/src/features/neural/workspace-graph.ts');
const { readOverview } = require('../apps/web/src/features/assets/assets-model.ts');
const { readStanding } = require('../apps/web/src/features/code-security/standing-model.ts');
const { readActivity } = require('../apps/web/src/features/activity/activity-model.ts');
const { readScans } = require('../apps/web/src/features/code-security/scan-model.ts');
const fixtures = require('./e2e/workspace-fixtures.js');

const NOW = new Date('2026-12-20T09:45:00Z');
const overview = readOverview(fixtures.OVERVIEW);
const standing = readStanding(fixtures.STANDING);
const activity = readActivity(fixtures.ACTIVITY);
assert.ok(overview && standing && activity, 'the fixture is read by the page\'s own readers');
const [payments, website, mobile, infra, docs] = fixtures.REPOSITORIES;
const scansOf = repo => readScans({ scans: fixtures.SCANS[repo.assetId] });
const reads = (over = {}) => ({ overview, standing, activity, scans: new Map(), now: NOW, ...over });
const graph = graphModel.buildWorkspaceGraph(reads());
const node = id => graph.nodes.find(one => one.id === id);
const edge = (source, target) => graph.edges.find(one => one.source === source && one.target === target);
const kinds = nodes => Object.fromEntries(graphModel.NODE_KINDS.map(kind => [kind, nodes.filter(one => one.kind === kind).length]));

/* ---- Nodes: each one a record a read returned ------------------------------------------------------------- */
{
  /* 1 connection; 5 repositories (docs is listed, not selected); 5 scans: each assessed repository's latest scan and
     latest result, once each (payments 1, website 2, mobile 1, infra 1); 7 findings; 2 decisions; 21 recorded events. */
  assert.deepEqual(kinds(graph.nodes), { connection: 1, repository: 5, scan: 5, finding: 7, decision: 2, event: 21 });
  assert.equal(new Set(graph.nodes.map(one => one.id)).size, graph.nodes.length, 'each record once');
  assert.equal(node(`repository:${docs.assetId}`).detail, 'Not selected');
  assert.equal(node(`repository:${website.assetId}`).detail, 'Last scan failed');
  /* A good look on a repository says a full read, never 'Findings' beside a check. */
  const good = graph.nodes.filter(one => one.kind === 'repository' && one.look.tone === 'good');
  assert.ok(good.length > 0 && good.every(one => one.detail === 'Read in full'), 'a good look is said as a full read');
  assert.equal(node(`finding:${payments.assetId}/f-sql-orders`).severity, 'critical');
  assert.equal(node(`finding:${payments.assetId}/f-debug-log`).state, 'finding:accepted_risk');
  assert.equal(node(`decision:${payments.assetId}/f-md5-token`).label, 'False positive');
  /* No label is an id: ids are kept for the detail's copy affordance. */
  /* A lowercase UUID: matches "5a1b2c3d-0000-4000-8000-000000000001"; refuses "payments-api".
     https://regex101.com/?flavor=javascript&regex=%5B0-9a-f%5D%7B8%7D-%5B0-9a-f%5D%7B4%7D-&testString=5a1b2c3d-0000-4000-8000-000000000001%0Apayments-api */
  const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-/;
  assert(graph.nodes.every(one => !UUID.test(one.label) && !UUID.test(one.detail)), 'no label or detail prints an id');
  assert(node(`scan:${fixtures.SCANS[payments.assetId][0].scanId}`).ids.some(([what]) => what === 'Commit'), 'the commit is kept for copying');
}

/* ---- Edges: observed when a field names both ends, inferred by a stated rule ------------------------------------- */
{
  const scan11 = fixtures.SCANS[payments.assetId][0].scanId;
  assert.equal(edge(`connection:${fixtures.OVERVIEW.connections[0].connectionId}`, `repository:${payments.assetId}`).basis, 'observed');
  assert.equal(edge(`repository:${payments.assetId}`, `scan:${scan11}`).relation, 'was scanned by');
  assert.equal(edge(`scan:${scan11}`, `finding:${payments.assetId}/f-sql-orders`).basis, 'observed');
  assert.equal(edge(`finding:${payments.assetId}/f-md5-token`, `decision:${payments.assetId}/f-md5-token`).relation, 'was decided');
  const published = fixtures.ACTIVITY.events.find(one => one.reason === 'published' && one.scanId === scan11);
  assert.equal(edge(`event:${published.eventId}`, `scan:${scan11}`).relation, 'is about', 'a scan\'s record is joined to the scan');
  assert.equal(graph.edges.filter(one => one.source === `event:${published.eventId}`).length, 1, 'and only to it: the scan leads on to its repository');
  const granted = fixtures.ACTIVITY.events.find(one => one.reason === 'granted' && one.assetId === infra.assetId);
  assert.ok(edge(`event:${granted.eventId}`, `repository:${infra.assetId}`), 'a repository\'s record without a scan is joined to the repository');
  const unmatched = fixtures.ACTIVITY.events.find(one => one.reason === 'unmatched');
  assert.equal(graph.edges.filter(one => one.source === `event:${unmatched.eventId}` || one.target === `event:${unmatched.eventId}`).length, 0,
    'a record about nothing in the workspace is joined to nothing');

  /* Inferred: the false-positive decision and the triage record written at the same second. The accepted risk has no record read at its moment: no edge. */
  const triage = fixtures.ACTIVITY.events.find(one => one.stage === 'triage');
  const recorded = edge(`event:${triage.eventId}`, `decision:${payments.assetId}/f-md5-token`);
  assert.deepEqual([recorded.basis, recorded.rule], ['inferred', graphModel.DECISION_RULE]);
  assert.equal(graph.edges.filter(one => one.target === `decision:${payments.assetId}/f-debug-log`).length, 1, 'only its finding: no record was read for it');
  /* Every edge joins two nodes of the graph and says how it is known; only inferred edges carry a rule. */
  const ids = new Set(graph.nodes.map(one => one.id));
  assert(graph.edges.every(one => ids.has(one.source) && ids.has(one.target)));
  assert(graph.edges.every(one => (one.basis === 'inferred') === (one.rule !== null)));
}

/* Inferred: findings of one rule in different repositories, as a chain. */
{
  const rule = 'uranus.code.sql-injection';
  const twin = { ...fixtures.STANDING.tracked[0], assetId: website.assetId, fullName: website.fullName, scanId: fixtures.SCANS[website.assetId][1].scanId, findingId: 'f-sql-site' };
  const third = { ...twin, assetId: mobile.assetId, fullName: mobile.fullName, findingId: 'f-sql-mobile' };
  const more = graphModel.buildWorkspaceGraph(reads({ standing: readStanding({ ...fixtures.STANDING, tracked: [...fixtures.STANDING.tracked, twin, third] }) }));
  const same = more.edges.filter(one => one.rule === graphModel.SAME_RULE);
  assert.equal(same.length, 2, 'three repositories with the rule: two edges, not three');
  assert(same.every(one => one.relation === 'has the same rule as'));
  assert.ok(more.nodes.find(one => one.id === `finding:${website.assetId}/f-sql-site`).label.length && rule);
}

/* ---- A read that failed adds nothing, takes nothing; what a read left out is said ------------------------------ */
{
  const noActivity = graphModel.buildWorkspaceGraph(reads({ activity: null }));
  assert.equal(kinds(noActivity.nodes).event, 0);
  assert.deepEqual(kinds(noActivity.nodes).finding, 7);
  const noOverview = graphModel.buildWorkspaceGraph(reads({ overview: null }));
  assert.deepEqual([kinds(noOverview.nodes).connection, kinds(noOverview.nodes).repository], [0, 4], 'the assessment still names the repositories it holds');
  assert.deepEqual(graphModel.buildWorkspaceGraph(reads({ overview: null, standing: null, activity: null })).nodes, []);
  const cut = graphModel.buildWorkspaceGraph(reads({ standing: { ...standing, trackedTruncated: true }, activity: { ...activity, truncated: true } }));
  assert.deepEqual(cut.limits, { findingsTruncated: true, assetsTruncated: false, activityTruncated: true, scansRead: 0 });
  /* A repository's scans, read on request, add its older scans, each once. */
  const withScans = graphModel.buildWorkspaceGraph(reads({ scans: new Map([[payments.assetId, scansOf(payments)]]) }));
  assert.equal(kinds(withScans.nodes).scan, 6, 'payments\' older scan joins; its latest is not drawn twice');
  assert.equal(withScans.limits.scansRead, 1);
}

/* ---- Filters ---------------------------------------------------------------------------------------------------- */
{
  const { NO_GRAPH_FILTERS, visibleGraph } = graphModel;
  assert.equal(visibleGraph(graph, NO_GRAPH_FILTERS).nodes.length, graph.nodes.length);
  const critical = visibleGraph(graph, { ...NO_GRAPH_FILTERS, severity: 'critical' });
  assert.deepEqual(critical.nodes.filter(one => one.kind === 'finding').map(one => one.label), ['SQL query built from request input']);
  assert.equal(kinds(critical.nodes).decision, 0, 'a decision goes with the finding it was about');
  assert.equal(kinds(critical.nodes).scan, 1, 'only the scan that found it');
  const failed = visibleGraph(graph, { ...NO_GRAPH_FILTERS, state: 'scan:failed' });
  assert.deepEqual(failed.nodes.filter(one => one.kind === 'scan').map(one => one.assetId).sort(), [website.assetId, mobile.assetId].sort());
  assert.equal(kinds(failed.nodes).finding, 0, 'findings hang from the scans that succeeded, which are hidden');
  assert(failed.nodes.filter(one => one.kind === 'event' && one.id).every(one => failed.edges.some(e => e.source === one.id) || !graph.edges.some(e => e.source === one.id && e.target.startsWith('scan:'))),
    'a scan\'s record goes with its scan');
  const one = visibleGraph(graph, { ...NO_GRAPH_FILTERS, assetId: infra.assetId });
  assert(one.nodes.every(n => n.kind === 'connection' || n.assetId === infra.assetId), 'one repository and its connection');
  assert.equal(kinds(one.nodes).connection, 1);
  const noEvents = visibleGraph(graph, { ...NO_GRAPH_FILTERS, kinds: new Set(graphModel.NODE_KINDS.filter(kind => kind !== 'event')) });
  assert.equal(kinds(noEvents.nodes).event, 0);
  assert(noEvents.edges.every(e => !e.source.startsWith('event:')));
  const open = visibleGraph(graph, { ...NO_GRAPH_FILTERS, state: 'finding:open' });
  assert.equal(kinds(open.nodes).finding, 5);
  /* Search: every word, any case, in a label or its line. */
  assert.deepEqual([...graphModel.searchNodes(graph.nodes, 'sql REQUEST')].map(id => node(id).label), ['SQL query built from request input']);
  assert.equal(graphModel.searchNodes(graph.nodes, '   ').size, 0);
}

/* ---- Focus and paths ---------------------------------------------------------------------------------------------- */
{
  const focus = graphModel.focusOf(graph.nodes, graph.edges, `finding:${payments.assetId}/f-md5-token`);
  const held = [...focus.nodes].map(id => node(id));
  assert.deepEqual(kinds(held), { connection: 1, repository: 1, scan: 1, finding: 1, decision: 1, event: 4 },
    'the finding, its scan, repository, connection and decision; the records of its scan (3) and of its decision (1, inferred)');
  assert(!held.some(one => one.kind === 'finding' && one.label !== 'Weak hash used for a token'), 'not the other findings of its scan');
  assert([...focus.edges].every(id => graph.edges.some(one => one.id === id)));
  const scanFocus = graphModel.focusOf(graph.nodes, graph.edges, `scan:${fixtures.SCANS[payments.assetId][0].scanId}`);
  assert.equal([...scanFocus.nodes].filter(id => id.startsWith('finding:')).length, 6, 'a scan shows every finding it published');
  assert.equal(graphModel.focusOf(graph.nodes, graph.edges, 'nothing').nodes.size, 0);

  const from = `event:${fixtures.ACTIVITY.events.find(one => one.stage === 'triage').eventId}`;
  /* The triage record is about the repository (observed) and records the decision (inferred): to the repository it is one step. */
  assert.deepEqual(graphModel.pathBetween(graph.nodes, graph.edges, from, `repository:${payments.assetId}`).nodeIds.map(id => node(id).kind), ['event', 'repository']);
  const path = graphModel.pathBetween(graph.nodes, graph.edges, from, `finding:${payments.assetId}/f-md5-token`);
  assert.deepEqual(path.nodeIds.map(id => node(id).kind), ['event', 'decision', 'finding']);
  assert.equal(path.edges[0].basis, 'inferred', 'a path says when a step is inferred');
  assert.equal(path.edges[1].reversed, true, 'and when a relation was walked against its direction');
  assert.equal(graphModel.pathBetween(graph.nodes, graph.edges, `repository:${docs.assetId}`, `repository:${docs.assetId}`), null);
  const relations = graphModel.relationsOf(graph.nodes, graph.edges, `finding:${payments.assetId}/f-md5-token`);
  assert.deepEqual(relations.map(one => [one.edge.relation, one.other.kind, one.outward]), [['found', 'scan', false], ['was decided', 'decision', true]]);
}

/* ---- Columns ------------------------------------------------------------------------------------------------------ */
{
  const layout = graphModel.layoutColumns(graph.nodes);
  assert.equal(layout.placed.length, graph.nodes.length, 'everything fits: no column is over MAP_ROWS here');
  assert.deepEqual(layout.hidden, {});
  const xOf = kind => new Set(layout.placed.filter(one => one.node.kind === kind).map(one => one.x));
  assert.deepEqual(graphModel.NODE_KINDS.map(kind => [...xOf(kind)]), [[0], [280], [560], [840], [1120], [1400]], 'one column a kind, in order');
  const findings = layout.placed.filter(one => one.node.kind === 'finding').map(one => one.node.severity);
  assert.equal(findings[0], 'critical', 'most severe first within a repository');
  const many = Array.from({ length: graphModel.MAP_ROWS + 3 }, (_, n) => ({ ...graph.nodes.find(one => one.kind === 'event'), id: `event:${n}` }));
  const capped = graphModel.layoutColumns(many);
  assert.deepEqual([capped.placed.length, capped.hidden.event], [graphModel.MAP_ROWS, 3]);
  assert.deepEqual(graphModel.layoutColumns([]).placed, []);
}

/* ---- Framing: readable from the top left when it does not fit; all of it when asked; centred when it fits ---------- */
{
  const { frameMap, STAGE_INSETS } = graphModel;
  const size = { width: 800, height: 400 };
  /* Where a world point lands on the stage, as the map's transform puts it. */
  const at = (camera, x, y) => [size.width / 2 + camera.panX + x * camera.zoom, size.height / 2 + camera.panY + y * camera.zoom];
  const tall = { minX: 0, minY: 0, maxX: 1632, maxY: 800 };
  const opened = frameMap(size, tall, false);
  assert.equal(opened.zoom, 0.78, 'no smaller than a node can be read');
  assert.deepEqual(at(opened, 0, 0), [STAGE_INSETS.left, STAGE_INSETS.top], 'what does not fit starts at the top left, clear of the tools');
  const whole = frameMap(size, tall, true);
  assert(whole.zoom < opened.zoom && whole.zoom >= 0.35, 'all of it, as small as that takes, no smaller than the least zoom');
  const [right, bottom] = at(whole, tall.maxX, tall.maxY);
  assert(right <= size.width - STAGE_INSETS.right + 1e-9 && bottom <= size.height - STAGE_INSETS.bottom + 1e-9, 'and all of it is in the stage');
  /* A node chosen in the third column stands in the middle across; one at either end of the box takes the box's edge, not empty room. */
  const chosen = frameMap(size, tall, false, 560 + 116);
  assert(Math.abs(at(chosen, 676, 0)[0] - (STAGE_INSETS.left + (size.width - STAGE_INSETS.left - STAGE_INSETS.right) / 2)) < 1e-9);
  assert.deepEqual(at(frameMap(size, tall, false, 116), 0, 0)[0], STAGE_INSETS.left);
  assert(Math.abs(at(frameMap(size, tall, false, 1632 - 116), 1632, 0)[0] - (size.width - STAGE_INSETS.right)) < 1e-9);
  const small = frameMap(size, { minX: 0, minY: 0, maxX: 232, maxY: 44 }, false);
  assert.equal(small.zoom, 1.35, 'a little is not blown up past the fit\'s limit');
  const [cx, cy] = at(small, 116, 22);
  assert(Math.abs(cx - (STAGE_INSETS.left + (size.width - STAGE_INSETS.left - STAGE_INSETS.right) / 2)) < 1e-9, 'and is centred across');
  assert(Math.abs(cy - (STAGE_INSETS.top + (size.height - STAGE_INSETS.top - STAGE_INSETS.bottom) / 2)) < 1e-9, 'and down');
}

console.log('workspace graph tests passed');

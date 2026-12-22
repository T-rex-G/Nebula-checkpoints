'use strict';

/*
 * Neural's Security Assessments (ADR-119): the graph of a workspace's sites, the checks read of them and what those
 * found, built purely from the plane's site records. Every edge is observed, because a field of one record names the
 * other; a site whose control was never proven stands alone; and the same sites make the same graph in any order.
 */
const assert = require('node:assert/strict');
const { ASSESSMENT_COLUMNS, assessmentFocus, assessmentKindLabel, buildAssessmentGraph } = require('../apps/web/src/features/neural/assessment-graph.ts');
const { explainFinding, readSites } = require('../apps/web/src/features/sites/sites-model.ts');
const { layoutColumns, relationsOf, searchNodes } = require('../apps/web/src/features/neural/workspace-graph.ts');

const sites = readSites(require('./fixtures/sites/sites.json'));
assert.ok(sites, 'the fixture reads');
const [proven, pending] = sites;
const D = proven.assetId;
const H = pending.assetId;
const graph = buildAssessmentGraph(sites);
const ids = graph.nodes.map(node => node.id);
const nodeOf = id => graph.nodes.find(node => node.id === id);

/* ---- Nodes: each site, each check in its own order, each check's findings most severe first ---- */
assert.deepEqual(ids, [
  `site:${D}`,
  `check:${D}/tls_certificate`, `finding:${D}/tls_certificate/certificate_end/2026-12-29T00:00:00Z`,
  `check:${D}/dns_email_policy`, `finding:${D}/dns_email_policy/spf_missing`, `finding:${D}/dns_email_policy/dmarc_monitor_only`,
  `check:${D}/security_headers`, `finding:${D}/security_headers/csp_missing`, `finding:${D}/security_headers/framing_unrestricted`,
  `finding:${D}/security_headers/hsts_short`,
  `site:${H}`
]);
assert.equal(new Set(ids).size, ids.length);
for (const finding of proven.findings) {
  const node = nodeOf(`finding:${D}/${finding.findingId}`);
  assert.equal(node.severity, finding.severity, `${finding.rule} keeps its severity`);
  assert.equal(node.label, explainFinding(finding.rule).title);
}
assert.ok(graph.nodes.filter(node => node.kind !== 'finding').every(node => node.severity === null), 'only a finding has a severity');
for (const node of graph.nodes) {
  assert.doesNotMatch(`${node.label} ${node.detail}`, /[0-9a-f]{8}-[0-9a-f]{4}-/, 'no identifier in words');
  assert.equal(node.to, `/workspace/assets/sites?site=${node.assetId}`, 'every node leads to its site');
}

/* ---- Edges: site to check, check to finding, each observed ---- */
assert.equal(graph.edges.length, 9);
assert.ok(graph.edges.every(edge => edge.basis === 'observed' && edge.rule === null && edge.id === `${edge.source}>${edge.target}`));
assert.ok(graph.edges.every(edge => ids.includes(edge.source) && ids.includes(edge.target)), 'every edge joins two nodes drawn');
assert.deepEqual(graph.edges.filter(edge => edge.relation === 'is read by').map(edge => edge.source), [`site:${D}`, `site:${D}`, `site:${D}`]);
assert.equal(graph.edges.filter(edge => edge.relation === 'found').length, 6);

/* ---- A site never proven is joined to nothing; one whose proof expired keeps what was last read, and says so ---- */
assert.equal(nodeOf(`site:${H}`).pending, true);
assert.equal(nodeOf(`site:${H}`).detail, 'Not yet proven: not linked, nothing is read');
assert.ok(!graph.edges.some(edge => edge.source === `site:${H}` || edge.target === `site:${H}`));
const lapsed = buildAssessmentGraph([{ ...proven, state: 'expired' }]);
assert.deepEqual([lapsed.nodes.map(node => node.id), lapsed.edges], [ids.filter(id => id !== `site:${H}`), graph.edges], 'a proof past its days hides no fact read before it');
assert.deepEqual([lapsed.nodes[0].pending, lapsed.nodes[0].detail], [false, 'Domain · Proof expired. Last read: 2 medium, 4 low']);
assert.deepEqual(buildAssessmentGraph([{ ...proven, state: 'removed' }]).nodes.map(node => node.id), [`site:${D}`], 'a removed site, were one ever answered, links nothing');

/* ---- A check that could not be judged in full never reads as one that found nothing ---- */
const partly = buildAssessmentGraph([{ ...proven, findings: [], unjudged: [
  { class: 'tls_certificate', reason: 'certificate_end' }, { class: 'tls_certificate', reason: 'certificate_names' }
] }]).nodes.filter(node => node.kind === 'check');
assert.deepEqual(partly.map(node => [node.detail, node.look.glyph, node.facts.length]), [
  ['example-fixture.com · nothing found in what was read, not judged in full', 'alert', 3],
  ['example-fixture.com · nothing found in what was read', 'check', 1], ['example-fixture.com · nothing found in what was read', 'check', 1]
]);

/* ---- A check whose reading is not current says so and why, as does each finding of it; one tried and never read is drawn, never as clean ---- */
const failed = { observationId: 'o9', state: 'unavailable', admittedAt: '2026-12-21T09:00:00Z', endedAt: '2026-12-21T09:00:05Z' };
const aged = buildAssessmentGraph([{ ...proven, findings: [proven.findings[0]], checks: proven.checks.map((one, at) => (at < 2 ? { ...one, current: false, reason: 'last_read_failed', lastAttempt: failed } : one)) }]);
const agedOf = one => aged.nodes.find(node => node.id === one);
assert.deepEqual([agedOf(`check:${D}/tls_certificate`).old, agedOf(`check:${D}/tls_certificate`).detail], [true, 'example-fixture.com · 1 finding, not current']);
assert.deepEqual(agedOf(`check:${D}/tls_certificate`).facts.map(([label]) => label), ['Site', 'Not current', 'Last try']);
assert.deepEqual([agedOf(`check:${D}/dns_email_policy`).detail, agedOf(`check:${D}/dns_email_policy`).look.glyph], ['example-fixture.com · nothing found in what was read, not current', 'alert']);
assert.deepEqual([agedOf(`check:${D}/security_headers`).old, agedOf(`check:${D}/security_headers`).look.glyph], [false, 'check']);
const oldFinding = agedOf(`finding:${D}/${proven.findings[0].findingId}`);
assert.deepEqual([oldFinding.old, oldFinding.detail.endsWith(' · not current'), oldFinding.facts.at(-1)[0]], [true, true, 'Not current']);
const neverRead = { ...proven, observations: [], findings: [], checks: [{ ...proven.checks[0], current: false, reason: 'never_read', lastAttempt: failed }, { ...proven.checks[1], current: false, reason: 'never_read', lastAttempt: null }] };
assert.deepEqual(buildAssessmentGraph([neverRead]).nodes.map(node => [node.id, node.look.glyph, node.detail]).slice(1),
  [[`check:${D}/tls_certificate`, 'alert', 'example-fixture.com · not read successfully']], 'a check allowed and never tried is not drawn');

/* ---- The same sites, the same graph, whatever the order ---- */
assert.equal(JSON.stringify(buildAssessmentGraph([...sites].reverse())), JSON.stringify(graph));
assert.equal(JSON.stringify(buildAssessmentGraph([{ ...proven, findings: [...proven.findings].reverse() }, pending])), JSON.stringify(graph));

/* ---- A check that found nothing says so; one named only by a finding still stands ---- */
const clean = buildAssessmentGraph([{ ...proven, findings: [] }]);
assert.deepEqual(clean.nodes.filter(node => node.kind === 'check').map(node => node.detail),
  Array.from({ length: 3 }, () => 'example-fixture.com · nothing found in what was read'));
const unobserved = buildAssessmentGraph([{ ...proven, observations: [], checks: [], findings: [proven.findings[0]] }]);
assert.deepEqual(unobserved.nodes.map(node => node.id),
  [`site:${D}`, `check:${D}/tls_certificate`, `finding:${D}/tls_certificate/certificate_end/2026-12-29T00:00:00Z`]);
const doubled = buildAssessmentGraph([{ ...proven, findings: [proven.findings[0], proven.findings[0]] }]);
assert.equal(doubled.nodes.filter(node => node.kind === 'finding').length, 1, 'one finding of a rule and check, once');
assert.deepEqual(buildAssessmentGraph([]), { nodes: [], edges: [] });

/* ---- Focus: what a record is part of ---- */
assert.deepEqual([...assessmentFocus(graph.edges, `finding:${D}/dns_email_policy/spf_missing`)].sort(),
  [`check:${D}/dns_email_policy`, `finding:${D}/dns_email_policy/spf_missing`, `site:${D}`]);
assert.equal(assessmentFocus(graph.edges, `check:${D}/security_headers`).size, 5, 'the check, its site and its three findings');
assert.equal(assessmentFocus(graph.edges, `site:${D}`).size, 10, 'all of the site');
assert.deepEqual([...assessmentFocus(graph.edges, `site:${H}`)], [`site:${H}`]);

/* ---- The shared drawing: columns, search and relations read this experience as they read Code Security's ---- */
const { placed, hidden } = layoutColumns(graph.nodes, ASSESSMENT_COLUMNS);
assert.deepEqual([...new Set(placed.map(one => `${one.node.kind}@${one.x}`))], ['site@0', 'check@280', 'finding@560']);
assert.equal(placed.length, graph.nodes.length);
assert.deepEqual(hidden, {}, 'nothing is left out');
assert.deepEqual([...searchNodes(graph.nodes, 'spf')], [`finding:${D}/dns_email_policy/spf_missing`]);
assert.deepEqual([...searchNodes(graph.nodes, 'shop')], [`site:${H}`]);
assert.equal(relationsOf(graph.nodes, graph.edges, `check:${D}/dns_email_policy`).length, 3, 'its site, and its two findings');
assert.deepEqual([assessmentKindLabel('check'), assessmentKindLabel('check', 2)], ['Check', 'Checks']);
assert.deepEqual([[...ASSESSMENT_COLUMNS.kinds], ASSESSMENT_COLUMNS.hub], [['site', 'check', 'finding'], 'site']);

console.log(`assessment graph tests passed (${graph.nodes.length} nodes, ${graph.edges.length} edges)`);

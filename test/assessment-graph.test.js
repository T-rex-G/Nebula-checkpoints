'use strict';

/*
 * Neural's Security Assessments (ADR-119): the graph of a workspace's sites, the proof and policy each is read under,
 * their checks and what those found, built purely from the plane's site records. A site is joined to its proof by the
 * verification; every other edge is observed, because a field of one record names the other. A check allowed and never
 * read says so; a site whose control was never proven stands alone; and the same sites make the same graph in any order.
 */
const assert = require('node:assert/strict');
const {
  ASSESSMENT_COLUMNS, NO_ASSESSMENT_FILTERS, assessmentFiltersSet, assessmentFocus, assessmentKindLabel, buildAssessmentGraph, visibleAssessment
} = require('../apps/web/src/features/neural/assessment-graph.ts');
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

/* ---- Nodes: each site, its proof and policy, each check in its own order, each check's findings most severe first ---- */
assert.deepEqual(ids, [
  `site:${D}`, `proof:${D}`, `policy:${D}`,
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

/* ---- Edges: site to proof, policy and check, policy to what it allows, check to finding; only the proof's is verified, and none is of a repository ---- */
const counted = Object.fromEntries(['proven_by', 'approved', 'checked', 'allows', 'found'].map(relation => [relation, graph.edges.filter(edge => edge.relation === relation).length]));
assert.deepEqual(counted, { proven_by: 1, approved: 1, checked: 3, allows: 3, found: 6 });
assert.equal(graph.edges.length, 14);
assert.ok(graph.edges.every(edge => edge.rule === null && edge.id === `${edge.source}>${edge.target}` && edge.basis === (edge.relation === 'proven_by' ? 'verified' : 'observed')));
assert.ok(graph.edges.every(edge => ids.includes(edge.source) && ids.includes(edge.target)), 'every edge joins two nodes drawn');
assert.ok(graph.edges.every(edge => /^nv_asset_site/.test(edge.evidence.record) && edge.evidence.key), 'every edge names the record of the site that holds it');
assert.ok(graph.edges.filter(edge => edge.relation === 'found').every(edge => proven.observations.some(seen => seen.observationId === edge.evidence.key)), 'a finding is held by the observation it was found in');
/* What proves a site, under what terms, and what a finding means are on the map, not only in Domains & sites. */
assert.deepEqual(nodeOf(`proof:${D}`).facts, [['Proven', proven.provenAt, 'time'], ['Ends', proven.verifiedUntil, 'time']]);
assert.deepEqual([nodeOf(`proof:${D}`).label, nodeOf(`proof:${D}`).look.tone], ['DNS TXT record', 'good']);
assert.deepEqual(nodeOf(`policy:${D}`).facts.map(([label]) => label), ['Terms', 'Approved', 'Ends']);
const spf = nodeOf(`finding:${D}/dns_email_policy/spf_missing`);
assert.deepEqual(spf.facts.slice(0, 2), [['Why it matters', explainFinding('spf_missing').why], ['What to do', explainFinding('spf_missing').fix]]);

/* ---- A site never proven is joined to nothing; one whose proof expired keeps what was last read, and says so ---- */
assert.equal(nodeOf(`site:${H}`).pending, true);
assert.equal(nodeOf(`site:${H}`).detail, 'Not yet proven: not linked, nothing is read');
assert.ok(!graph.edges.some(edge => edge.source === `site:${H}` || edge.target === `site:${H}`));
const lapsed = buildAssessmentGraph([{ ...proven, state: 'expired' }]);
assert.deepEqual([lapsed.nodes.map(node => node.id), lapsed.edges], [ids.filter(id => id !== `site:${H}`), graph.edges], 'a proof past its days hides no fact read before it');
assert.deepEqual([lapsed.nodes[0].pending, lapsed.nodes[0].detail], [false, 'Domain · Proof expired. Last read: 2 medium, 4 low']);
assert.ok(lapsed.nodes.filter(node => node.check).every(node => node.reading === 'old' && node.facts.some(([label]) => label === 'Not current')), 'every check and finding under it says it is history');
assert.deepEqual([lapsed.nodes[1].look.glyph, lapsed.nodes[1].facts.at(-1)[0]], ['alert', 'Ended']);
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
assert.deepEqual([agedOf(`check:${D}/tls_certificate`).reading, agedOf(`check:${D}/tls_certificate`).detail], ['old', 'example-fixture.com · 1 finding, not current']);
assert.deepEqual(agedOf(`check:${D}/tls_certificate`).facts.map(([label]) => label), ['Site', 'Not current', 'Last try']);
assert.deepEqual([agedOf(`check:${D}/dns_email_policy`).detail, agedOf(`check:${D}/dns_email_policy`).look.glyph], ['example-fixture.com · nothing found in what was read, not current', 'alert']);
assert.deepEqual([agedOf(`check:${D}/security_headers`).reading, agedOf(`check:${D}/security_headers`).look.glyph], ['current', 'check']);
const oldFinding = agedOf(`finding:${D}/${proven.findings[0].findingId}`);
assert.deepEqual([oldFinding.reading, oldFinding.detail.endsWith(' · not current'), oldFinding.facts.at(-1)[0]], ['old', true, 'Not current']);
const neverRead = { ...proven, observations: [], findings: [], checks: [{ ...proven.checks[0], current: false, reason: 'never_read', lastAttempt: failed }, { ...proven.checks[1], current: false, reason: 'never_read', lastAttempt: null }] };
const checksOf = site => buildAssessmentGraph([site]).nodes.filter(node => node.kind === 'check').map(node => [node.check, node.look.glyph, node.detail.replace('example-fixture.com · ', '')]);
assert.deepEqual(checksOf(neverRead), [['tls_certificate', 'alert', 'not read successfully'], ['dns_email_policy', 'ring', 'not read yet'], ['security_headers', 'ring', 'not read yet']],
  'a check allowed and never tried is drawn as that, never as one that found nothing');
const gaps = buildAssessmentGraph([neverRead]);
assert.deepEqual(gaps.edges.filter(edge => edge.target === `check:${D}/dns_email_policy`).map(edge => edge.relation), ['allows'], 'joined to its policy alone: no reading joins it to the site');
assert.equal(checksOf({ ...neverRead, suspended: true })[1][2], 'not read yet, and reads are suspended');
assert.equal(checksOf({ ...neverRead, reads: ['control_proof', 'tls_certificate'] })[1][2], 'not read by this deployment');
assert.deepEqual(checksOf({ ...neverRead, policy: { ...proven.policy, expired: true } }).map(([one]) => one), ['tls_certificate'], 'a policy that ended allows nothing more');
assert.deepEqual(buildAssessmentGraph([{ ...neverRead, policy: null, checks: [] }]).nodes.map(node => node.kind), ['site', 'proof'], 'proven, with no policy: nothing is read, and nothing more is drawn');

/* ---- The same sites, the same graph, whatever the order ---- */
assert.equal(JSON.stringify(buildAssessmentGraph([...sites].reverse())), JSON.stringify(graph));
assert.equal(JSON.stringify(buildAssessmentGraph([{ ...proven, findings: [...proven.findings].reverse() }, pending])), JSON.stringify(graph));

/* ---- A check that found nothing says so; one named only by a finding still stands ---- */
const clean = buildAssessmentGraph([{ ...proven, findings: [] }]);
assert.deepEqual(clean.nodes.filter(node => node.kind === 'check').map(node => node.detail),
  Array.from({ length: 3 }, () => 'example-fixture.com · nothing found in what was read'));
const unobserved = buildAssessmentGraph([{ ...proven, observations: [], checks: [], findings: [proven.findings[0]] }]);
assert.deepEqual(unobserved.nodes.filter(node => node.reading === 'current').map(node => node.id),
  [`check:${D}/tls_certificate`, `finding:${D}/tls_certificate/certificate_end/2026-12-29T00:00:00Z`]);
const doubled = buildAssessmentGraph([{ ...proven, findings: [proven.findings[0], proven.findings[0]] }]);
assert.equal(doubled.nodes.filter(node => node.kind === 'finding').length, 1, 'one finding of a rule and check, once');
assert.deepEqual(buildAssessmentGraph([]), { nodes: [], edges: [] });

/* ---- Focus: what a record is part of ---- */
assert.deepEqual([...assessmentFocus(graph.edges, `finding:${D}/dns_email_policy/spf_missing`)].sort(),
  [`check:${D}/dns_email_policy`, `finding:${D}/dns_email_policy/spf_missing`, `policy:${D}`, `site:${D}`]);
assert.equal(assessmentFocus(graph.edges, `check:${D}/security_headers`).size, 6, 'the check, its site and policy, and its three findings');
assert.equal(assessmentFocus(graph.edges, `site:${D}`).size, 12, 'all of the site');
assert.deepEqual([...assessmentFocus(graph.edges, `site:${H}`)], [`site:${H}`]);

/* ---- Filters: what is asked for, with what it hangs from; nothing asked for, everything ---- */
const kept = change => visibleAssessment(graph, { ...NO_ASSESSMENT_FILTERS, ...change }).nodes.map(node => node.kind).sort();
assert.equal(visibleAssessment(graph, NO_ASSESSMENT_FILTERS), graph);
assert.deepEqual(kept({ severity: 'medium' }), ['check', 'check', 'finding', 'finding', 'policy', 'site']);
assert.deepEqual(kept({ severity: 'high' }), [], 'none found says none, not all');
assert.deepEqual(kept({ check: 'security_headers' }), ['check', 'finding', 'finding', 'finding', 'policy', 'site']);
assert.deepEqual(kept({ reading: 'old' }), []);
assert.deepEqual(visibleAssessment(gaps, { ...NO_ASSESSMENT_FILTERS, reading: 'unread' }).nodes.map(node => node.kind), ['site', 'policy', 'check', 'check']);
assert.deepEqual([assessmentFiltersSet(NO_ASSESSMENT_FILTERS), assessmentFiltersSet({ severity: 'high', check: 'all', reading: 'old' })], [0, 2]);

/* ---- The shared drawing: columns, search and relations read this experience as they read Code Security's ---- */
const { placed, hidden } = layoutColumns(graph.nodes, ASSESSMENT_COLUMNS);
assert.deepEqual([...new Set(placed.map(one => `${one.node.kind}@${one.x}`))], ['site@0', 'proof@280', 'policy@560', 'check@840', 'finding@1120']);
assert.equal(placed.length, graph.nodes.length);
assert.deepEqual(hidden, {}, 'nothing is left out');
assert.deepEqual([...searchNodes(graph.nodes, 'spf')], [`finding:${D}/dns_email_policy/spf_missing`]);
assert.deepEqual([...searchNodes(graph.nodes, 'shop')], [`site:${H}`]);
assert.equal(relationsOf(graph.nodes, graph.edges, `check:${D}/dns_email_policy`).length, 4, 'its site and policy, and its two findings');
assert.deepEqual([assessmentKindLabel('check'), assessmentKindLabel('policy', 2)], ['Check', 'Policies']);
assert.deepEqual([[...ASSESSMENT_COLUMNS.kinds], ASSESSMENT_COLUMNS.hub], [['site', 'proof', 'policy', 'check', 'finding'], 'site']);

console.log(`assessment graph tests passed (${graph.nodes.length} nodes, ${graph.edges.length} edges)`);

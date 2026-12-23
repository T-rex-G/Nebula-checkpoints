'use strict';

/*
 * The workspace Overview's figures (apps/web/src/features/overview/workspace-overview.ts), read from the populated
 * synthetic workspace the browser tests use (test/e2e/workspace-fixtures.js), through the page's own readers:
 *
 *   - where each selected repository stands comes from the per-asset assessment of the findings answer: a result read
 *     in full, read in part, a last scan that failed or stopped, a scan still going, or never scanned; a result kept
 *     from before a newer scan that did not finish is marked stale, never replaced by nothing;
 *   - open findings by repository are counted at its latest result, a repository with none has no counts (not
 *     noughts), and a failed latest scan does not wipe out what an earlier one found;
 *   - coverage is counted out of what it could be: selected of listed, scanned of selected, read in full of scanned,
 *     and the rest by why; the bar's parts are each repository once;
 *   - the next steps take their state from the data, the first still to do is the current one, a step that needs
 *     attention says so without holding back the rest, a page not offered here is a step not offered, and nothing
 *     open is never said of what was not read in full;
 *   - each repository's latest scan, newest first, bounded.
 */
const assert = require('node:assert/strict');
const overview = require('../apps/web/src/features/overview/workspace-overview.ts');
const { readOverview } = require('../apps/web/src/features/assets/assets-model.ts');
const { readStanding } = require('../apps/web/src/features/code-security/standing-model.ts');
const fixtures = require('./e2e/workspace-fixtures.js');

const { repositoryRows, coverageCounts, coverageSplit, coveragePart, nextSteps, recentScans, advisoryCounts, advisorySentence, stepsDone } = overview;

const NOW = new Date('2026-12-20T09:45:00Z');
const assets = readOverview(fixtures.OVERVIEW);
const standing = readStanding(fixtures.STANDING);
assert.ok(assets && standing, 'the fixture is read by the page\'s own readers');
const [payments, website, mobile, infra] = fixtures.REPOSITORIES;

/* ---- Where each repository stands ---------------------------------------------------- */
const rows = repositoryRows(standing, NOW);
assert.deepEqual(rows.map(row => [row.fullName, row.status, coveragePart(row), row.openTotal]), [
  ['octo-owner/payments-api', 'findings', 'complete', 4],
  ['octo-owner/website', 'failed', 'unsuccessful', 1],
  ['octo-owner/infra', 'in_progress', 'running', 0],
  ['octo-owner/mobile-app', 'failed', 'unsuccessful', 0]
], 'most open first, then by name; only the repositories selected now');
assert.deepEqual(rows[0].open, { critical: 1, serious: 2, warning: 1 }, 'accepted and false-positive findings are not open');
const site = rows.find(row => row.assetId === website.assetId);
assert.deepEqual([site.complete, site.result.scanId, site.latest.scanId, site.stale], [false, fixtures.SCANS[website.assetId][1].scanId, fixtures.SCANS[website.assetId][0].scanId, ['newer_scan_unsuccessful']],
  'a scan out of attempts does not replace the partial result before it: that result is kept, and marked stale');
assert.deepEqual(site.open, { critical: 0, serious: 1, warning: 0 }, 'its findings still count');

/* ---- Dependency advisories, from each latest result's own limits ------------------------- */
assert.deepEqual(advisoryCounts(rows), { withResult: 2, checked: 0, incomplete: 1, notChecked: 1 }, 'payments in part, website not at all; no result, not counted');
const limitsOf = limits => ({ result: { coverage: { limits } } });
assert.deepEqual(advisoryCounts([limitsOf([]), limitsOf(['skipped_budget']), limitsOf(['dependency_advisories_incomplete']), limitsOf(['dependency_advisories_not_checked']), { result: null }]),
  { withResult: 4, checked: 2, incomplete: 1, notChecked: 1 }, 'checked in full only when neither limit is named');
assert.match(advisorySentence(advisoryCounts(rows)), /^Dependency advisories, at the latest result of 2 repositories: checked in full for 0, in part for 1, not checked for 1\./);
assert.equal(advisorySentence(advisoryCounts([])), 'Dependency advisories: no repository has a result yet, so none is checked.');
assert.equal(rows.find(row => row.assetId === mobile.assetId).open, null, 'a repository with no result has no counts, not noughts');
assert.equal(rows.find(row => row.assetId === infra.assetId).open, null);
/* A failed latest scan keeps what the scan before it found: the standing still holds it. */
const earlierFound = { ...standing, tracked: [...standing.tracked, { ...standing.tracked[0], assetId: mobile.assetId, fullName: mobile.fullName, findingId: 'f-kept' }] };
const kept = repositoryRows(earlierFound, NOW).find(row => row.assetId === mobile.assetId);
assert.deepEqual([kept.status, kept.openTotal, kept.open.critical], ['failed', 1, 1]);
/* Deselected: no longer a row, and counted as not counted. */
const deselected = { ...standing, assets: standing.assets.map(one => (one.assetId === infra.assetId ? { ...one, selected: false } : one)) };
assert.ok(!repositoryRows(deselected, NOW).some(row => row.assetId === infra.assetId));

/* ---- Coverage, counted ---------------------------------------------------------------------- */
const counted = coverageCounts(assets, standing, NOW);
assert.deepEqual(counted, {
  listed: 5, selected: 4, scanned: 2, complete: 1, partial: 0, unsuccessful: 2, inProgress: 1, neverScanned: 0, stale: 1, notCounted: 0
});
/* Read in full and in part by the latest scan, as the split below counts them: a partial result whose newer scan failed is not also read in part. */
assert.equal(counted.complete + counted.partial + counted.unsuccessful + counted.inProgress + counted.neverScanned, counted.selected, 'each selected repository is counted once');
assert.equal(coverageCounts(assets, deselected, NOW).notCounted, 1);
assert.equal(coverageCounts(null, standing, NOW).listed, null, 'unread connections are not counted as none');
const unverified = { ...assets, connections: assets.connections.map(one => ({ ...one, state: 'stale' })) };
/*
 * A connection fenced to stale keeps its grants and its repositories' presence (assets.rs), and the plane still counts
 * them selected: listed is counted over the same repositories, so selected is never out of a smaller number.
 */
const fenced = coverageCounts(unverified, standing, NOW);
assert.deepEqual([fenced.selected, fenced.listed], [4, 5], 'selected of listed, over the same repositories');
/* Next steps count the same: a selected repository no longer listed is not counted selected. */
const removedSelected = { ...assets, repositories: [...assets.repositories, { ...assets.repositories[0], assetId: 'a-removed', presence: 'removed', selected: true }] };
const everyPage = { integrations: true, assets: true, code: true, findings: true };
assert.equal(nextSteps({ open: everyPage, overview: removedSelected, rows, standing })[1].detail,
  nextSteps({ open: everyPage, overview: assets, rows, standing })[1].detail, 'a removed repository is not counted selected of listed');
const split = coverageSplit(rows);
assert.deepEqual(split, { complete: 1, partial: 0, unsuccessful: 2, running: 1, never: 0 });
assert.equal(Object.values(split).reduce((sum, count) => sum + count, 0), rows.length, 'each repository is in one part');
/* A never-scanned repository is its own part. */
const fresh = { ...standing, assets: [...standing.assets, { ...standing.assets[0], assetId: fixtures.REPOSITORIES[4].assetId, fullName: 'octo-owner/docs', latestScan: null, latestSucceeded: null }] };
assert.equal(coverageSplit(repositoryRows(fresh, NOW)).never, 1);

/* ---- The next steps --------------------------------------------------------------------------- */
const all = { integrations: true, assets: true, code: true, findings: true };
const said = steps => steps.map(step => `${step.id}:${step.state}`);
const populated = nextSteps({ open: all, overview: assets, rows, standing });
assert.deepEqual(said(populated), ['connect:done', 'choose:done', 'scan:attention', 'review:current'],
  'scans that did not finish and one still going need attention, and do not hold back reviewing what is open');
/* Each repository in one caveat, by its latest scan: the partial result whose newer scan failed is said once, as not finished. */
assert.equal(populated[2].detail, '2 of 4 selected repositories scanned; 2 with a last scan that did not finish, 1 scanning.');
assert.match(populated[3].detail, /^5 open findings to decide on; 2 decided\.$/);
assert.deepEqual(populated.map(step => step.to), ['/workspace/management/integrations', '/workspace/assets', '/workspace/security/code', '/workspace/findings']);

const empty = readOverview({ provider: { name: 'github', app: '' }, connections: [], repositories: [] });
const nothing = readStanding({ tracked: [], resolved: [], assetsScanned: 0, trackedTruncated: false, resolvedTruncated: false, assets: [], assetsTruncated: false });
assert.deepEqual(said(nextSteps({ open: all, overview: empty, rows: [], standing: nothing })),
  ['connect:current', 'choose:upcoming', 'scan:upcoming', 'review:upcoming'], 'a new workspace starts by connecting GitHub');
const stale = nextSteps({ open: all, overview: unverified, rows, standing });
assert.equal(stale[0].state, 'attention', 'a connection that is no longer verified needs attention');
const nothingOffered = nextSteps({ open: { integrations: false, assets: false, code: false, findings: false }, overview: null, rows: null, standing: null });
assert.deepEqual(said(nothingOffered), ['connect:unavailable', 'choose:unavailable', 'scan:unavailable', 'review:unavailable']);
assert.ok(nothingOffered.every(step => step.to === null && step.detail === 'Not offered by this deployment.'));
/* Every page open, and the reads still out or failed: not known, never "not connected" or "nothing scanned". */
const unread = nextSteps({ open: all, overview: null, rows: null, standing: null });
assert.deepEqual(said(unread), ['connect:unknown', 'choose:unknown', 'scan:unknown', 'review:unknown']);
assert.deepEqual(unread.map(step => step.detail), [
  'Not known: the connected assets have not been read.', 'Not known: the connected assets have not been read.',
  'Not known: the findings have not been read.', 'Not known: the findings have not been read.'
]);
assert.ok(unread.every(step => step.to === null), 'nothing to do about what is not known');
assert.deepEqual(said(nextSteps({ open: all, overview: assets, rows: null, standing: null })).slice(2), ['scan:unknown', 'review:unknown'],
  'the findings read failed where the assets read did not');
/* The steps' count: what was not read is not counted as not done. */
assert.equal(stepsDone(populated), '2 of 4 done');
assert.equal(stepsDone(nothingOffered), '0 of 0 done');
assert.equal(stepsDone(unread), 'Not known how many are done', 'nothing read is not "0 of 4 done"');
assert.equal(stepsDone(nextSteps({ open: all, overview: assets, rows: null, standing: null })), 'Not known how many are done', 'nor is a failed findings read "2 of 4"');
/* Only failed scans: nothing assessed, and said so. */
const onlyFailed = rows.filter(row => row.assetId === mobile.assetId);
assert.deepEqual([nextSteps({ open: all, overview: assets, rows: onlyFailed, standing })[2].state, nextSteps({ open: all, overview: assets, rows: onlyFailed, standing })[2].detail],
  ['attention', 'The last scan of 1 repository did not finish, so nothing has been assessed.']);
/* Nothing open, but not everything read in full: never said as nothing open at the latest scans. */
const decided = { ...standing, tracked: standing.tracked.map(one => ({ ...one, disposition: { state: 'false_positive', reason: 'x', expiresAt: null, decidedAt: one.firstSeen, lapsed: false } })) };
const partly = nextSteps({ open: all, overview: assets, rows: repositoryRows(decided, NOW), standing: decided })[3];
assert.deepEqual([partly.state, partly.detail], ['attention', 'Nothing open in what was read; not every repository was read in full.']);
const whole = repositoryRows(decided, NOW).filter(row => row.assetId === payments.assetId);
const done = nextSteps({ open: all, overview: assets, rows: whole, standing: decided })[3];
assert.deepEqual([done.state, done.detail], ['done', 'Nothing open at the latest scans; 7 decided.']);
assert.deepEqual([nextSteps({ open: all, overview: assets, rows: whole, standing: decided })[2].state], ['done'], 'one repository read in full is a scan step done');
/* A credential found and not listed: the step is not done without a word about it. */
const aside = whole.map(row => ({ ...row, result: { ...row.result, coverage: { ...row.result.coverage, limits: ['secrets_not_listed'] } } }));
const reviewed = nextSteps({ open: all, overview: assets, rows: aside, standing: decided })[3];
assert.deepEqual([reviewed.state, reviewed.detail], ['attention', 'Nothing open at the latest scans, but values that look like credentials were set aside in 1 repository.']);

/* ---- Domains and sites: their own steps where they are served alone, and figures never called clean ------------- */
const { siteFigures, siteSentence } = overview;
const { readSiteList } = require('../apps/web/src/features/sites/sites-model.ts');
const sites = readSiteList({ checks: 'on', ...require('./fixtures/sites/sites.json') });
const alone = { integrations: false, assets: false, code: false, findings: false, sites: true };
const siteSteps = (list, open = alone) => nextSteps({ open, overview: null, rows: null, standing: null, sites: list });
assert.deepEqual(said(siteSteps(sites)), ['register:done', 'prove:current', 'approve:done'], 'one name proven and checked, one still to prove');
assert.ok(siteSteps(sites).every(step => step.to === '/workspace/assets/sites'));
assert.deepEqual(said(siteSteps({ checks: 'on', sites: [] })), ['register:current', 'prove:upcoming', 'approve:upcoming']);
assert.match(siteSteps({ checks: 'on', sites: [] })[0].detail, /no connection to GitHub/);
assert.deepEqual(said(siteSteps(null)), ['register:unknown', 'prove:unknown', 'approve:unknown'], 'not read is not "none"');
/* Where the deployment reads no site, proving is not something left for the owner to do. */
const off = siteSteps({ ...sites, checks: 'off' });
assert.deepEqual(said(off), ['register:done', 'prove:unavailable', 'approve:unavailable']);
assert.equal(stepsDone(off), '1 of 1 done');
const [proven] = sites.sites;
const lapsed = siteSteps({ checks: 'on', sites: [{ ...proven, state: 'expired' }] });
assert.deepEqual(said(lapsed), ['register:done', 'prove:attention', 'approve:current']);
assert.deepEqual(said(siteSteps({ checks: 'on', sites: [{ ...proven, state: 'removed' }] }))[0], 'register:current', 'a removed name is not one kept');
assert.equal(said(siteSteps({ checks: 'on', sites: [{ ...proven, policy: { ...proven.policy, expired: true } }] }))[2], 'approve:current', 'an approval that ended approves nothing');
/* Beside repositories, sites add one step, after theirs. */
assert.deepEqual(said(nextSteps({ open: { ...all, sites: true }, overview: assets, rows, standing, sites })), [...said(populated), 'register:done']);
/* The figures: only approved checks of proven names whose answer still stands lend a finding, and a missing one is said. */
const figures = siteFigures(sites);
assert.deepEqual([figures.names, figures.proven, figures.approved], [2, 1, proven.policy.classes.length]);
assert.equal(figures.current, proven.checks.filter(one => one.current).length);
const none = { high: 0, medium: 0, low: 0 };
assert.deepEqual(siteFigures({ checks: 'on', sites: [{ ...proven, checks: proven.checks.map(one => ({ ...one, current: false, reason: 'aged' })) }] }).findings, none, 'what no longer stands is not shown as found now');
assert.deepEqual(siteFigures({ checks: 'on', sites: [{ ...proven, state: 'expired' }] }), { names: 1, proven: 0, approved: 0, current: 0, findings: none, stopped: 0 });
/* A name the operator suspended, or this deployment does not read, is no step left for its owner, and the figures say nothing more is read of it. */
for (const change of [{ suspended: true }, { reads: [] }]) {
  for (const state of ['pending', 'expired']) {
    const [, prove] = siteSteps({ checks: 'on', sites: [{ ...proven, state, ...change }] });
    assert.deepEqual([prove.state, prove.to, prove.action], ['unavailable', null, ''], `${state} ${JSON.stringify(change)}`);
  }
  const partly = siteSteps({ checks: 'on', sites: [{ ...proven, ...change, state: 'expired' }, proven] })[1];
  assert.equal(partly.state, 'done', 'the others are counted without it');
  const stopped = siteFigures({ checks: 'on', sites: [{ ...proven, ...change }] });
  assert.equal(stopped.stopped, 1);
  assert.match(siteSentence(stopped, 'on'), /Nothing more is read of 1 name: suspended by the operator, or not read by this deployment\.$/);
}
assert.match(siteSentence({ ...figures, approved: 3, current: 1 }, 'on'), /^2 approved checks have no current answer, which is not a clean result/);
assert.match(siteSentence({ ...figures, approved: 3, current: 3 }, 'on'), /not whether it can be attacked/);
assert.match(siteSentence(figures, 'off'), /not a clean result/);
assert.match(siteSentence({ ...figures, approved: 0, current: 0 }, 'on'), /nothing has been read/);

/* ---- Each repository's latest scan ------------------------------------------------------------ */
const recent = recentScans(rows);
assert.deepEqual(recent.map(one => [one.fullName, one.scan.state]), [
  ['octo-owner/payments-api', 'succeeded'], ['octo-owner/infra', 'running'], ['octo-owner/website', 'failed'], ['octo-owner/mobile-app', 'failed']
]);
assert.ok(recent.every((one, at) => at === 0 || Date.parse(recent[at - 1].scan.requestedAt) >= Date.parse(one.scan.requestedAt)), 'newest first');
assert.equal(recentScans(rows, 2).length, 2, 'bounded');

console.log('workspace overview tests passed');

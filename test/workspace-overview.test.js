'use strict';

/*
 * The workspace Overview's figures (apps/web/src/features/overview/workspace-overview.ts), read from the populated
 * synthetic workspace the browser tests use (test/e2e/workspace-fixtures.js), through the page's own readers:
 *
 *   - where each selected repository stands comes from its latest scan and what that scan read: complete only when
 *     the coverage says so and its numbers agree, incomplete otherwise, failed, stopped, running or never scanned;
 *   - open findings by repository are counted at its latest finished scan, a repository with none has no counts
 *     (not noughts), and a failed latest scan does not wipe out what an earlier one found;
 *   - coverage is counted out of what it could be: selected of listed, scanned of selected, read in full of scanned;
 *   - the next steps take their state from the data, the first still to do is the current one, a step that needs
 *     attention says so without holding back the rest, a page not offered here is a step not offered, and nothing
 *     open is never said of what was not read in full;
 *   - the recent scans are every repository's, newest first, bounded.
 */
const assert = require('node:assert/strict');
const overview = require('../apps/web/src/features/overview/workspace-overview.ts');
const { readOverview, selectedRepositories } = require('../apps/web/src/features/assets/assets-model.ts');
const { readScans, readScanDetail } = require('../apps/web/src/features/code-security/scan-model.ts');
const { readStanding } = require('../apps/web/src/features/code-security/standing-model.ts');
const fixtures = require('./e2e/workspace-fixtures.js');

const { repositoryState, repositoryRows, coverageCounts, nextSteps, latestFrom, recentScans, repositoryStateWord } = overview;

const assets = readOverview(fixtures.OVERVIEW);
const standing = readStanding(fixtures.STANDING);
assert.ok(assets && standing, 'the fixture is read by the page\'s own readers');
const lists = new Map(Object.entries(fixtures.SCANS).map(([assetId, scans]) => [assetId, readScans({ scans })]));
const details = new Map(Object.entries(fixtures.DETAILS).map(([scanId, body]) => [scanId, readScanDetail(body)]));
assert.ok([...lists.values(), ...details.values()].every(Boolean), 'every scan and detail of the fixture is read');
const latest = latestFrom(lists, details);
const selected = selectedRepositories(assets);
const [payments, website, mobile] = fixtures.REPOSITORIES;

/* ---- Where each repository stands ---------------------------------------------------- */
assert.equal(repositoryState(latest.get(payments.assetId)), 'complete');
assert.equal(repositoryState(latest.get(website.assetId)), 'incomplete', 'a scan that read 1,200 of 1,904 eligible files is incomplete');
assert.equal(repositoryState(latest.get(mobile.assetId)), 'failed');
assert.equal(repositoryState(undefined), 'never');
const scanOf = state => ({ ...lists.get(payments.assetId)[0], state });
assert.equal(repositoryState({ scan: scanOf('running'), detail: null }), 'running');
assert.equal(repositoryState({ scan: scanOf('queued'), detail: null }), 'running');
assert.equal(repositoryState({ scan: scanOf('fenced'), detail: null }), 'stopped');
assert.equal(repositoryState({ scan: scanOf('cancelled'), detail: null }), 'stopped');
assert.equal(repositoryState({ scan: scanOf('succeeded'), detail: null }), 'finished', 'a finished scan whose coverage was not read is not called complete');
/* Coverage that says complete while its own numbers say otherwise is not complete. */
const claimed = { ...details.get(fixtures.SCANS[payments.assetId][0].scanId) };
const lying = { ...claimed, coverage: { ...claimed.coverage, read: claimed.coverage.eligible - 1 } };
assert.equal(repositoryState({ scan: claimed.scan, detail: lying }), 'incomplete');
/* A detail read for another scan than the latest is not this scan's coverage. */
assert.equal(repositoryState({ scan: lists.get(payments.assetId)[0], detail: details.get(fixtures.SCANS[payments.assetId][1].scanId) }), 'finished');
assert.ok(overview.REPOSITORY_STATES.every(state => repositoryStateWord(state)), 'every state has its words');
assert.doesNotMatch(overview.REPOSITORY_STATES.map(repositoryStateWord).join(' '), /clean|secure|safe/i);

/* ---- Open findings by repository ------------------------------------------------------- */
const rows = repositoryRows(selected, standing, latest);
assert.deepEqual(rows.map(row => [row.fullName, row.state, row.openTotal]), [
  ['octo-owner/payments-api', 'complete', 3], ['octo-owner/website', 'incomplete', 1], ['octo-owner/mobile-app', 'failed', 0]
], 'most open first');
assert.deepEqual(rows[0].open, { critical: 1, serious: 1, warning: 1 }, 'accepted and false-positive findings are not open');
assert.equal(rows[2].open, null, 'a repository with no finished scan has no counts, not noughts');
/* A failed latest scan keeps what the scan before it found: the standing still holds it. */
const earlierFound = { ...standing, tracked: [...standing.tracked, { ...standing.tracked[0], assetId: mobile.assetId, fullName: mobile.fullName, findingId: 'f-kept' }] };
const kept = repositoryRows(selected, earlierFound, latest).find(row => row.assetId === mobile.assetId);
assert.deepEqual([kept.state, kept.openTotal, kept.open.critical], ['failed', 1, 1]);
assert.deepEqual(repositoryRows(selected, null, new Map()).map(row => [row.state, row.open]), [[ 'never', null ], [ 'never', null ], [ 'never', null ]]);

/* ---- Coverage, counted ---------------------------------------------------------------------- */
assert.deepEqual(coverageCounts(assets, rows), { listed: 5, selected: 3, scanned: 2, complete: 1, incomplete: 1, failed: 1, never: 0 });
const unverified = { ...assets, connections: assets.connections.map(one => ({ ...one, state: 'stale' })) };
assert.equal(coverageCounts(unverified, rows).listed, 0, 'only a verified connection\'s repositories could be selected');

/* ---- The next steps --------------------------------------------------------------------------- */
const all = { integrations: true, assets: true, code: true, findings: true };
const said = steps => steps.map(step => `${step.id}:${step.state}`);
const populated = nextSteps({ open: all, overview: assets, rows, standing });
assert.deepEqual(said(populated), ['connect:done', 'choose:done', 'scan:attention', 'review:current'],
  'an incomplete and a failed scan need attention, and do not hold back reviewing what is open');
assert.match(populated[2].detail, /2 of 3 selected repositories scanned; 1 incomplete, 1 with a failed last scan\./);
assert.match(populated[3].detail, /^4 open findings to decide on; 2 decided\.$/);
assert.deepEqual(populated.map(step => step.to), ['/workspace/management/integrations', '/workspace/assets', '/workspace/security/code', '/workspace/findings']);

const empty = readOverview({ provider: { name: 'github', app: '' }, connections: [], repositories: [] });
assert.deepEqual(said(nextSteps({ open: all, overview: empty, rows: [], standing: readStanding({ tracked: [], resolved: [], assetsScanned: 0, trackedTruncated: false, resolvedTruncated: false }) })),
  ['connect:current', 'choose:upcoming', 'scan:upcoming', 'review:upcoming'], 'a new workspace starts by connecting GitHub');
const stale = nextSteps({ open: all, overview: unverified, rows, standing });
assert.equal(stale[0].state, 'attention', 'a connection that is no longer verified needs attention');
const nothingOffered = nextSteps({ open: { integrations: false, assets: false, code: false, findings: false }, overview: null, rows: null, standing: null });
assert.deepEqual(said(nothingOffered), ['connect:unavailable', 'choose:unavailable', 'scan:unavailable', 'review:unavailable']);
assert.ok(nothingOffered.every(step => step.to === null && step.detail === 'Not offered by this deployment.'));
/* Nothing open, but not everything read in full: never said as nothing open at the latest scans. */
const decided = { ...standing, tracked: standing.tracked.map(one => ({ ...one, disposition: { state: 'false_positive', reason: 'x', expiresAt: null, decidedAt: one.firstSeen, lapsed: false } })) };
const partly = nextSteps({ open: all, overview: assets, rows: repositoryRows(selected, decided, latest), standing: decided })[3];
assert.deepEqual([partly.state, partly.detail], ['attention', 'Nothing open in what was read; not every repository was read in full.']);
const whole = repositoryRows([payments].map(one => selected.find(s => s.assetId === one.assetId)), decided, latest);
const done = nextSteps({ open: all, overview: assets, rows: whole, standing: decided })[3];
assert.deepEqual([done.state, done.detail], ['done', 'Nothing open at the latest scans; 6 decided.']);

/* ---- Recent scans --------------------------------------------------------------------------- */
const recent = recentScans([...lists.values()]);
assert.deepEqual(recent.map(scan => scan.fullName), ['octo-owner/payments-api', 'octo-owner/website', 'octo-owner/mobile-app', 'octo-owner/payments-api']);
assert.ok(recent.every((scan, at) => at === 0 || Date.parse(recent[at - 1].requestedAt) >= Date.parse(scan.requestedAt)), 'newest first');
assert.equal(recentScans([...lists.values()], 2).length, 2, 'bounded');

console.log('workspace overview tests passed');

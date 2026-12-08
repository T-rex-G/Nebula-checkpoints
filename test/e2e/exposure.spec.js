'use strict';

const { test, expect } = require('@playwright/test');
const ui = require('./semantic');
const { mockTask20Api, openRepository } = require('./task20-fixtures');

test.use({ serviceWorkers: 'block' });

/*
 * The exposure screen, and the one thing it must never do.
 *
 * A findings list that is empty reads as "nothing here, so nothing is wrong".
 * That reading is correct only when the scan read the whole tree, and a scan
 * stops short for perfectly ordinary reasons -- a ceiling, a truncated
 * listing, a file it could not decode. So the screen leads with what was
 * proven and with how much was actually read, and an empty list under partial
 * coverage says so in words rather than leaving the reader to infer it.
 *
 * These cases are built around that. Everything else here -- the credential
 * never reaching the DOM, the keyboard path, both themes, 320px -- protects it
 * from being true only on a developer's screen.
 */

const SECRET = `gh${'p'}_${'E'.repeat(36)}`;

function scan(overrides = {}) {
  return {
    scanId: '90000000-0000-4000-8000-000000000001',
    scope: { provider: 'github', authority: 'github.com', owner: 'acme', repo: 'demo' },
    requestedBy: 'alice',
    refName: 'refs/heads/main',
    commitSha: 'c'.repeat(40),
    rulesVersion: 1,
    engineVersion: 1,
    fingerprintKeyVersion: 1,
    configVersion: 1,
    state: 'complete',
    coverage: 'complete',
    skippedReason: null,
    filesScanned: 120,
    bytesScanned: 4096,
    parentScanId: null,
    createdAt: new Date().toISOString(),
    startedAt: new Date().toISOString(),
    finishedAt: new Date().toISOString(),
    retainUntil: new Date(Date.now() + 86400000).toISOString(),
    ...overrides
  };
}

function finding(overrides = {}) {
  return {
    fingerprint: 'f'.repeat(64),
    fingerprintKeyVersion: 1,
    rulesVersion: 1,
    engineVersion: 1,
    rule: 'github-token',
    path: 'app/config.js',
    placeholder: '<github-token #1>',
    occurrences: [{ line: 4, column: 11 }],
    occurrenceCount: 1,
    truncated: false,
    scope: { provider: 'github', authority: 'github.com', owner: 'acme', repo: 'demo' },
    commit: 'c'.repeat(40),
    disposition: 'open',
    narration: {
      narrationVersion: 1,
      severity: 'critical',
      what: '<github-token #1> is a credential this scan recognised.',
      consequence: 'A GitHub access token is in the repository. Anyone who has it can act as the account that issued it.',
      action: 'Revoke the token in GitHub developer settings now.',
      where: 'In app/config.js, at line 4.'
    },
    ...overrides
  };
}

/*
 * An anonymous key, which is the finding the probe exists for. Its narration
 * is the one in the table that does not say "this is a leak", because it is
 * not one: the key is published on purpose and the question is what it can
 * reach.
 */
function anonKeyFinding(overrides = {}) {
  return finding({
    fingerprint: 'b'.repeat(64),
    rule: 'supabase-anon-key',
    path: 'src/supabase.js',
    placeholder: '<supabase-anon-key #1>',
    narration: {
      narrationVersion: 1,
      severity: 'warning',
      what: '<supabase-anon-key #1> is a credential this scan recognised.',
      consequence: 'A Supabase anonymous key is in the repository. That is normal -- it is meant to be public and it is in the browser bundle of every app that uses one. What it can actually read is decided by the row-level security policies on the project, and those are not visible from here.',
      action: 'Do not rotate it; that fixes nothing and breaks the app. Check what the anonymous role can read instead, which is what the readability check below asks the project directly.',
      where: 'In src/supabase.js, at line 4.'
    },
    ...overrides
  });
}

async function mockExposure(page, {
  findings = [], scanState = null, acceptStatus = 201, probe = null, probeStatus = 201,
  verifications = {}, probes = {}, history = [], reports = {}, clearStatus = 201, verifyStatus = 201,
  /* The refusals the server sends: governanceAccess('administrator') guards both checks. */
  probeRefusal = { error: 'No project reference was found beside that key', code: 'EXPOSURE_PROBE_NO_PROJECT' }
} = {}) {
  const state = { requests: [], verifyBodies: [], scanBodies: [], acceptCalls: [], probeBodies: [],
    currentScan: scanState || scan({ state: 'queued', coverage: 'unknown', finishedAt: null }),
    currentFindings: findings, scanError: null, statusError: false,
    history, reports, historyQueries: [], reportCalls: [], clearBodies: [] };
  await mockTask20Api(page);
  await page.route('**/api/repo/acme/demo/exposure/**', async route => {
    const request = route.request();
    const url = new URL(request.url());
    state.requests.push(`${request.method()} ${url.pathname}`);
    if (url.pathname.endsWith('/exposure/findings')) {
      return route.fulfill({ json: { findings: state.currentFindings, verifications, probes } });
    }
    if (url.pathname.endsWith('/exposure/scans') && request.method() === 'GET') {
      state.historyQueries.push(Object.fromEntries(url.searchParams));
      const limit = Number(url.searchParams.get('limit') || 20);
      const beforeId = url.searchParams.get('beforeId');
      const from = beforeId ? state.history.findIndex(item => item.scanId === beforeId) + 1 : 0;
      return route.fulfill({ json: { scans: state.history.slice(from, from + limit) } });
    }
    if (/\/exposure\/scans\/[^/]+\/observations$/.test(url.pathname)) {
      const scanId = url.pathname.split('/').slice(-2)[0];
      state.reportCalls.push(scanId);
      return route.fulfill({ json: { observations: state.reports[scanId] || [] } });
    }
    if (url.pathname.endsWith('/exposure/clear') && request.method() === 'POST') {
      state.clearBodies.push(request.postDataJSON());
      if (clearStatus !== 201) {
        return route.fulfill({ status: clearStatus, json: { error: 'A scan is in progress', code: 'EXPOSURE_SCAN_ACTIVE' } });
      }
      state.history = [];
      state.currentFindings = [];
      return route.fulfill({ status: 201, json: { cleared: { scans: 2, findings: 1 } } });
    }
    if (url.pathname.endsWith('/exposure/scans') && request.method() === 'POST') {
      state.scanBodies.push(request.postDataJSON());
      if (state.scanError) return route.fulfill({ status: 502, json: { code: state.scanError, error: 'Private upstream detail' } });
      return route.fulfill({ status: 201, json: { scan: state.currentScan, created: true } });
    }
    if (/\/exposure\/scans\/[^/]+$/.test(url.pathname) && request.method() === 'GET') {
      if (state.statusError) return route.fulfill({ status: 502, json: { error: 'Status unavailable' } });
      return route.fulfill({ json: { scan: state.currentScan } });
    }
    if (url.pathname.endsWith('/cancel')) {
      return route.fulfill({ status: 201, json: { scan: scan({ state: 'canceled', coverage: 'partial', skippedReason: 'canceled' }) } });
    }
    if (url.pathname.endsWith('/probe-readability') && request.method() === 'POST') {
      state.probeBodies.push(request.postDataJSON());
      if (probeStatus !== 201) {
        return route.fulfill({ status: probeStatus, json: probeRefusal });
      }
      return route.fulfill({
        status: 201,
        json: {
          probe: {
            probeId: 'p-1', fingerprint: 'b'.repeat(64),
            state: 'readable', reason: 'rows-visible',
            projectRef: 'q'.repeat(20), relation: 'profiles', projection: ['id', 'email'],
            testedRole: 'anon', rowCount: 1,
            observedAt: new Date().toISOString(),
            freshnessDeadline: new Date(Date.now() + 3600000).toISOString(),
            ...(probe || {})
          },
          narration: (probe && probe.narration)
            || 'The anonymous role read a row from that table, so anyone with the published key can read it too.'
        }
      });
    }
    if (url.pathname.endsWith('/accept-risk') && request.method() === 'POST') {
      state.acceptCalls.push(url.pathname);
      if (acceptStatus !== 201) {
        return route.fulfill({
          status: acceptStatus,
          json: { error: 'The administrator governance role is required', code: 'GOVERNANCE_ROLE_REQUIRED' }
        });
      }
      return route.fulfill({
        status: 201,
        json: {
          finding: finding({
            disposition: 'accepted-risk',
            dispositionBy: 'alice',
            dispositionAt: new Date().toISOString(),
            dispositionNarration: 'Somebody reviewed this finding and accepted the risk. It is recorded against their name and the credential is still in the repository.'
          })
        }
      });
    }
    if (url.pathname.endsWith('/verify') && request.method() === 'POST') {
      state.verifyBodies.push(request.postDataJSON());
      if (verifyStatus !== 201) {
        return route.fulfill({
          status: verifyStatus,
          json: { error: 'The administrator governance role is required', code: 'GOVERNANCE_ROLE_REQUIRED' }
        });
      }
      return route.fulfill({
        status: 201,
        json: {
          verification: {
            verificationId: 'v-1', fingerprint: 'f'.repeat(64), state: 'verified',
            reason: 'identity-confirmed', adapter: 'github-user-token',
            observedAt: new Date().toISOString(),
            freshnessDeadline: new Date(Date.now() + 86400000).toISOString()
          },
          finding: null,
          narration: 'The provider identified the account this credential belongs to, which means it is live.'
        }
      });
    }
    return route.fulfill({ status: 404, json: { error: 'Not found' } });
  });
  return state;
}

/*
 * Both navigations, because they are different on purpose. A phone has no tab
 * strip -- it reaches destinations through the More sheet -- so a destination
 * that exists only as a tab is a destination a phone cannot reach at all.
 * This helper takes whichever path the viewport actually offers, which means
 * these cases fail if either one is missing.
 */
async function openExposure(page) {
  await openRepository(page);
  const tab = page.locator('.tab[data-tab="exposure"]');
  if (await tab.isVisible().catch(() => false)) {
    await tab.click();
  } else {
    await page.locator('#bottomNav button[data-nav="more"]').click();
    await page.locator('.sheet-item[data-act="exposure"]').click();
  }
  await page.locator('#tab-exposure.active').waitFor();
}

/*
 * Findings are disclosures: a summary row a reader scans down, opened to read
 * the explanation and act. Tests that act on a finding open them the way a
 * person would, with the one control that opens them all.
 */
async function expandFindings(page) {
  const toggle = page.locator('#exposureExpandAllBtn');
  await toggle.waitFor();
  if ((await toggle.getAttribute('aria-expanded')) !== 'true') await toggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
}

test('the screen is reachable on a phone as well as a desktop', async ({ page }) => {
  /*
   * Named explicitly because it is the failure this spec caught: the screen
   * existed as a tab, the tab strip is hidden at phone width, and the whole
   * destination was unreachable on the device this product is most used on.
   */
  await mockExposure(page, { findings: [finding()] });
  await openRepository(page);

  const tabVisible = await page.locator('.tab[data-tab="exposure"]').isVisible().catch(() => false);
  const sheetEntry = page.locator('.sheet-item[data-act="exposure"]');
  await expect(sheetEntry).toHaveCount(1, { timeout: 5000 });
  if (!tabVisible) {
    await page.locator('#bottomNav button[data-nav="more"]').click();
    await expect(sheetEntry).toBeVisible();
  }
});

test('the screen leads with what was proven, not with a list', async ({ page }) => {
  await mockExposure(page, { findings: [finding()] });
  await openExposure(page);

  const proof = page.locator('#exposureProofLine');
  await expect(proof).toBeVisible();
  /* The item, not the list: an empty `ul` has no height and is correctly
     reported hidden, which would make this assertion about layout rather
     than about the screen saying anything. */
  await expect(page.locator('.exposure-item').first()).toBeVisible();

  /* The proof sits above the list in the document, which is the order a
     screen reader and a keyboard both take it in. */
  const order = await page.evaluate(() => {
    const proofEl = document.querySelector('#exposureProofLine');
    const listEl = document.querySelector('#exposureList');
    return proofEl.compareDocumentPosition(listEl) & Node.DOCUMENT_POSITION_FOLLOWING ? 'proof-first' : 'list-first';
  });
  expect(order).toBe('proof-first');
});

test('an empty list under partial coverage is not an all-clear', async ({ page }) => {
  await mockExposure(page, {
    findings: [],
    scanState: scan({ state: 'partial', coverage: 'partial', skippedReason: 'file-count-limit' })
  });
  await openExposure(page);

  /*
   * The scan comes back partial, the way the server reports one that hit a
   * ceiling. Driven through the request rather than by reaching into the
   * page, so what is tested is the screen's reading of a server answer.
   */
  await page.getByRole('button', { name: /Scan this branch/i }).click();
  await expect(page.locator('#exposureCoverage')).toHaveAttribute('data-coverage', 'partial');

  const empty = page.locator('#exposureEmpty');
  await expect(empty).toBeVisible();
  /*
   * The sentence, not merely the absence of a green tick. A reader who sees
   * "no credentials were found" and nothing else will conclude the repository
   * is clean, and a partial scan does not support that.
   */
  await expect(empty).not.toHaveText(/^No credentials were found in the tree this scan read\.$/);
});

test('a scan in progress never shows a settled state', async ({ page }) => {
  const state = await mockExposure(page, { findings: [] });
  await openExposure(page);
  await page.getByRole('button', { name: /Scan this branch/i }).click();

  /*
   * The request body is a parsed object carrying the branch. `api` serialises
   * for the caller, so a call site that stringifies as well sends a JSON
   * string -- which the server parses to a string, reads no `ref` from, and
   * silently scans the default branch instead of the one on screen.
   */
  await expect.poll(() => state.scanBodies.length).toBe(1);
  expect(typeof state.scanBodies[0]).toBe('object');
  expect(state.scanBodies[0]).toHaveProperty('ref');

  await expect(page.locator('#exposureState')).toHaveAttribute('data-state', /queued|running/);
  await expect(page.locator('#exposureProofLine')).toContainText(/Nothing is proven until it finishes/i);
  /* And the cancel control appears, because a scan in progress is the only
     time there is something to cancel. */
  await expect(page.getByRole('button', { name: /Cancel scan/i })).toBeVisible();
});

test('a requested scan progresses to completion and loads its findings', async ({ page }) => {
  const state = await mockExposure(page);
  await openExposure(page);
  await page.locator('#exposureScanBtn').click();
  await expect(page.locator('#exposureState')).toHaveText('Queued');
  state.currentScan = scan({ state: 'running', coverage: 'unknown', filesScanned: 10 });
  await expect(page.locator('#exposureState')).toHaveText('Running');
  state.currentScan = scan();
  state.currentFindings = [finding()];
  await expect(page.locator('#exposureState')).toHaveText('Complete');
  await expect(page.locator('.exposure-item')).toHaveCount(1);
  await expect(page.locator('#exposureFiles')).toHaveText('120');
  await expect(page.locator('#exposureScanBtn')).toBeEnabled();
  await expect(page.locator('#exposureCancelBtn')).toBeHidden();
  expect(state.scanBodies).toHaveLength(1);
});

test('history is included unless the reader turns it off, and the choice is remembered here', async ({ page }) => {
  const state = await mockExposure(page);
  await openExposure(page);
  const depth = page.locator('#exposureHistoryToggle');
  await expect(depth).toBeChecked();
  await page.locator('#exposureScanBtn').click();
  await expect(page.locator('#exposureState')).toHaveText('Queued');
  expect(state.scanBodies[0].history).toBe(true);

  /* A history scan says how many commits it read, and since when. */
  state.currentScan = scan({
    scanMode: 'history', commitsTotal: 42, commitsScanned: 42, commitsSkipped: 0,
    filesTotal: 120, filesScanned: 120, filesSkippedBinary: 0, filesSkippedOther: 0,
    archivesScanned: 2, archiveMembersScanned: 17, historyBaseCommit: 'b'.repeat(40)
  });
  await expect(page.locator('#exposureState')).toHaveText('Complete');
  await expect(page.locator('#exposureCommitsFact')).toBeVisible();
  await expect(page.locator('#exposureCommits')).toHaveText('42');
  await expect(page.locator('#exposureBreakdown')).toContainText('Read 42 of 42 commits since the last full history scan (bbbbbbb).');
  await expect(page.locator('#exposureBreakdown')).toContainText('Opened 2 archives and read 17 files inside.');
  await expect(page.locator('#exposureProofLine')).toContainText('every commit before it');

  /* Off is off, and stays off in this browser. */
  await depth.uncheck();
  await page.reload();
  await openExposure(page);
  await expect(page.locator('#exposureHistoryToggle')).not.toBeChecked();
  await page.locator('#exposureScanBtn').click();
  await expect.poll(() => state.scanBodies.length).toBe(2);
  expect(state.scanBodies[1].history).toBe(false);
});

test('a finding says when it is only in history, inside an archive, or encoded', async ({ page }) => {
  const history = finding({
    fingerprint: 'a'.repeat(64), path: 'config/old.env', displayPath: 'config/old.env',
    inTree: false, introducedCommit: 'a1b2c3d'.padEnd(40, '0'), introducedAt: '2026-09-01T00:00:00.000Z'
  });
  const archived = finding({ fingerprint: 'b'.repeat(64), path: 'dist/app.zip!/config/.env', displayPath: 'dist/app.zip!/config/.env' });
  const encoded = finding({ fingerprint: 'c'.repeat(64), path: 'k8s/secret.yaml', displayPath: 'k8s/secret.yaml', decodedFrom: 'base64' });
  const plain = finding({ fingerprint: 'd'.repeat(64), path: 'app/plain.js', displayPath: 'app/plain.js', inTree: true });
  await mockExposure(page, { findings: [history, archived, encoded, plain] });
  await openExposure(page);
  const tagsOf = fingerprint => page.locator(`.exposure-disclosure[data-fingerprint="${fingerprint.repeat(64)}"] .exposure-tag`);
  await expect(tagsOf('a')).toHaveText(['Only in history · a1b2c3d']);
  await expect(tagsOf('b')).toHaveText(['In an archive']);
  await expect(tagsOf('c')).toHaveText(['Base64-encoded']);
  await expect(tagsOf('d')).toHaveCount(0);
  await expect(page.locator('.exposure-disclosure[data-fingerprint="' + 'd'.repeat(64) + '"] .exposure-item-tags')).toBeHidden();
});

test('findings narrow by severity, status, place and words, and export without the credential', async ({ page }) => {
  const history = finding({
    fingerprint: 'a'.repeat(64), path: 'config/old.env', displayPath: 'config/old.env', inTree: false,
    introducedCommit: 'a1b2c3d'.padEnd(40, '0'), narration: { ...finding().narration, severity: 'warning' }
  });
  const archived = finding({ fingerprint: 'b'.repeat(64), path: 'dist/app.zip!/config/.env', displayPath: 'dist/app.zip!/config/.env' });
  const accepted = finding({ fingerprint: 'c'.repeat(64), rule: 'stripe-live-key', path: 'billing/keys.js', displayPath: 'billing/keys.js', disposition: 'accepted-risk', dispositionBy: 'alice' });
  const plain = finding({ fingerprint: 'd'.repeat(64), path: `app/${SECRET}.js`, displayPath: 'app/[withheld].js', inTree: true });
  await mockExposure(page, { findings: [history, archived, accepted, plain] });
  await openExposure(page);
  const items = page.locator('#exposureList > .exposure-item');
  await expect(items).toHaveCount(4);
  const tools = page.locator('#exposureTools');
  await expect(tools).toBeVisible();

  await tools.getByRole('group', { name: 'Show by severity' }).getByRole('button', { name: /^Warning/ }).click();
  await expect(items).toHaveCount(1);
  await expect(page.locator('#exposureShown')).toHaveText('1 of 4 shown');
  await tools.getByRole('group', { name: 'Show by severity' }).getByRole('button', { name: /^All/ }).click();

  await page.locator('#exposureWhereFilter').selectOption('archive');
  await expect(items).toHaveCount(1);
  await expect(items.first()).toContainText('dist/app.zip!/config/.env');
  await page.locator('#exposureWhereFilter').selectOption('all');

  await page.locator('#exposureStatusFilter').selectOption('accepted-risk');
  await expect(items).toHaveCount(1);
  await expect(items.first()).toContainText('Stripe live key');
  await page.locator('#exposureResetFilters').click();
  await expect(items).toHaveCount(4);

  const search = page.getByRole('searchbox', { name: 'Search findings' });
  await search.fill('stripe');
  await expect(items).toHaveCount(1);
  await search.fill('nothing-like-this');
  await expect(page.locator('#exposureEmpty')).toHaveText('No findings match these filters.');
  await page.locator('#exposureResetFilters').click();
  await expect(items).toHaveCount(4);
  await expect(search).toHaveValue('');

  /* Export carries the displayable path and the status, never the credential or the raw path. */
  await tools.getByRole('button', { name: 'Export', exact: true }).click();
  /* A credential scan has no bill of materials and no brief: the menu offers the two files it has. */
  await expect(page.getByRole('menuitem')).toHaveText([/^SARIF 2\.1\.0/, /^CSV/]);
  const csvDownload = page.waitForEvent('download');
  await page.getByRole('menuitem', { name: 'Export CSV' }).click();
  const csv = require('fs').readFileSync(await (await csvDownload).path(), 'utf8');
  expect(csv.split('\r\n')[0]).toBe('Severity,Credential,Rule,Location,Line,Status,Where,Introduced in,Provider says,Fingerprint');
  expect(csv).toContain('app/[withheld].js');
  expect(csv).toContain('accepted-risk');
  expect(csv).toContain('history only');
  expect(csv).not.toContain(SECRET);
  await tools.getByRole('button', { name: 'Export', exact: true }).click();
  const sarifDownload = page.waitForEvent('download');
  await page.getByRole('menuitem', { name: 'Export SARIF' }).click();
  const sarifText = require('fs').readFileSync(await (await sarifDownload).path(), 'utf8');
  const sarif = JSON.parse(sarifText);
  expect(sarif.runs[0].results).toHaveLength(4);
  expect(sarif.runs[0].results.find(result => result.ruleId === 'stripe-live-key').suppressions[0].justification).toBe('Risk accepted by alice');
  expect(sarifText).not.toContain(SECRET);
});

test('failed scan startup explains a next step without provider details', async ({ page }) => {
  const state = await mockExposure(page);
  state.scanError = 'EXPOSURE_READ_FAILED';
  await openExposure(page);
  await page.locator('#exposureScanBtn').click();
  await expect(page.locator('#exposureProofLine')).toContainText('Try again shortly');
  await expect(page.locator('#exposureProofLine')).not.toContainText('Private upstream detail');
  await expect(page.locator('#exposureState')).toHaveText('Not started');
  await expect(page.locator('#exposureScanBtn')).toBeEnabled();
});

test('a failed status read can be retried without requesting another scan', async ({ page }) => {
  const state = await mockExposure(page);
  state.statusError = true;
  await openExposure(page);
  await page.locator('#exposureScanBtn').click();
  await expect(page.locator('#exposureRefreshBtn')).toBeVisible();
  state.statusError = false;
  state.currentScan = scan();
  await page.locator('#exposureRefreshBtn').click();
  await expect(page.locator('#exposureState')).toHaveText('Complete');
  await expect(page.locator('#exposureRefreshBtn')).toBeHidden();
  expect(state.scanBodies).toHaveLength(1);
});

test('a late status response cannot restore a cleared repository scan', async ({ page }) => {
  await mockExposure(page);
  let release;
  const delayed = new Promise(resolve => { release = resolve; });
  await page.route('**/exposure/scans/90000000-0000-4000-8000-000000000001', async route => {
    await delayed;
    await route.fulfill({ json: { scan: scan() } });
  });
  await openExposure(page);
  await page.locator('#exposureScanBtn').click();
  await page.waitForRequest(request => request.method() === 'GET' && /\/exposure\/scans\//.test(request.url()));
  /* The reader clears this browser's data while the scan's status is still on its way. */
  await (await ui.action(page, 'Settings')).click();
  await ui.button(await ui.settingsSection(page, 'Data'), 'Clear offline data').click();
  await expect(page.locator('.toast').last()).toContainText('Offline caches and queued commits cleared');
  await page.keyboard.press('Escape');
  const response = page.waitForResponse(url => /\/exposure\/scans\//.test(url.url()));
  release();
  await response;
  await expect(page.locator('#exposureState')).toHaveText('Not started');
  await expect(page.locator('.exposure-item')).toHaveCount(0);
});

test('checking whether a credential is live takes two deliberate presses', async ({ page }) => {
  /*
   * The property this whole route exists to protect. One press must not send
   * somebody's leaked credential to a third party, however clear the label is,
   * and the second press is the one that does.
   */
  const state = await mockExposure(page, { findings: [finding()] });
  await openExposure(page);
  await expandFindings(page);

  const verify = page.locator('.exposure-verify').first();
  await expect(verify).toHaveText(/Check whether it still works/i);

  await verify.click();
  expect(state.verifyBodies).toHaveLength(0);
  /* The armed control says what the next press does, rather than asking
     whether the reader is sure. */
  await expect(verify).toHaveText(/Send this credential to the provider/i);
  await expect(page.locator('.exposure-item-warning')).toContainText(/issuing service/i);
  await expect(page.locator('.exposure-item-warning')).toContainText(/own this credential or have explicit permission/i);

  await verify.click();
  await expect(page.locator('.exposure-item-liveness')).toBeVisible();
  expect(state.verifyBodies).toHaveLength(1);
  /* And the confirmation the server demands actually travels. */
  expect(state.verifyBodies[0]).toEqual({ confirm: 'use-this-credential', authorized: true });
});

test('a live credential is reported without becoming the finding status', async ({ page }) => {
  await mockExposure(page, { findings: [finding()] });
  await openExposure(page);
  await expandFindings(page);

  await page.locator('.exposure-verify').first().click();
  await page.locator('.exposure-verify').first().click();

  const liveness = page.locator('.exposure-item-liveness');
  await expect(liveness).toHaveAttribute('data-state', 'verified');
  await expect(liveness).toContainText(/live/i);
  /*
   * The disposition is what this repository decided; the verification is what
   * the provider reported. A live credential leaves the finding open, and the
   * two lines stay separate so a reader is never asked to infer one from the
   * other.
   */
  await expect(page.locator('.exposure-item-disposition')).toContainText(/open/i);
});

test('arming one finding does not arm another', async ({ page }) => {
  const second = finding({
    fingerprint: 'a'.repeat(64), path: 'lib/other.js',
    placeholder: '<github-token #2>',
    narration: { ...finding().narration, what: '<github-token #2> is a credential this scan recognised.' }
  });
  const state = await mockExposure(page, { findings: [finding(), second] });
  await openExposure(page);
  await expandFindings(page);

  const buttons = page.locator('.exposure-verify');
  await expect(buttons).toHaveCount(2);
  await buttons.nth(0).click();
  await expect(buttons.nth(0)).toHaveText(/Send this credential/i);
  await expect(buttons.nth(1)).toHaveText(/Check whether it still works/i);

  /* Arming the second disarms the first, so a press cannot land on a finding
     the reader stopped looking at. */
  await buttons.nth(1).click();
  await expect(buttons.nth(0)).toHaveText(/Check whether it still works/i);
  expect(state.verifyBodies).toHaveLength(0);
});

test('accepting an intended exposure takes two presses and says whose name is on it', async ({ page }) => {
  /*
   * The other half of triage. Without this a reader looking at a screen of
   * findings they know are intended -- a fixture's sample key, a credential
   * revoked before anyone looked -- has one move left, which is to stop
   * reading the screen.
   *
   * It must not read as a dismissal. The finding stays, the sentence under it
   * says the credential is still in the repository, and the name is visible.
   */
  const state = await mockExposure(page, { findings: [finding()] });
  await openExposure(page);
  await expandFindings(page);

  const accept = page.locator('.exposure-accept').first();
  await expect(accept).toHaveText(/This one is intended/i);

  await accept.click();
  expect(state.acceptCalls).toHaveLength(0);
  await expect(accept).toHaveText(/Record me as accepting this exposure/i);
  /* The question names the cost rather than asking whether the reader is
     sure, and it says the decision does not undo itself. */
  await expect(page.locator('.exposure-item-warning')).toContainText(/stays in the repository/i);
  await expect(page.locator('.exposure-item-warning')).toContainText(/nothing here undoes the decision/i);

  await accept.click();

  const item = page.locator('.exposure-item').first();
  await expect(item).toHaveAttribute('data-disposition', 'accepted-risk');
  expect(state.acceptCalls).toHaveLength(1);
  await expect(page.locator('.exposure-item-provenance')).toContainText(/Accepted by alice/i);
  /* An accepted finding is still a finding: it keeps its consequence and it
     says the credential has not gone anywhere. */
  await expect(page.locator('.exposure-item-disposition')).toContainText(/still in the repository/i);
  await expect(page.locator('.exposure-item-consequence')).toContainText(/act as the account/i);
  /* And it stops offering the two actions, because it is no longer open. */
  await expect(page.locator('.exposure-accept')).toHaveCount(0);
  await expect(page.locator('.exposure-verify')).toHaveCount(0);
});

test('only one control is armed at a time', async ({ page }) => {
  /*
   * Two armed buttons on one screen make the next click ambiguous, and one of
   * these two clicks sends a credential to a third party while the other is
   * irreversible. Arming either disarms the other.
   */
  const state = await mockExposure(page, { findings: [finding()] });
  await openExposure(page);
  await expandFindings(page);

  const verify = page.locator('.exposure-verify').first();
  const accept = page.locator('.exposure-accept').first();

  await verify.click();
  await expect(verify).toHaveText(/Send this credential to the provider/i);

  await accept.click();
  await expect(verify).toHaveText(/Check whether it still works/i);
  await expect(accept).toHaveText(/Record me as accepting/i);

  await verify.click();
  await expect(accept).toHaveText(/This one is intended/i);

  /* Nothing was sent and nothing was accepted by any of that re-arming. */
  expect(state.verifyBodies).toHaveLength(0);
  expect(state.acceptCalls).toHaveLength(0);
});

test('a refusal to accept says it is the role, not that something went wrong', async ({ page }) => {
  /*
   * Who may accept an exposure is a role the server holds, and the reader
   * whose press was refused can do something about "you need an
   * administrator" and nothing at all about "that did not work".
   */
  await mockExposure(page, { findings: [finding()], acceptStatus: 403 });
  await openExposure(page);
  await expandFindings(page);

  const accept = page.locator('.exposure-accept').first();
  await accept.click();
  await accept.click();

  await expect(page.locator('#exposureProofLine')).toContainText(/governance administrator/i);
  /* The finding is unchanged: a refused acceptance must not look accepted. */
  await expect(page.locator('.exposure-item').first()).toHaveAttribute('data-disposition', 'open');
  await expect(page.locator('.exposure-item-provenance')).toHaveCount(0);
});

test('a refusal to check a credential says it is the role, not that something went wrong', async ({ page }) => {
  /* The same role as accepting: the server sends GOVERNANCE_ROLE_REQUIRED, and the reader is told who can do it. */
  await mockExposure(page, { findings: [finding()], verifyStatus: 403 });
  await openExposure(page);
  await expandFindings(page);

  const verify = page.locator('.exposure-verify').first();
  await verify.click();
  await verify.click();

  await expect(page.locator('#exposureProofLine')).toContainText(/governance administrator/i);
  await expect(page.locator('#exposureProofLine')).not.toContainText(/could not be checked/i);
  await expect(page.locator('.exposure-item-liveness')).toHaveCount(0);
});

test('a refusal to ask a project says it is the role, not that something went wrong', async ({ page }) => {
  await mockExposure(page, {
    findings: [anonKeyFinding()], probeStatus: 403,
    probeRefusal: { error: 'The administrator governance role is required', code: 'GOVERNANCE_ROLE_REQUIRED' }
  });
  await openExposure(page);
  await expandFindings(page);

  await page.locator('.exposure-probe-input[data-field="relation"]').fill('profiles');
  await page.locator('.exposure-probe-input[data-field="columns"]').fill('id');
  await page.locator('.exposure-probe').click();
  await page.locator('.exposure-probe').click();

  await expect(page.locator('#exposureProofLine')).toContainText(/governance administrator/i);
  await expect(page.locator('.exposure-item-readability')).toHaveCount(0);
});

test('an anonymous key is not reported as a leak, and asks the question instead', async ({ page }) => {
  /*
   * The mistake this whole rule exists to avoid. An anonymous key is in the
   * browser bundle of every app that uses one, so reporting it as a critical
   * leak makes every project a wall of red and teaches readers to scroll past
   * the screen. What it needs is not a rotation, it is a question.
   */
  const state = await mockExposure(page, { findings: [anonKeyFinding()] });
  await openExposure(page);
  await expandFindings(page);

  const item = page.locator('.exposure-item').first();
  await expect(item).toHaveAttribute('data-severity', 'warning');
  await expect(item).toContainText(/meant to be public/i);
  await expect(item).toContainText(/Do not rotate it/i);

  /* The form asks for the two things this server will not invent. */
  const form = page.locator('.exposure-probe-form');
  await expect(form).toBeVisible();
  await expect(form.locator('.exposure-probe-input[data-field="relation"]')).toBeVisible();
  await expect(form.locator('.exposure-probe-input[data-field="columns"]')).toBeVisible();

  /* A press with nothing typed is a mis-click, not a question. */
  await page.locator('.exposure-probe').click();
  expect(state.probeBodies).toHaveLength(0);
  await expect(page.locator('#exposureLive')).toContainText(/Name a table/i);
});

test('asking a project takes two presses and carries the question that was typed', async ({ page }) => {
  const state = await mockExposure(page, { findings: [anonKeyFinding()] });
  await openExposure(page);
  await expandFindings(page);

  await page.locator('.exposure-probe-input[data-field="relation"]').fill('profiles');
  await page.locator('.exposure-probe-input[data-field="columns"]').fill('id, email');

  const ask = page.locator('.exposure-probe');
  await ask.click();
  expect(state.probeBodies).toHaveLength(0);
  await expect(ask).toHaveText(/Ask this project now/i);
  await expect(page.locator('.exposure-item-warning')).toContainText(/single row/i);
  await expect(page.locator('.exposure-item-warning')).toContainText(/own this project or have explicit permission/i);
  /* The typed question survives the re-render that arming causes. */
  await expect(page.locator('.exposure-probe-input[data-field="relation"]')).toHaveValue('profiles');

  await ask.click();
  const answer = page.locator('.exposure-item-readability');
  await expect(answer).toBeVisible();
  await expect(answer).toHaveAttribute('data-state', 'readable');
  expect(state.probeBodies).toHaveLength(1);
  expect(state.probeBodies[0]).toEqual({
    confirm: 'contact-this-project', authorized: true, relation: 'profiles', projection: ['id', 'email']
  });

  /* The answer carries the question, because "readable" means nothing without
     it, and it does not become the finding's status. */
  await expect(answer).toContainText(/profiles/);
  await expect(answer).toContainText(/id, email/);
  await expect(page.locator('.exposure-item').first()).toHaveAttribute('data-disposition', 'open');
});

test('a denied answer is not shown as an all-clear', async ({ page }) => {
  /*
   * A 403 on two columns of one table under one role is evidence about that
   * request. A reader told "protected" would stop looking, so the answer says
   * what it actually establishes.
   */
  await mockExposure(page, {
    findings: [anonKeyFinding()],
    probe: {
      state: 'denied', reason: 'access-denied-for-tested-request', rowCount: 0,
      narration: 'That exact request was refused. This is evidence about this request only, not about the table or about the project.'
    }
  });
  await openExposure(page);
  await expandFindings(page);

  await page.locator('.exposure-probe-input[data-field="relation"]').fill('profiles');
  await page.locator('.exposure-probe-input[data-field="columns"]').fill('id');
  await page.locator('.exposure-probe').click();
  await page.locator('.exposure-probe').click();

  const answer = page.locator('.exposure-item-readability');
  await expect(answer).toHaveAttribute('data-state', 'denied');
  await expect(answer).toContainText(/this request only/i);
  await expect(answer).not.toContainText(/protected|secure|safe/i);
});

test('a service-role key gets no probe form at all', async ({ page }) => {
  /*
   * Same shape, opposite finding. It bypasses every policy, so a readable
   * answer would come back whatever the project permits -- and would have used
   * an administrator credential to produce it.
   */
  await mockExposure(page, {
    findings: [anonKeyFinding({
      fingerprint: 'c'.repeat(64),
      rule: 'supabase-service-role-key',
      /* As the server sends it: no verifier exists for this rule. */
      verifiable: false,
      placeholder: '<supabase-service-role-key #1>',
      narration: {
        narrationVersion: 1, severity: 'critical',
        what: '<supabase-service-role-key #1> is a credential this scan recognised.',
        consequence: 'A Supabase service-role key is in the repository. It bypasses row-level security completely.',
        action: 'Rotate the service-role key in the project API settings now.',
        where: 'In src/supabase.js, at line 9.'
      }
    })]
  });
  await openExposure(page);
  await expandFindings(page);

  await expect(page.locator('.exposure-item').first()).toHaveAttribute('data-severity', 'critical');
  await expect(page.locator('.exposure-probe-form')).toHaveCount(0);
  /*
   * It is still a credential, so it can still be triaged -- but nothing can
   * check whether it works, so it is not offered a check that would always
   * end "unverifiable".
   */
  await expect(page.locator('.exposure-verify')).toHaveCount(0);
  await expect(page.locator('.exposure-accept')).toHaveCount(1);
});

test('a file with no project to ask says so, rather than failing vaguely', async ({ page }) => {
  await mockExposure(page, { findings: [anonKeyFinding()], probeStatus: 409 });
  await openExposure(page);
  await expandFindings(page);

  await page.locator('.exposure-probe-input[data-field="relation"]').fill('profiles');
  await page.locator('.exposure-probe-input[data-field="columns"]').fill('id');
  await page.locator('.exposure-probe').click();
  await page.locator('.exposure-probe').click();

  await expect(page.locator('#exposureProofLine')).toContainText(/no project reference/i);
  await expect(page.locator('.exposure-item-readability')).toHaveCount(0);
});

test('answers already on record are on the screen before anything is pressed', async ({ page }) => {
  /*
   * A screen that showed only what was asked in this session would forget, and
   * re-asking to redisplay a fact would mean using somebody's credential a
   * second time to learn nothing new. Both answers arrive with the list.
   */
  const state = await mockExposure(page, {
    findings: [finding(), anonKeyFinding()],
    verifications: {
      ['f'.repeat(64)]: {
        verificationId: 'v-old', fingerprint: 'f'.repeat(64), state: 'verified',
        reason: 'identity-confirmed', adapter: 'github-user-token',
        observedAt: new Date(Date.now() - 86400000).toISOString(),
        freshnessDeadline: new Date(Date.now() - 3600000).toISOString(),
        narration: 'The provider identified the account this credential belongs to, which means it is live.'
      }
    },
    probes: {
      ['b'.repeat(64)]: {
        probeId: 'p-old', fingerprint: 'b'.repeat(64), state: 'readable',
        reason: 'rows-visible', projectRef: 'q'.repeat(20),
        relation: 'profiles', projection: ['id', 'email'],
        testedRole: 'anon', rowCount: 1,
        observedAt: new Date(Date.now() - 604800000).toISOString(),
        freshnessDeadline: new Date(Date.now() - 600000).toISOString(),
        narration: 'The anonymous role read a row from that table, so anyone with the published key can read it too.'
      }
    }
  });
  await openExposure(page);
  await expandFindings(page);

  await expect(page.locator('.exposure-item-liveness')).toHaveAttribute('data-state', 'stale');
  await expect(page.locator('.exposure-item-liveness')).toContainText('expired');
  await expect(page.locator('.exposure-item-liveness')).not.toContainText('it is live');
  const readability = page.locator('.exposure-item-readability');
  await expect(readability).toHaveAttribute('data-state', 'stale');
  await expect(readability).toContainText('expired');
  await expect(readability).toContainText(/profiles/);

  /* Nothing was re-asked to put them there. */
  expect(state.verifyBodies).toHaveLength(0);
  expect(state.probeBodies).toHaveLength(0);
});

/* ---- The report: worst first, summaries a reader can scan, opened to act -- */

function historyScan(overrides = {}) {
  return {
    ...scan(),
    findingCount: 0,
    severityCounts: { critical: 0, serious: 0, warning: 0 },
    filesTotal: 855, filesSkippedBinary: 40, filesSkippedOther: 3, filesScanned: 812,
    ...overrides
  };
}

test('findings are summaries a reader can scan, worst first, opened to read', async ({ page }) => {
  const serious = finding({
    fingerprint: 'a'.repeat(64), rule: 'slack-token', path: 'z/notify.js', displayPath: 'z/notify.js',
    placeholder: '<slack-token #1>',
    narration: { ...finding().narration, severity: 'serious', what: '<slack-token #1> is a credential this scan recognised.' }
  });
  const critical = finding({ displayPath: 'app/config.js' });
  await mockExposure(page, { findings: [serious, critical] });
  await openExposure(page);

  const items = page.locator('#exposureList > .exposure-item');
  await expect(items).toHaveCount(2);
  /* Worst first, whatever order the server listed them in. */
  await expect(items.nth(0)).toHaveAttribute('data-severity', 'critical');
  await expect(items.nth(1)).toHaveAttribute('data-severity', 'serious');

  /* The summary answers how bad, what, where and what was decided, in words. */
  const first = items.nth(0).locator('summary');
  await expect(first.locator('.exposure-badge')).toHaveText('Critical');
  await expect(first.locator('.exposure-item-title')).toHaveText('GitHub token');
  await expect(first.locator('.exposure-item-location')).toHaveText('app/config.js:4');
  await expect(first.locator('.exposure-item-status')).toHaveText('Open');
  await expect(page.locator('#exposureTally')).toHaveText('2 findings: 1 critical, 1 serious. 2 still open.');

  /* Closed until opened, and opening one leaves the other closed. */
  const consequence = items.nth(0).locator('.exposure-item-consequence');
  await expect(consequence).toBeHidden();
  await first.click();
  await expect(consequence).toBeVisible();
  await expect(items.nth(1).locator('.exposure-item-consequence')).toBeHidden();

  /* One control opens or closes them all, and says which it will do. */
  const toggle = page.locator('#exposureExpandAllBtn');
  await expect(toggle).toHaveText('Expand all');
  await toggle.click();
  await expect(items.nth(1).locator('.exposure-item-consequence')).toBeVisible();
  await expect(toggle).toHaveText('Collapse all');
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await toggle.click();
  await expect(consequence).toBeHidden();
});

test('a file named with a credential is withheld in the summary, and the line still shown', async ({ page }) => {
  const named = `app/gh${'p'}_${'Q'.repeat(36)}.txt`;
  await mockExposure(page, {
    findings: [finding({ path: named, displayPath: 'app/\u2039hidden\u203a.txt' })]
  });
  await openExposure(page);
  const location = page.locator('.exposure-item-location').first();
  await expect(location).toHaveText('app/\u2039hidden\u203a.txt:4');
  const text = await page.locator('#tab-exposure').evaluate(node => node.textContent);
  expect(text.includes('Q'.repeat(36))).toBe(false);
});

test('a finding says its whole path and line, even on a phone', async ({ page }) => {
  const path = '.github/workflows/public-alpha-alpha17.yml';
  await mockExposure(page, {
    findings: [finding({ path, displayPath: path, occurrences: [{ line: 63, column: 9 }] })]
  });
  await openExposure(page);
  const location = page.locator('.exposure-item-location').first();
  await expect(location).toHaveText(`${path}:63`);
  /* Wrapped rather than cut: every character of it is inside the row. */
  const clipped = await location.evaluate(node => node.scrollWidth > node.clientWidth + 1);
  expect(clipped).toBe(false);
  /* The count and the chips agree with the sentence a screen reader hears. */
  await expect(page.locator('#exposureCount')).toHaveText('1');
  await expect(page.locator('#exposureChips .exposure-chip')).toHaveText(['1 critical', '1 open']);
  await expect(page.locator('#exposureChips')).toHaveAttribute('aria-hidden', 'true');
});

/* ---- History: every scan, by time, each opening into its report --------- */

test('scan history is grouped by day, newest first, and each scan opens into its report', async ({ page }) => {
  /*
   * The page names a day by its own clock, so it is given the instant the
   * scans are dated from, and held there. Dated by the runner's clock alone, a
   * run that crossed midnight between building the scans and drawing them read
   * today's scans as "Yesterday". The morning scan falls halfway between
   * midnight and that instant, so it is earlier the same day at any hour.
   */
  const today = new Date();
  await page.clock.setFixedTime(today);
  const midnight = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime();
  const earlierToday = new Date(midnight + Math.floor((today.getTime() - midnight) / 2));
  const threeDaysAgo = new Date(today.getTime() - 3 * 86_400_000);
  const latest = historyScan({
    scanId: '90000000-0000-4000-8000-00000000000a', createdAt: today.toISOString(),
    state: 'complete', coverage: 'complete', findingCount: 2, severityCounts: { critical: 2, serious: 0, warning: 0 }
  });
  const morning = historyScan({
    scanId: '90000000-0000-4000-8000-00000000000b', createdAt: earlierToday.toISOString(),
    state: 'partial', coverage: 'partial', skippedReason: 'unreadable-files'
  });
  const older = historyScan({
    scanId: '90000000-0000-4000-8000-00000000000c', createdAt: threeDaysAgo.toISOString(),
    state: 'complete', coverage: 'complete', refName: 'refs/heads/release', commitSha: 'e'.repeat(40)
  });
  const state = await mockExposure(page, {
    history: [latest, morning, older],
    reports: {
      [latest.scanId]: [{
        scanId: latest.scanId, fingerprint: 'f'.repeat(64), occurrenceCount: 1,
        occurrences: [{ line: 4, column: 11 }], truncated: false,
        finding: finding({ displayPath: 'app/config.js' })
      }]
    }
  });
  await openExposure(page);

  const days = page.locator('.exposure-history-day');
  await expect(days).toHaveCount(2);
  await expect(days.nth(0)).toHaveText('Today');
  await expect(days.nth(1)).not.toHaveText(/Today|Yesterday/);

  const entries = page.locator('.exposure-scan');
  await expect(entries).toHaveCount(3);
  await expect(entries.nth(0)).toHaveAttribute('data-scan-id', latest.scanId);
  await expect(entries.nth(2)).toHaveAttribute('data-scan-id', older.scanId);
  /* Readable without opening: when, how it ended, which commit, what it found. */
  await expect(entries.nth(0).locator('time')).toHaveAttribute('datetime', latest.createdAt);
  await expect(entries.nth(0).locator('.exposure-scan-state')).toHaveText('Complete');
  await expect(entries.nth(0).locator('.exposure-scan-counts')).toHaveText('2 critical');
  await expect(entries.nth(1).locator('.exposure-scan-state')).toHaveText('Finished, partial');
  await expect(entries.nth(1).locator('.exposure-scan-counts')).toHaveText('Nothing found in what was read');
  await expect(entries.nth(2).locator('.exposure-scan-ref')).toHaveText('release @ eeeeeee');

  /* The proof card describes the newest scan when this session started none. */
  await expect(page.locator('#exposureState')).toHaveText('Complete');
  await expect(page.locator('#exposureBreakdown')).toHaveText(
    'Read 812 of 855 files. 40 binary files (images, fonts, archives) not scanned. 3 others not read (links, submodules, oversized or unreadable).'
  );

  /* Opening a scan fetches its report once and shows what it found. */
  await entries.nth(0).locator(':scope > summary').click();
  const report = entries.nth(0).locator('.exposure-report-list .exposure-item');
  await expect(report).toHaveCount(1);
  await expect(report.locator('.exposure-item-title')).toHaveText('GitHub token');
  /* A report is a record: acting on a finding happens on the current list. */
  await expect(entries.nth(0).locator('.exposure-verify, .exposure-accept')).toHaveCount(0);
  await entries.nth(0).locator(':scope > summary').click();
  await entries.nth(0).locator(':scope > summary').click();
  expect(state.reportCalls).toEqual([latest.scanId]);

  /* An empty report under partial coverage says it is not an all-clear. */
  await entries.nth(1).locator(':scope > summary').click();
  await expect(entries.nth(1).locator('.exposure-scan-body')).toContainText('That is not an all-clear.');
});

test('older scans load a page at a time', async ({ page }) => {
  const history = Array.from({ length: 25 }, (unused, index) => historyScan({
    scanId: `90000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
    createdAt: new Date(Date.now() - index * 3_600_000).toISOString()
  }));
  const state = await mockExposure(page, { history });
  await openExposure(page);
  await expect(page.locator('.exposure-scan')).toHaveCount(20);
  const more = page.locator('#exposureHistoryMoreBtn');
  await expect(more).toBeVisible();
  await more.click();
  await expect(page.locator('.exposure-scan')).toHaveCount(25);
  await expect(more).toBeHidden();
  /* Continued from the last row seen, not by offset. */
  expect(state.historyQueries[1].beforeId).toBe(history[19].scanId);
});

/* ---- Clear -------------------------------------------------------------- */

test('clearing takes two presses, says exactly what goes, and empties the screen', async ({ page }) => {
  const state = await mockExposure(page, {
    findings: [finding()],
    history: [historyScan({ findingCount: 1, severityCounts: { critical: 1, serious: 0, warning: 0 } })]
  });
  await openExposure(page);

  const clear = page.locator('#exposureClearBtn');
  await expect(clear).toHaveText('Clear history');
  await clear.click();
  expect(state.clearBodies).toHaveLength(0);
  await expect(clear).toHaveText('Delete all of it');
  const warning = page.locator('#exposureClearWarning');
  await expect(warning).toBeVisible();
  await expect(warning).toContainText('every scan, finding and check result');
  await expect(warning).toContainText('The credentials themselves stay in the repository');

  await clear.click();
  await expect(page.locator('#exposureLive')).toContainText('Cleared 2 scans and 1 findings.');
  expect(state.clearBodies).toEqual([{ confirm: 'clear-exposure-history' }]);
  await expect(page.locator('#exposureList > .exposure-item')).toHaveCount(0);
  await expect(page.locator('.exposure-scan')).toHaveCount(0);
  await expect(page.locator('#exposureHistoryEmpty')).toBeVisible();
  await expect(clear).toBeHidden();
});

test('arming clear disarms every other control, and a running scan blocks it', async ({ page }) => {
  const state = await mockExposure(page, {
    findings: [finding()], history: [historyScan()], clearStatus: 409
  });
  await openExposure(page);
  await expandFindings(page);

  const verify = page.locator('.exposure-verify').first();
  await verify.click();
  await expect(verify).toHaveText(/Send this credential/i);
  await page.locator('#exposureClearBtn').click();
  await expect(verify).toHaveText(/Check whether it still works/i);
  expect(state.verifyBodies).toHaveLength(0);

  await page.locator('#exposureClearBtn').click();
  await expect(page.locator('#exposureProofLine')).toContainText('Cancel it before clearing');
  /* Nothing was removed from the screen by a refused clear. */
  await expect(page.locator('#exposureList > .exposure-item')).toHaveCount(1);
  await expect(page.locator('.exposure-scan')).toHaveCount(1);
});

test('no credential reaches the DOM, the storage or a copy of the page', async ({ page }) => {
  /*
   * The server never sends one. This asserts the screen does not reconstruct
   * one either -- from a path, a placeholder, or anything it caches.
   */
  await mockExposure(page, {
    findings: [finding({
      path: `secrets/${SECRET}.js`,
      narration: { ...finding().narration, where: 'In secrets/\u2039hidden\u203a.js, at line 4. Part of the file\'s path is not shown, because it is itself credential-shaped.' }
    })]
  });
  await openExposure(page);
  await expect(page.locator('.exposure-item').first()).toBeVisible();

  const leaked = await page.evaluate(secret => {
    const surfaces = [document.documentElement.outerHTML];
    try { surfaces.push(JSON.stringify(window.localStorage)); } catch { /* blocked storage is fine */ }
    try { surfaces.push(JSON.stringify(window.sessionStorage)); } catch { /* blocked storage is fine */ }
    try { surfaces.push(JSON.stringify(window.state && window.state.exposure)); } catch { /* not exposed is fine */ }
    return surfaces.filter(Boolean).some(surface => surface.includes(secret));
  }, SECRET);
  expect(leaked).toBe(false);
});

test('provider text is inserted as text, never as markup', async ({ page }) => {
  /*
   * A path is bytes a repository chose. One that contains markup must render
   * as the characters it is -- an element created from it would be a
   * repository choosing what this page contains.
   */
  await mockExposure(page, {
    findings: [finding({
      narration: { ...finding().narration, where: 'In <img src=x onerror="window.__xss=1"> at line 4.' }
    })]
  });
  await openExposure(page);
  await expect(page.locator('.exposure-item-where').first()).toContainText('<img');
  expect(await page.evaluate(() => Boolean(window.__xss))).toBe(false);
  expect(await page.locator('.exposure-item-where img').count()).toBe(0);
});

test('the screen is operable from the keyboard and announces changes', async ({ page }) => {
  await mockExposure(page, { findings: [finding()] });
  await openExposure(page);

  const live = page.locator('#exposureLive');
  await expect(live).toHaveAttribute('role', 'status');
  await expect(live).toHaveAttribute('aria-live', 'polite');

  const scanButton = page.getByRole('button', { name: /Scan this branch/i });
  await scanButton.focus();
  await expect(scanButton).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(live).toHaveText(/Scan requested/i, { timeout: 5000 });
});

test('both themes and a 320px screen keep it readable', async ({ page }) => {
  await mockExposure(page, { findings: [finding()] });
  await openExposure(page);
  /*
   * The tab is shown before its findings arrive. Read straight after it
   * opened, the finding was not there yet whenever the scan answered a little
   * late, and the check failed on an element it never waited for.
   */
  await expect(page.locator('.exposure-item-consequence').first()).toBeAttached();

  for (const theme of ['light', 'dark']) {
    await page.evaluate(value => document.documentElement.setAttribute('data-theme', value), theme);
    const contrast = await page.evaluate(() => {
      const item = document.querySelector('.exposure-item-consequence');
      const style = getComputedStyle(item);
      return { color: style.color, background: getComputedStyle(document.body).backgroundColor };
    });
    expect(contrast.color).not.toBe(contrast.background);
  }

  await page.setViewportSize({ width: 320, height: 720 });
  const overflow = await page.evaluate(() => {
    const shell = document.querySelector('.exposure-shell');
    return { scrollWidth: document.documentElement.scrollWidth, clientWidth: document.documentElement.clientWidth, shellWidth: shell.getBoundingClientRect().width };
  });
  expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.clientWidth + 1);
  expect(overflow.shellWidth).toBeLessThanOrEqual(320);
  for (const theme of ['light', 'dark']) {
    await page.evaluate(value => document.documentElement.setAttribute('data-theme', value), theme);
    for (const selector of ['.exposure-proof', '.exposure-findings']) {
      const bounds = await page.locator(selector).evaluate(card => {
        const rect = card.getBoundingClientRect();
        const title = card.querySelector('h2').getBoundingClientRect();
        return { inset: title.left - rect.left, rightInset: rect.right - title.right,
          padding: parseFloat(getComputedStyle(card).paddingTop) };
      });
      expect(bounds.inset).toBeGreaterThanOrEqual(16);
      expect(bounds.rightInset).toBeGreaterThanOrEqual(16);
      expect(bounds.padding).toBeGreaterThanOrEqual(16);
    }
    const button = page.locator('#exposureScanBtn');
    await button.scrollIntoViewIfNeeded();
    expect((await button.boundingBox()).height).toBeGreaterThanOrEqual(44);
    await expect(page.locator('#tab-exposure .exposure-intro')).toContainText('The deployed site itself is checked on the Website page.');
    await page.screenshot({ path: test.info().outputPath(`exposure-320-${theme}.png`), fullPage: true });
  }
});

test('switching repository does not leave the previous findings on screen', async ({ page }) => {
  await mockExposure(page, { findings: [finding()] });
  await openExposure(page);
  await expect(page.locator('.exposure-item')).toHaveCount(1);

  /*
   * Findings belong to one repository and one identity: leaving them up after
   * a switch would show somebody another repository's exposures. The other
   * repository is opened by its address, and holds its answer back, so what
   * is on screen meanwhile can only be what the switch left.
   */
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route('**/api/repo/acme/other', async route => {
    await held;
    return route.fulfill({ json: { full_name: 'acme/other', private: true, default_branch: 'main', branches: [{ name: 'main', protected: false, sha: 'c'.repeat(40) }] } });
  });
  await page.route('**/api/repo/acme/other/**', route => route.fulfill({ json: [] }));
  await page.evaluate(() => { location.hash = '#/acme/other@main/exposure'; });
  await expect(page.locator('#workRepoName')).toHaveText('acme/other');
  await expect(page.locator('.exposure-item')).toHaveCount(0);
  release();
});

/*
 * A narrowed view of a paged list is asked of the server, filters and all:
 * the server holds the findings the page has not loaded.
 */
test('a narrowed paged list asks the server for that view', async ({ page }) => {
  await mockExposure(page, { scanState: scan() });
  const asked = [];
  await page.route(url => url.pathname === '/api/repo/acme/demo/exposure/findings', route => {
    asked.push(Object.fromEntries(new URL(route.request().url()).searchParams));
    return route.fulfill({ json: { findings: [finding()], verifications: {}, probes: {}, total: 3, counts: { all: 3, bySeverity: { critical: 1, warning: 2 }, byDisposition: { open: 3 } }, nextCursor: null } });
  });
  await openExposure(page);
  await expect(page.locator('#exposureShown')).toContainText('1 of 3 matching findings loaded');
  await page.locator('.exposure-segments .audit-segment[data-value="critical"]').click();
  await expect.poll(() => asked.some(query => query.severity === 'critical')).toBe(true);
  await page.locator('#exposureStatusFilter').selectOption('open');
  await expect.poll(() => asked.some(query => query.severity === 'critical' && query.status === 'open')).toBe(true);
});

/*
 * A scan canceled is canceled everywhere it is shown. The proof card used to
 * say "Canceled" while the history beside it still called the same scan "In
 * progress", until the page was reloaded.
 */
test('a canceled scan is canceled in the history too', async ({ page }) => {
  await mockExposure(page, { findings: [] });
  await openExposure(page);
  await page.getByRole('button', { name: /Scan this branch/i }).click();
  const entry = page.locator('.exposure-scan[data-scan-id="90000000-0000-4000-8000-000000000001"]');
  await expect(entry.locator('.exposure-scan-counts')).toHaveText('In progress');
  await page.getByRole('button', { name: /Cancel scan/i }).click();
  await expect(page.locator('#exposureState')).toHaveAttribute('data-state', 'canceled');
  await expect(entry.locator('.exposure-scan-state')).toHaveAttribute('data-state', 'canceled');
  await expect(entry.locator('.exposure-scan-counts')).toHaveText('No results');
});

/*
 * An answer about one repository is not said on another. A refused check
 * that came back after the reader had opened a second repository used to be
 * announced on the second one's screen, as though it were about that one.
 */
test('a refusal that arrives after another repository is opened is not said there', async ({ page }) => {
  await mockExposure(page, { findings: [finding()], verifyStatus: 403 });
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route(url => /\/exposure\/findings\/[^/]+\/verify$/.test(url.pathname), async route => {
    await held;
    return route.fulfill({ status: 403, json: { error: 'The administrator governance role is required', code: 'GOVERNANCE_ROLE_REQUIRED' } });
  });
  await openExposure(page);
  await expandFindings(page);
  const verify = page.locator('.exposure-verify').first();
  await verify.click();
  await verify.click();

  await page.route('**/api/repo/acme/other', route => route.fulfill({ json: { full_name: 'acme/other', private: true, default_branch: 'main', branches: [{ name: 'main', protected: false, sha: 'c'.repeat(40) }] } }));
  await page.route('**/api/repo/acme/other/**', route => route.fulfill({ json: [] }));
  await page.evaluate(() => { location.hash = '#/acme/other@main/exposure'; });
  await expect(page.locator('#workRepoName')).toHaveText('acme/other');
  await expect(page.locator('#tab-exposure')).toBeVisible();

  const answered = page.waitForResponse(response => /\/verify$/.test(new URL(response.url()).pathname));
  release();
  await answered;
  await page.waitForTimeout(300);
  await expect(page.locator('#exposureLive')).not.toContainText(/governance administrator/i);
  await expect(page.locator('#exposureProofLine')).not.toContainText(/governance administrator/i);
});

/*
 * A word the server never sent is shown as itself. The screen once looked
 * every state, coverage and decision up by any name a table answers to, so a
 * scan in the state `constructor` read as the page's own code, and a probe
 * whose columns came as one name rather than a list stopped the whole screen
 * drawing.
 */
test('a name the server never sent is shown as itself, and columns that are not a list are none', async ({ page }) => {
  const recent = new Date(Date.now() - 60000).toISOString();
  const later = new Date(Date.now() + 3600000).toISOString();
  await mockExposure(page, {
    scanState: scan({ state: 'constructor', coverage: 'toString', skippedReason: 'constructor' }),
    findings: [finding({ disposition: 'toString' }), anonKeyFinding()],
    history: [historyScan({ state: 'constructor', coverage: 'toString' })],
    probes: {
      ['b'.repeat(64)]: { probeId: 'p-1', fingerprint: 'b'.repeat(64), state: 'denied', relation: 'profiles', projection: 'id', observedAt: recent, freshnessDeadline: later, narration: 'Refused.' }
    }
  });
  await openExposure(page);
  await expect(page.locator('#exposureState')).toHaveText('constructor');
  await expect(page.locator('#exposureCoverage')).toHaveText('toString');
  await expect(page.locator('#exposureCaveat')).toBeHidden();
  await expandFindings(page);
  const odd = page.locator('.exposure-item[data-disposition="toString"]');
  await expect(odd.locator('.exposure-item-status')).toHaveText('toString');
  await expect(odd.locator('.exposure-item-disposition')).toHaveText('Status: toString');
  await expect(page.locator('.exposure-item-readability')).toHaveText('Refused. Asked: profiles ().');
  await expect(page.locator('.exposure-scan-state').first()).toHaveText('constructor');
  await expect(page.locator('#tab-exposure')).not.toContainText(/native code|function /);
});

/* Opening the last closed finding by hand makes the open-all control say it will close them all. */
test('opening every finding by hand turns the open-all control into close-all', async ({ page }) => {
  await mockExposure(page, { scanState: scan(), findings: [finding()] });
  await openExposure(page);
  const toggle = page.locator('#exposureExpandAllBtn');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await page.locator('.exposure-item-summary').first().click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(toggle).toContainText('Collapse all');
  await page.locator('.exposure-item-summary').first().click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
});

/* A paged list loads its next page when asked, from where the last one ended. */
test('a paged list loads its next page from where the last one ended', async ({ page }) => {
  await mockExposure(page, { scanState: scan() });
  const asked = [];
  await page.route(url => url.pathname === '/api/repo/acme/demo/exposure/findings', route => {
    const query = Object.fromEntries(new URL(route.request().url()).searchParams);
    asked.push(query);
    const second = query.cursor === 'page-2';
    return route.fulfill({ json: { findings: [finding({ fingerprint: (second ? 'e' : 'f').repeat(64), path: second ? 'b.js' : 'a.js' })], verifications: {}, probes: {},
      total: 2, counts: { all: 2, bySeverity: { critical: 2 }, byDisposition: { open: 2 } }, nextCursor: second ? null : 'page-2' } });
  });
  await openExposure(page);
  const more = page.locator('#exposureLoadMore');
  await expect(more).toBeVisible();
  await more.click();
  await expect.poll(() => asked.some(query => query.cursor === 'page-2')).toBe(true);
  await expect(page.locator('#exposureShown')).toContainText('2 of 2 matching findings loaded');
  await expect(more).toBeHidden();
});

/*
 * A typed question is kept under its own finding. The readability fields
 * were once kept under whatever a finding's fingerprint answered to, so one
 * named `__proto__` wrote the typed table into every object on the page.
 */
test('a question typed for a finding is kept under that finding and reaches no other object', async ({ page }) => {
  await mockExposure(page, { findings: [anonKeyFinding({ fingerprint: '__proto__' })] });
  await openExposure(page);
  await expandFindings(page);
  const table = page.locator('.exposure-probe-input[data-field="relation"]');
  await table.fill('profiles');
  await page.locator('.exposure-probe-input[data-field="columns"]').fill('id');
  expect(await page.evaluate(() => [({}).relation, ({}).columns, Object.relation])).toEqual([null, null, null].map(() => undefined));
  await page.locator('#exposureExpandAllBtn').click();
  await expandFindings(page);
  await expect(table).toHaveValue('profiles');
});

/*
 * A check goes to the finding pressed. A fingerprint was put into the check's
 * address as it came, so one carrying a slash or a dot segment sent the
 * check, the acceptance or the question to another address.
 */
test('a check goes to the finding pressed, whatever its fingerprint holds', async ({ page }) => {
  const state = await mockExposure(page, { findings: [finding({ fingerprint: 'x/../y' })] });
  await openExposure(page);
  await expandFindings(page);
  const verify = page.locator('.exposure-verify');
  await verify.click();
  await verify.click();
  await expect.poll(() => state.requests.filter(line => line.startsWith('POST'))).toEqual(['POST /api/repo/acme/demo/exposure/findings/x%2F..%2Fy/verify']);
});

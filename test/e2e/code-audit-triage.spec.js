'use strict';

/*
 * What a team does with a finding after the audit: decide it is a false
 * positive or accept the risk until a date, with a reason chosen from a list,
 * see it leave the grade and stay listed with its reason, read back who
 * decided what, and reopen it. And the clock every open finding runs on, the
 * remediation card that reads those clocks, and the merge gate a pull request
 * is judged by before anybody presses Merge.
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const { mockMediumRepo } = require('./medium-repo-fixtures');
const { evaluateMergeGate } = require('../../apps/api/src/modules/uranus/index.ts').auditTriage;
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });
test.setTimeout(90000);

const SQL = 'A SQL statement is built';

async function auditedPane(page, scenario = {}) {
  const state = await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...scenario });
  await page.goto('/#/sandbox/demo@main/audit');
  const pane = page.locator('#tab-audit');
  await expect(pane).toBeVisible();
  await pane.getByRole('button', { name: 'Audit this branch' }).click();
  await expect(pane.locator('.audit-grade')).toHaveAttribute('aria-label', /^Grade [A-F], \d{1,3} out of 100$/);
  return { pane, state };
}

/* The open findings list, apart from the team's decisions and the waivers listed beneath it. */
const openItem = (pane, text) => pane.locator('.audit-findings .audit-item', { hasText: text });

test('a reviewer marks a finding a false positive, reads back who decided, and reopens it', async ({ page }) => {
  const { pane, state } = await auditedPane(page);
  const item = openItem(pane, SQL).first();
  await item.locator('summary').click();
  await item.getByRole('button', { name: 'Triage' }).click();

  const dialog = ui.dialog(page, 'Triage this finding');
  await expect(dialog).toContainText(SQL);
  /* A reason is chosen, never written: there is no free-text field. */
  await expect(dialog.locator('textarea, input[type="text"]')).toHaveCount(0);
  await dialog.getByRole('radio', { name: /False positive/ }).check();
  await dialog.getByLabel('Reason').selectOption('validated');
  await expect(dialog.locator('#triageDaysWrap')).toBeHidden();
  const clocks = [];
  page.on('request', request => { if (new URL(request.url()).pathname === '/api/repo/sandbox/demo/code-audit/metrics') clocks.push(request.url()); });
  await dialog.getByRole('button', { name: 'Record decision' }).click();

  await expect(ui.status(page, 'Notifications')).toContainText('Recorded as a false positive');
  await expect(openItem(pane, SQL)).toHaveCount(0);
  /* The clocks are read again: the decision changed what counts against them. */
  await expect.poll(() => clocks.length).toBe(1);
  const triaged = pane.locator('.audit-waived', { hasText: 'Triaged by the team' });
  await expect(triaged).toContainText('1');
  await triaged.locator('summary').first().click();
  await expect(triaged).toContainText(SQL);
  await expect(triaged).toContainText('The value is checked before it is used');
  expect([...state.triage.values()].map(decision => [decision.disposition, decision.reason, decision.decidedBy]))
    .toEqual([['false-positive', 'validated', 'alpha-tester']]);

  /* Who decided what, newest first. */
  await triaged.getByRole('button', { name: /History|Decisions/ }).first().click();
  const history = ui.dialog(page, 'Decisions about this finding');
  await expect(history.locator('.triage-event')).toHaveCount(1);
  await expect(history.locator('.triage-event').first()).toContainText('Marked a false positive — The value is checked before it is used');
  await expect(history.locator('.triage-event').first()).toContainText('alpha-tester');
  await history.getByRole('button', { name: 'Done' }).click();

  /* Taken back, it counts again, and the record says so. */
  await triaged.getByRole('button', { name: /Reopen/ }).first().click();
  await expect(ui.status(page, 'Notifications')).toContainText('Reopened: the finding counts again');
  await expect(openItem(pane, SQL)).toHaveCount(1);
  expect(state.triage.size).toBe(0);
  expect(state.triageEvents.map(event => event.event)).toEqual(['decided', 'reopened']);
});

test('accepting a risk asks for how long, and says when the acceptance lapses', async ({ page }) => {
  const { pane, state } = await auditedPane(page);
  const item = openItem(pane, SQL).first();
  await item.locator('summary').click();
  await item.getByRole('button', { name: 'Triage' }).click();
  const dialog = ui.dialog(page, 'Triage this finding');
  await dialog.getByRole('radio', { name: /Accept the risk/ }).check();
  /* The reasons follow the decision, and the date appears with it. */
  await expect(dialog.getByLabel('Reason').locator('option')).toHaveText([
    'A control elsewhere covers it', 'The impact is low here', 'A fix is scheduled', 'No fix is available yet', 'Vendored or upstream code'
  ]);
  await expect(dialog.locator('#triageDaysWrap')).toBeVisible();
  await dialog.getByLabel('Reason').selectOption('fix-scheduled');
  await dialog.getByLabel('Accept until').selectOption('30');
  await dialog.getByRole('button', { name: 'Record decision' }).click();

  await expect(ui.status(page, 'Notifications')).toContainText('Risk accepted until');
  const decision = [...state.triage.values()][0];
  expect(decision.disposition).toBe('accepted-risk');
  const days = (Date.parse(decision.expiresAt) - Date.parse(decision.decidedAt)) / (24 * 60 * 60 * 1000);
  expect(days).toBe(30);
});

test('a reader sees the team’s decisions and is offered no way to make one', async ({ page }) => {
  const { pane } = await auditedPane(page, { triage: 'reader' });
  const item = openItem(pane, SQL).first();
  await item.locator('summary').click();
  await expect(item).toBeVisible();
  await expect(pane.getByRole('button', { name: 'Triage' })).toHaveCount(0);
});

test('a finding past its deadline says so on itself and in the remediation card', async ({ page }) => {
  const { pane } = await auditedPane(page, { auditClock: 'aged' });
  /* Forty days on, the critical and serious clocks have run out. */
  const chip = openItem(pane, SQL).first().locator('.audit-clock-chip');
  await expect(chip).toBeVisible();
  await expect(chip).toContainText(/overdue/i);

  const card = pane.locator('.audit-remediation');
  await expect(card.getByRole('heading', { name: 'Remediation' })).toBeVisible();
  const tiles = card.getByRole('list', { name: 'Open findings against their deadlines, and time to fix' });
  const overdue = tiles.getByRole('listitem').filter({ hasText: 'Overdue' });
  await expect(overdue).not.toContainText(/^Overdue\s*0/);
  await expect(card.locator('tr[data-severity="critical"] td[data-label="Overdue"]')).toHaveAttribute('data-alert', 'true');
  await expect(card).toContainText('Clock: 7 days for critical, 30 days for serious, 90 days for warnings');
  await expect(card).toContainText('set your own in .nebulaverse/audit.json');
  expect(await card.evaluate(node => node.scrollWidth <= node.clientWidth + 2)).toBe(true);
});

test('fresh findings run on track, and a fix shows up as time to fix on the next audit', async ({ page }) => {
  const { pane } = await auditedPane(page);
  const card = pane.locator('.audit-remediation');
  await expect(card.getByRole('listitem').filter({ hasText: 'Overdue' })).toContainText('none past due');
  await expect(card.getByRole('listitem').filter({ hasText: 'Median time to fix' })).toContainText('nothing fixed');
  /* The second audit of the session finds the SQL parameterised: one fix, timed. */
  await pane.getByRole('button', { name: /Audit again|Audit this branch/ }).first().click();
  await expect(card.getByRole('listitem').filter({ hasText: 'Median time to fix' })).toContainText(/1 finding fixed/);
});

/*
 * The merge gate on a pull request: what the latest audit of its head says,
 * after the team's decisions, worked out by the same function the server
 * uses, with an active policy's answer beside it.
 */
async function openPull(page, gate, scenario = {}) {
  await page.addInitScript(() => { localStorage.setItem('nv_settings', JSON.stringify({ fontSize: 14, wrap: false, motion: false })); });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...scenario });
  await mockMediumRepo(page);
  await page.route('**/api/repo/sandbox/demo/code-audit/gate**', route => route.fulfill({ json: gate }));
  await page.goto('/#/sandbox/demo@main/pulls');
  await expect(page.locator('#tab-pulls')).toBeVisible();
  await page.locator('#prList .list-item').first().click();
  return page.locator('#prGate');
}
const HEAD = 'b'.repeat(40);
const now = Date.now();
const finding = (id, extra) => ({ id: id.repeat(24).slice(0, 24), rule: 'SEC-001', category: 'code', severity: 'critical', verdict: 'confirmed',
  firstSeenAt: new Date(now - 2 * 864e5).toISOString(), waived: null, exploited: false, reach: null, ...extra });
const kept = findings => ({ audit: { grade: 'F', auditedAt: new Date(now - 3600e3).toISOString(), commitSha: HEAD, files: { complete: true }, analysisComplete: true, sla: null }, findings });

test('a pull request whose audited head holds a confirmed critical says why, and what the policy does', async ({ page }) => {
  const gate = evaluateMergeGate({ headSha: HEAD, head: kept([finding('a'), finding('c', { severity: 'serious', category: 'secrets', rule: 'SEC-020' })]),
    base: kept([]), decisions: new Map(), now });
  expect(gate.blocking).toEqual(['critical', 'serious', 'secret', 'introduced']);
  const box = await openPull(page, {
    available: true, pull: { number: 90, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true }, gate,
    enforcement: { available: true, policies: [{ policyKey: 'audit-merge-gate', mode: 'block', effect: 'deny',
      rules: [{ id: 'hold-critical', effect: 'deny', description: 'Hold merges whose audit finds a confirmed critical', audit: true }] }] }
  });
  await expect(box).toHaveAttribute('data-state', 'hold');
  await expect(box.locator('.pr-gate-chip')).toHaveText('4 reasons to hold');
  await expect(box.locator('.pr-gate-reasons li')).toHaveText([
    'An open confirmed critical finding', 'Open confirmed serious findings', 'A credential in the code', '2 serious or critical findings not on the base branch'
  ]);
  await expect(box.locator('.pr-gate-policy')).toHaveText('Policy audit-merge-gate (block) refuses this merge: Hold merges whose audit finds a confirmed critical');
  /* When it was audited, as long ago as it was, with the moment itself kept on the time. */
  const when = box.locator('.pr-gate-line time');
  await expect(when).toHaveText(/^\d+h ago$/);
  await expect(when).toHaveAttribute('datetime', gate.auditedAt);
  await expect(when).toHaveAttribute('title', /\d{4}/);
});

test('a pull request whose head nobody audited offers to audit it, and a cleared one passes', async ({ page }) => {
  const missing = evaluateMergeGate({ headSha: HEAD, head: null, base: null, decisions: new Map(), now });
  const box = await openPull(page, { available: true, pull: { number: 90, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true },
    gate: missing, enforcement: { available: true, policies: [] } });
  await expect(box).toHaveAttribute('data-state', 'missing');
  await expect(box.locator('.pr-gate-chip')).toHaveText('Not audited');
  await expect(box).toContainText('You have not audited feature/long');
  /* A head that is no branch this repository lists cannot be audited here, so it is not offered. */
  await expect(box.getByRole('button', { name: 'Audit this head' })).toHaveCount(0);
  await expect(box).toContainText('The Audit merge gate template in Governance does.');

  /* A decision in force clears the gate: the same finding, decided a false positive, no longer holds the merge. */
  const decided = new Map([[finding('a').id, { findingId: finding('a').id, rule: 'SEC-001', disposition: 'false-positive', reason: 'validated', expiresAt: null }]]);
  const cleared = evaluateMergeGate({ headSha: HEAD, head: kept([finding('a')]), base: kept([finding('a')]), decisions: decided, now });
  expect(cleared.blocking).toEqual([]);
  await page.unroute('**/api/repo/sandbox/demo/code-audit/gate**');
  await page.route('**/api/repo/sandbox/demo/code-audit/gate**', route => route.fulfill({ json: {
    available: true, pull: { number: 89, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true }, gate: cleared, enforcement: { available: true, policies: [] } } }));
  await page.locator('#prList .list-item').nth(1).click();
  await expect(page.locator('#prGate')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#prGate .pr-gate-chip')).toHaveText('Passes');
});

/*
 * A head whose audit is exact but incomplete is not "unreadable". The gate says
 * which kind of incomplete it is: an audit kept before audits recorded their
 * completeness is cured by auditing again, and offers to; a recorded gap
 * waits on an approval, and says so.
 */
test('a pull request whose audit is incomplete says why, and what clears it', async ({ page }) => {
  const legacy = kept([]);
  legacy.audit = { ...legacy.audit, analysisComplete: null };
  const unrecorded = evaluateMergeGate({ headSha: HEAD, head: legacy, base: null, decisions: new Map(), now });
  expect([unrecorded.state, unrecorded.evidence]).toEqual(['unavailable', 'unrecorded']);
  const box = await openPull(page, { available: true, pull: { number: 90, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true },
    gate: unrecorded, enforcement: { available: true, policies: [] } });
  await expect(box).toHaveAttribute('data-state', 'incomplete');
  await expect(box.locator('.pr-gate-chip')).toHaveText('Audit incomplete');
  await expect(box).toContainText(`Your audit of feature/long at ${HEAD.slice(0, 7)} was kept before audits recorded how complete they were.`);
  await expect(box).not.toContainText('could not be read');
  /* Auditing again is offered once the head is a branch this repository lists. */
  await page.evaluate(() => { document.querySelector('#branchSelect').add(new Option('feature/long', 'feature/long')); });
  await page.locator('#prList .list-item').first().click();
  await expect(page.locator('#prGate').getByRole('button', { name: 'Audit this head' })).toBeVisible();

  const partial = kept([]);
  partial.audit = { ...partial.audit, files: { complete: false } };
  const gap = evaluateMergeGate({ headSha: HEAD, head: partial, base: null, decisions: new Map(), now });
  expect([gap.state, gap.evidence]).toEqual(['unavailable', 'incomplete']);
  await page.unroute('**/api/repo/sandbox/demo/code-audit/gate**');
  await page.route('**/api/repo/sandbox/demo/code-audit/gate**', route => route.fulfill({ json: {
    available: true, pull: { number: 89, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true }, gate: gap, enforcement: { available: true, policies: [] } } }));
  await page.locator('#prList .list-item').nth(1).click();
  const second = page.locator('#prGate');
  await expect(second).toHaveAttribute('data-state', 'incomplete');
  await expect(second).toContainText('could not be completed: some files, findings or dependency answers are missing');
  await expect(second).toContainText('the merge waits on an approval');
  await expect(second.getByRole('button', { name: 'Audit this head' })).toHaveCount(0);

  /* What an incomplete audit did find still holds the merge, and the gate says there may be more. */
  const known = kept([finding('a')]);
  known.audit = { ...known.audit, files: { complete: false } };
  const held = evaluateMergeGate({ headSha: HEAD, head: known, base: null, decisions: new Map(), now });
  expect([held.state, held.complete]).toEqual(['current', false]);
  await page.unroute('**/api/repo/sandbox/demo/code-audit/gate**');
  await page.route('**/api/repo/sandbox/demo/code-audit/gate**', route => route.fulfill({ json: {
    available: true, pull: { number: 90, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true }, gate: held, enforcement: { available: true, policies: [] } } }));
  await page.locator('#prList .list-item').first().click();
  await expect(page.locator('#prGate')).toHaveAttribute('data-state', 'hold');
  await expect(page.locator('#prGate')).toContainText('Part of this audit could not be completed, so there may be more than this.');
});

/* Auditing the head again, from the gate: the audit opens on the pull request's branch and audits it, not the branch that was open. */
test('Audit this head audits the pull request\u2019s head on the Audit tab', async ({ page }) => {
  const legacy = kept([]);
  legacy.audit = { ...legacy.audit, analysisComplete: null };
  const unrecorded = evaluateMergeGate({ headSha: HEAD, head: legacy, base: null, decisions: new Map(), now });
  const asked = [];
  page.on('request', request => {
    const url = new URL(request.url());
    if (url.pathname === '/api/repo/sandbox/demo/code-audit' && !url.searchParams.get('run')) asked.push(url.searchParams.get('ref'));
  });
  await openPull(page, { available: true, pull: { number: 90, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true },
    gate: unrecorded, enforcement: { available: true, policies: [] } });
  await page.evaluate(() => { document.querySelector('#branchSelect').add(new Option('feature/long', 'feature/long')); });
  await page.locator('#prList .list-item').first().click();
  await page.locator('#prGate').getByRole('button', { name: 'Audit this head' }).click();
  await expect(page.locator('#tab-audit')).toHaveClass(/active/);
  await expect.poll(() => asked).toEqual(['feature/long']);
  await expect(page.locator('#branchSelect')).toHaveValue('feature/long');
});

/* Where this deployment does not offer the code audit, the gate is neither read nor shown. */
test('no audit gate where the code audit is not offered', async ({ page }) => {
  const gate = evaluateMergeGate({ headSha: HEAD, head: kept([]), base: kept([]), decisions: new Map(), now });
  const asked = [];
  page.on('request', request => { if (request.url().includes('/code-audit/gate')) asked.push(request.url()); });
  await openPull(page, { available: true, pull: { number: 90, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true }, gate,
    enforcement: { available: true, policies: [] } }, { demote: ['code-audit'] });
  await expect(page.locator('#prDetail')).toContainText('Pull request 90');
  await expect(page.locator('#prGate')).toBeHidden();
  expect(asked).toEqual([]);
});

/* A pull request no longer open has no gate: nothing is read for it, and the gate's place stays hidden. */
test('a closed pull request has no audit gate', async ({ page }) => {
  const gate = evaluateMergeGate({ headSha: HEAD, head: kept([]), base: kept([]), decisions: new Map(), now });
  const asked = [];
  page.on('request', request => { if (request.url().includes('/code-audit/gate')) asked.push(new URL(request.url()).searchParams.get('pull')); });
  const box = await openPull(page, { available: true, pull: { number: 90, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true }, gate,
    enforcement: { available: true, policies: [] } });
  await expect(box).toHaveAttribute('data-state', 'pass');
  /* Routed after the repository's own answers, so this one is the answer for #88. */
  await page.route('**/api/repo/sandbox/demo/pulls/88', route => route.fulfill({ json: { number: 88, title: 'Merged pull request 88', body: '', state: 'closed', draft: false, merged: true,
    head: 'feature/long', base: 'main', user: 'maya', additions: 1, deletions: 1, changed_files: 1 } }));
  await page.locator('#prList .list-item').nth(2).click();
  await expect(page.locator('#prDetail')).toContainText('Merged pull request 88');
  await expect(page.locator('#prGate')).toBeHidden();
  expect(asked).toEqual(['90']);
});

/*
 * Back on the pull requests after auditing the head from the gate, the gate
 * says what that audit found: it is read again, not left saying the head was
 * never audited.
 */
test('the gate is read again when the pull requests are shown again after auditing the head', async ({ page }) => {
  const missing = evaluateMergeGate({ headSha: HEAD, head: null, base: null, decisions: new Map(), now });
  const passing = evaluateMergeGate({ headSha: HEAD, head: kept([]), base: kept([]), decisions: new Map(), now });
  expect([missing.state, passing.state, passing.blocking]).toEqual(['missing', 'current', []]);
  let audited = false;
  const pull = { number: 90, head: 'feature/long', base: 'main', headSha: HEAD, fork: false, open: true };
  const asked = [];
  page.on('request', request => { if (request.url().includes('/code-audit/gate')) asked.push(audited); });
  await openPull(page, { available: true, pull, gate: missing, enforcement: { available: true, policies: [] } });
  await page.unroute('**/api/repo/sandbox/demo/code-audit/gate**');
  await page.route('**/api/repo/sandbox/demo/code-audit/gate**', route => route.fulfill({ json: { available: true, pull, gate: audited ? passing : missing, enforcement: { available: true, policies: [] } } }));
  await page.evaluate(() => { document.querySelector('#branchSelect').add(new Option('feature/long', 'feature/long')); });
  await page.locator('#prList .list-item').first().click();
  await expect(page.locator('#prGate')).toHaveAttribute('data-state', 'missing');
  await page.locator('#prGate').getByRole('button', { name: 'Audit this head' }).click();
  await expect(page.locator('#tab-audit')).toHaveClass(/active/);
  audited = true;
  const tab = page.locator('.tab[data-tab="pulls"]');
  if (await tab.isVisible()) await tab.click();
  else {
    await page.locator('#bottomNav button[data-nav="more"]').click();
    await page.locator('.sheet-item[data-act="pulls"]').click();
  }
  await expect(page.locator('#tab-pulls')).toHaveClass(/active/);
  await expect(page.locator('#prGate')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#prGate .pr-gate-chip')).toHaveText('Passes');
  await expect(page.locator('#prGate').getByRole('button', { name: 'Audit this head' })).toHaveCount(0);
  expect(asked.filter(Boolean)).toHaveLength(1);
});

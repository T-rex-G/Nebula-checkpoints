'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

/* Without this the page can run a cached app.js and measure yesterday's code. */
test.use({ serviceWorkers: 'block' });

/*
 * A batch belongs to where it was queued: the account, the repository and
 * the branch.
 *
 * The page kept a batch's files when the account changed or the repository
 * was opened again, with their cards gone, and went on offering them: the
 * next account to open the repository committed the last reader's files as
 * its own. A branch changed meanwhile had the batch land on the branch now
 * open, against a plan made for the one it was queued on. A file queued
 * while a commit was under way was dropped unsent as the commit finished; a
 * blob that failed left every card saying it was still uploading; and
 * switching the mode for the next files hid a batch still waiting. Leaving
 * the page with a batch waiting now asks first, as it does for changes.
 */

const SWITCHED_ME = {
  login: 'second-github', name: 'Second Account', avatar: '', provider: 'github', authMethod: 'token',
  offlineCacheScope: 'second-account-scope-0123456789',
  caps: { prs: true, issues: true, releases: true, actions: true, lfs: true, tm: true, batch: true, search: true, notif: true, compare: true }
};
const BRANCHES = [{ name: 'main', protected: false, sha: 'a'.repeat(40) }, { name: 'dev', protected: false, sha: 'c'.repeat(40) }];

/* The repository opened at its upload screen, with the writes it is sent kept: blobs by path, commits by body. */
async function openUploads(page, { branches = null } = {}) {
  const sent = { blobs: [], commits: [], trees: 0, rates: 0 };
  page.on('request', request => {
    const { pathname } = new URL(request.url());
    if (pathname === '/api/repo/sandbox/demo/tree') sent.trees += 1;
    if (pathname === '/api/rate') sent.rates += 1;
  });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  if (branches) {
    await page.route('**/api/repo/sandbox/demo', route => (route.request().method() === 'GET'
      ? route.fulfill({ json: { full_name: 'sandbox/demo', private: true, default_branch: branches[0].name, homepage: null, branches } })
      : route.fallback()));
  }
  await page.route('**/api/repo/sandbox/demo/blob?**', route => {
    sent.blobs.push(new URL(route.request().url()).searchParams.get('path'));
    return route.fulfill({ json: { ok: true, sha: 'f'.repeat(40) } });
  });
  await page.route('**/api/repo/sandbox/demo/batch', route => {
    sent.commits.push(route.request().postDataJSON());
    return route.fulfill({ json: { ok: true, commit: 'd'.repeat(40) } });
  });
  await page.route('**/api/repo/sandbox/demo/upload?**', route => route.fulfill({ json: { ok: true, commit: 'e'.repeat(40), strategy: 'git-data-api' } }));
  await page.goto('/');
  await ui.enterRepositories(page);
  await page.locator('.repo-card').first().click();
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'upload');
  return sent;
}

/* Files chosen with the picker, in the mode chosen first. */
async function pick(page, names, mode = 'batch') {
  await page.locator(`#uploadMode [data-v="${mode}"]`).click();
  await page.evaluate(names => {
    const transfer = new DataTransfer();
    for (const name of names) transfer.items.add(new File([`contents of ${name}\n`], name, { type: 'text/plain' }));
    const picker = document.querySelector('#filePicker');
    picker.files = transfer.files;
    picker.dispatchEvent(new Event('change', { bubbles: true }));
  }, names);
}

/* Every toast the page shows, kept as it is added: a toast fades in seconds, and a long commit can outlast it. */
async function recordToasts(page) {
  await page.addInitScript(() => {
    window.__toasts = [];
    new MutationObserver(records => {
      for (const record of records) {
        for (const node of record.addedNodes) if (node.classList && node.classList.contains('toast')) window.__toasts.push(node.textContent);
      }
    }).observe(document, { childList: true, subtree: true });
  });
}
const toasts = page => page.evaluate(() => window.__toasts);

/*
 * The journeys through an account change, a repository opened again, a
 * branch and back, or a hundred files take many steps, each slower on a
 * loaded runner; they are given three times the usual time (test.slow).
 */

/* The page closed as a reader leaves it; whether it asked first. */
async function leaves(page) {
  let asked = false;
  page.on('dialog', dialog => { if (dialog.type() === 'beforeunload') asked = true; return dialog.accept(); });
  const closed = page.waitForEvent('close');
  await page.close({ runBeforeUnload: true });
  await closed;
  return asked;
}

async function switchAccount(page) {
  let switched = false;
  await page.route('**/api/me', route => (switched ? route.fulfill({ json: SWITCHED_ME }) : route.fallback()));
  await page.route('**/api/accounts', route => route.fulfill({ json: { active: 0, accounts: [
    { login: 'alpha-tester', provider: 'github' }, { login: 'second-github', provider: 'github' }
  ] } }));
  await page.route('**/api/accounts/switch-idx', route => { switched = true; return route.fulfill({ json: { ok: true, login: 'second-github' } }); });
  await ui.rail(page, 'overview');
  await ui.button(page, 'Accounts').click();
  await ui.dialog(page, 'Accounts').getByRole('button', { name: 'Switch' }).click();
  await expect(page.locator('.toast').filter({ hasText: 'Switched to second-github' })).toBeVisible();
}

async function reopen(page) {
  await ui.rail(page, 'overview');
  const repos = await ui.enterRepositories(page);
  await repos.locator('.repo-card').first().click();
  await expect(page.locator('#page-work')).toHaveClass(/active/);
  await ui.openTab(page, 'upload');
}

test('a batch queued by one account is never offered to, or sent as, the next', async ({ page }) => {
  test.slow();
  const sent = await openUploads(page);
  await pick(page, ['one.txt']);
  await expect(page.locator('#batchInfo')).toHaveText('1 file ready \u2014 will land as one commit on main');
  await switchAccount(page);
  await reopen(page);
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/demo');
  await expect(page.locator('#batchBar')).toBeHidden();
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  expect([sent.blobs, sent.commits]).toEqual([[], []]);
});

test('a batch is let go with the account it was queued by, and leaving then asks nothing', async ({ page }) => {
  test.slow();
  await openUploads(page);
  await pick(page, ['one.txt']);
  await expect(page.locator('#batchBar')).toBeVisible();
  await switchAccount(page);
  expect(await leaves(page)).toBe(false);
});

test('a batch is let go with the cards it was shown on when the repository is opened again', async ({ page }) => {
  test.slow();
  const sent = await openUploads(page);
  await pick(page, ['one.txt', 'two.txt']);
  await expect(page.locator('#batchInfo')).toContainText('2 files ready');
  await reopen(page);
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  await expect(page.locator('#batchBar')).toBeHidden();
  expect(await leaves(page)).toBe(false);
  expect([sent.blobs, sent.commits]).toEqual([[], []]);
});

test('leaving the page with a batch waiting asks first', async ({ page }) => {
  await openUploads(page);
  await pick(page, ['one.txt']);
  await expect(page.locator('#batchBar')).toBeVisible();
  expect(await leaves(page)).toBe(true);
});

test('a batch waits for the branch it was queued on: named there, committed only there, and not mixed with another branch\u2019s files', async ({ page }) => {
  test.slow();
  const sent = await openUploads(page, { branches: BRANCHES });
  await pick(page, ['one.txt']);
  await expect(page.locator('#batchInfo')).toHaveText('1 file ready \u2014 will land as one commit on main');
  await page.locator('#branchSelect').selectOption('dev');
  await expect(page.locator('#batchInfo')).toHaveText('1 file ready \u2014 will land as one commit on main');
  await page.locator('#batchCommitBtn').click();
  await expect(page.locator('.toast.err').last()).toContainText('Return to sandbox/demo on main, as the account that queued them, to commit these files.');
  await pick(page, ['two.txt']);
  const waits = 'A batch of 1 file waits to be committed to sandbox/demo on main: commit it there first.';
  await expect(ui.dialog(page, "1 of 1 didn't upload")).toContainText(`two.txt \u2014 ${waits}`);
  await page.locator('#modalCancel').click();
  const refused = page.locator('#uploadQueue .uq-item.error');
  await expect(refused.locator('.uq-name')).toHaveText('two.txt');
  await expect(refused.locator('.uq-status')).toHaveText(`\u2717 ${waits}`);
  expect([sent.blobs, sent.commits]).toEqual([[], []]);
  await page.locator('#branchSelect').selectOption('main');
  await page.locator('#batchCommitBtn').click();
  await expect(page.locator('.toast.ok').last()).toContainText('\u2726 1 file landed as one commit');
  expect(sent.blobs).toEqual(['one.txt']);
  expect(sent.commits.map(body => [body.branch, body.expectedHeadSha, body.message, body.ops.map(op => op.path)])).toEqual([['main', 'a'.repeat(40), 'Sync 1 file via Nebulaverse-X', ['one.txt']]]);
  /* Back on dev, the refused file retried starts that branch's own batch. */
  await page.locator('#branchSelect').selectOption('dev');
  await refused.getByRole('button', { name: 'Retry two.txt', exact: true }).click();
  await expect(page.locator('#batchInfo')).toHaveText('1 file ready \u2014 will land as one commit on dev');
  await page.locator('#batchCommitBtn').click();
  await expect(page.locator('#uploadQueue .uq-item').filter({ hasText: 'two.txt' }).locator('.uq-status')).toHaveText('\u2726 Committed in ddddddd (one atomic commit)');
  expect(sent.commits.map(body => [body.branch, body.expectedHeadSha, body.ops.map(op => op.path)]).slice(1)).toEqual([['dev', 'c'.repeat(40), ['two.txt']]]);
});

test('files queued while a commit is under way wait for the next one', async ({ page }) => {
  const sent = await openUploads(page);
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route('**/api/repo/sandbox/demo/batch', async route => {
    sent.commits.push(route.request().postDataJSON());
    if (sent.commits.length === 1) await held;
    return route.fulfill({ json: { ok: true, commit: `${sent.commits.length}`.repeat(40) } });
  });
  await pick(page, ['one.txt']);
  await page.locator('#batchCommitBtn').click();
  await expect.poll(() => sent.commits.length).toBe(1);
  await expect(page.locator('#batchCommitBtn')).toBeDisabled();
  await pick(page, ['late.txt']);
  await expect(page.locator('#uploadQueue .uq-item').filter({ hasText: 'late.txt' }).locator('.uq-status')).toHaveText('Queued for the batch commit.');
  const trees = sent.trees;
  release();
  await expect(page.locator('#uploadQueue .uq-item').filter({ hasText: 'one.txt' }).locator('.uq-status')).toHaveText('\u2726 Committed in 1111111 (one atomic commit)');
  await expect(page.locator('#batchInfo')).toHaveText('1 file ready \u2014 will land as one commit on main');
  await expect.poll(() => sent.trees, { message: 'the tree read again once the commit landed' }).toBeGreaterThan(trees);
  await page.locator('#uploadMsg').fill('Add the late file');
  await page.locator('#batchCommitBtn').click();
  await expect(page.locator('#uploadQueue .uq-item').filter({ hasText: 'late.txt' }).locator('.uq-status')).toHaveText('\u2726 Committed in 2222222 (one atomic commit)');
  expect(sent.commits.map(body => [body.ops.map(op => op.path), body.message, body.expectedHeadSha])).toEqual([
    [['one.txt'], 'Sync 1 file via Nebulaverse-X', 'a'.repeat(40)],
    [['late.txt'], 'Add the late file', '1'.repeat(40)]
  ]);
  await expect(page.locator('#batchBar')).toBeHidden();
});

test('a blob that fails leaves the batch waiting, said on each card, and a second press lands it', async ({ page }) => {
  const sent = await openUploads(page);
  let failing = true;
  await page.route('**/api/repo/sandbox/demo/blob?**', route => {
    if (failing) return route.abort('failed');
    sent.blobs.push(new URL(route.request().url()).searchParams.get('path'));
    return route.fulfill({ json: { ok: true, sha: 'f'.repeat(40) } });
  });
  await pick(page, ['one.txt', 'two.txt']);
  await page.locator('#batchCommitBtn').click();
  await expect(page.locator('.toast.err').last()).toContainText('Batch failed: network error');
  await expect(page.locator('#uploadQueue .uq-status')).toHaveText(Array(2).fill('Not committed: network error \u2014 commit again to retry.'));
  await expect(page.locator('#batchCommitBtn')).toBeEnabled();
  await expect(page.locator('#batchInfo')).toContainText('2 files ready');
  failing = false;
  await page.locator('#batchCommitBtn').click();
  await expect(page.locator('.toast.ok').last()).toContainText('\u2726 2 files landed as one commit');
  expect(sent.blobs).toEqual(['one.txt', 'two.txt']);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(2);
  for (const fill of await page.locator('#uploadQueue .uq-fill').all()) await expect(fill).toHaveAttribute('style', /width: 100%/);
});

test('a batch waiting is offered whatever mode the next files are queued in', async ({ page }) => {
  await openUploads(page);
  await pick(page, ['one.txt']);
  await expect(page.locator('#batchBar')).toBeVisible();
  await pick(page, ['alone.txt'], 'single');
  await expect(page.locator('#uploadQueue .uq-item').filter({ hasText: 'alone.txt' })).toHaveClass(/done/);
  await expect(page.locator('#batchBar')).toBeVisible();
  await expect(page.locator('#batchInfo')).toHaveText('1 file ready \u2014 will land as one commit on main');
});

/*
 * A queue past the most one commit carries asks first -- on a branch whose
 * name carries markup, named as text -- lands in parts, and a part refused
 * leaves the rest waiting, said on their cards, the tree read again for what
 * landed and the rate only once all of it has.
 */
test('a queue past the most one commit carries asks first, lands in parts, and a part refused leaves the rest waiting', async ({ page }) => {
  test.slow();
  const branch = 'rel<b>1</b>';
  await recordToasts(page);
  const sent = await openUploads(page, { branches: [{ name: branch, protected: false, sha: 'a'.repeat(40) }] });
  let refuse = true;
  await page.route('**/api/repo/sandbox/demo/batch', route => {
    sent.commits.push(route.request().postDataJSON());
    if (sent.commits.length === 2 && refuse) return route.fulfill({ status: 409, json: { error: 'The branch moved' } });
    return route.fulfill({ json: { ok: true, commit: `${sent.commits.length}`.repeat(40) } });
  });
  const names = Array.from({ length: 101 }, (_, i) => `f${String(i).padStart(3, '0')}.txt`);
  await pick(page, names);
  await expect(page.locator('#batchInfo')).toHaveText(`101 files ready \u2014 more than 100 per commit, so this will land as 2 commits on ${branch}`, { timeout: 20000 });
  await expect(page.locator('#batchCommitBtn')).toHaveText('Commit in 2 parts \u2726');
  const rates = sent.rates;
  await page.locator('#batchCommitBtn').click();
  const ask = ui.dialog(page, 'More than one commit');
  await expect(ask.locator('#modalBody b.mono')).toHaveText(branch);
  await expect(ask.locator('#modalBody b.mono b')).toHaveCount(0);
  await expect(page.locator('#modalOk')).toHaveText('Commit in 2 parts');
  const trees = sent.trees;
  await page.locator('#modalOk').click();
  await expect(page.locator('#uploadQueue .uq-item').filter({ hasText: 'f100.txt' }).locator('.uq-status')).toHaveText('Not committed: The branch moved \u2014 commit again to retry.', { timeout: 30000 });
  await expect(page.locator('#uploadQueue .done')).toHaveCount(100);
  expect(await toasts(page)).toContain('Error: Batch stopped after 1 of 2 commits: The branch moved');
  await expect(page.locator('#batchInfo')).toHaveText(`1 file ready \u2014 will land as one commit on ${branch}`);
  await expect.poll(() => sent.trees).toBeGreaterThan(trees);
  expect(sent.rates).toBe(rates);
  expect(sent.commits.map(body => [body.branch, body.message, body.ops.length, body.expectedHeadSha])).toEqual([
    [branch, 'Sync 101 files via Nebulaverse-X (part 1 of 2)', 100, 'a'.repeat(40)],
    [branch, 'Sync 101 files via Nebulaverse-X (part 2 of 2)', 1, '1'.repeat(40)]
  ]);
  refuse = false;
  await page.locator('#batchCommitBtn').click();
  await expect(page.locator('#uploadQueue .done')).toHaveCount(101);
  await expect.poll(() => toasts(page)).toContain('Success: \u2726 1 file landed as one commit');
  await expect.poll(() => sent.rates).toBeGreaterThan(rates);
  await expect(page.locator('#batchBar')).toBeHidden();
});

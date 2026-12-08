'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');

test.use({ serviceWorkers: 'block' });

/*
 * A pull request's and an issue's detail offer what writes -- merging,
 * reviewing, commenting, closing -- as the page's capabilities decide, like
 * every other write control: where the server has said pull requests or
 * issues cannot be written here, the detail is read and nothing in it
 * writes; where they can, each offers its writes.
 */

const now = new Date().toISOString();

/* The sandbox's pull requests and issues, each detail answering its comments; every write logged. */
async function sandbox(page, scenario = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...scenario });
  const writes = [];
  await page.route(/\/api\/repo\/sandbox\/demo\/(issues(\/\d+(\/comments)?)?|pulls\/\d+\/(reviews|merge))(\?.*)?$/, async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (request.method() !== 'GET') {
      writes.push(`${request.method()} ${url.pathname}`);
      return route.fulfill({ json: { ok: true } });
    }
    if (url.pathname.endsWith('/issues')) {
      return route.fulfill({ json: [{ number: 1, title: 'Issue 1', state: 'open', user: 'u', comments: 1, updated_at: now, labels: [] }] });
    }
    const number = Number(/\/issues\/(\d+)$/.exec(url.pathname)[1]);
    return route.fulfill({ json: { number, title: `Issue ${number}`, state: 'open', user: 'maya', created_at: now, body: `About **${number}**`,
      comments: [{ user: 'jon', body: `A comment on **${number}**`, created_at: now }] } });
  });
  return writes;
}
async function openPull(page) {
  await page.goto('/#/sandbox/demo@main/pulls');
  await page.locator('#prList .list-item').first().locator('.li-head').click();
  await expect(page.locator('#prDetail .detail-title')).not.toBeEmpty();
  await expect(page.locator('#prComments .comment-body')).toContainText('A comment on');
  return page.locator('#prDetail');
}
async function openIssue(page) {
  await page.goto('/#/sandbox/demo@main/issues');
  await page.locator('#issueList .list-item').first().locator('.li-head').click();
  await expect(page.locator('#issueDetail .detail-title')).toHaveText('Issue 1');
  return page.locator('#issueDetail');
}
test('where pull requests cannot be written, a pull request\'s detail is read and offers nothing that writes', async ({ page }) => {
  await sandbox(page, { demote: ['pulls.write'] });
  const detail = await openPull(page);
  await expect(detail.locator('.detail-title')).not.toBeEmpty();
  await expect(detail.getByRole('button', { name: 'Close' })).toBeVisible();
  await expect(detail.getByRole('button', { name: /merge|Approve|Request changes|Comment/i })).toHaveCount(0);
  await expect(detail.locator('#prNewComment')).toBeHidden();
  await expect(detail.getByText('Add a comment')).toBeHidden();
  /* No badge stands in for what is not offered. */
  await expect(detail).not.toContainText(/\b(?:Experimental|Unavailable)\b/);
});

test('where issues cannot be written, an issue\'s detail is read and offers nothing that writes', async ({ page }) => {
  await sandbox(page, { demote: ['issues.write'] });
  const detail = await openIssue(page);
  await expect(detail.locator('#issComments .comment-body')).toContainText('A comment on');
  await expect(detail.getByRole('button', { name: 'Close', exact: true })).toBeVisible();
  await expect(detail.getByRole('button', { name: /Comment|Close issue|Reopen issue/ })).toHaveCount(0);
  await expect(detail.locator('#issNewComment')).toBeHidden();
  await expect(detail).not.toContainText(/\b(?:Experimental|Unavailable)\b/);
});

test('where they can be written, each detail offers its writes', async ({ page }) => {
  await sandbox(page);
  const pull = await openPull(page);
  for (const name of ['Merge', 'Squash & merge', 'Rebase & merge', '\u2713 Approve', 'Request changes', 'Comment \u2726']) {
    await expect(pull.getByRole('button', { name, exact: true })).toBeEnabled();
  }
  await expect(pull.locator('#prNewComment')).toBeEditable();
  /* The comment box held together sits where it did: 14 pixels below the comments, its label at its top. */
  const gap = (box, comments) => box.evaluate((el, above) => {
    const compose = el.querySelector('.detail-compose').getBoundingClientRect();
    const label = el.querySelector('.detail-compose .field-label').getBoundingClientRect();
    return [Math.round(compose.top - el.querySelector(above).getBoundingClientRect().bottom), Math.round(label.top - compose.top)];
  }, comments);
  expect(await gap(pull, '#prComments')).toEqual([14, 0]);
  const issue = await openIssue(page);
  for (const name of ['Comment \u2726', 'Close issue']) await expect(issue.getByRole('button', { name, exact: true })).toBeEnabled();
  await expect(issue.locator('#issNewComment')).toBeEditable();
  expect(await gap(issue, '#issComments')).toEqual([14, 0]);
});

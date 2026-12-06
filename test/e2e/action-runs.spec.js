'use strict';

const { test, expect } = require('@playwright/test');
const AxeBuilder = require('@axe-core/playwright').default;
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const { mockMediumRepo } = require('./medium-repo-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The workflow runs where a reader meets them: a re-run asked once
 * however often it is pressed while the first is on its way; the list of a
 * repository left, answered late, not drawn over the one opened since, nor
 * its re-run sent there; no Re-run where runs cannot be re-run, a
 * provider's page opened apart; and the runs readable in every theme.
 */

async function actions(page, scenario = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', ...scenario });
  await mockMediumRepo(page);
}
const runs = page => page.locator('#actionsList .run-item');

test('a re-run is asked once, however often it is pressed while it is on its way', async ({ page }) => {
  await actions(page);
  const posts = [];
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route(url => /\/actions\/\d+\/rerun$/.test(new URL(url).pathname), async route => {
    posts.push(new URL(route.request().url()).pathname);
    if (posts.length === 1) await held;
    return route.fulfill({ json: { ok: true } });
  });
  await page.goto('/#/sandbox/demo@main/actions');
  const run = runs(page).nth(2);
  await run.locator('.run-toggle').click();
  const rerun = run.getByRole('button', { name: 'Re-run', exact: true });
  await rerun.click();
  await rerun.click();
  await rerun.click();
  await expect(rerun).toHaveAttribute('aria-busy', 'true');
  await page.waitForTimeout(300);
  expect(posts).toEqual(['/api/repo/sandbox/demo/actions/1002/rerun']);
  release();
  await expect(page.locator('.toast.ok').filter({ hasText: 'Re-run requested' })).toHaveCount(1);
  await expect(rerun).not.toHaveAttribute('aria-busy', 'true');
  await expect(rerun).toBeFocused();
  await rerun.click();
  await expect.poll(() => posts.length).toBe(2);
});

/*
 * The way to a section shown: the desk's tabs or the phone's navigation. Right
 * after a repository opens, its sections wait on what it offers, and a tab
 * looked for in that moment is not yet there.
 */
const tabsShown = page => expect(page.locator('#deskTabs .tab[data-tab="actions"], #bottomNav').filter({ visible: true }).first()).toBeVisible();

/* A second repository, sandbox/other, with one run of its own; sandbox/demo's first reading of its runs held until released. */
async function twoRepositories(page) {
  const now = new Date().toISOString();
  await page.route(url => url.pathname === '/api/repos', route => (route.request().method() === 'GET' ? route.fulfill({ json: [
    { full_name: 'sandbox/demo', name: 'demo', owner: 'sandbox', private: true, description: 'one', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now },
    { full_name: 'sandbox/other', name: 'other', owner: 'sandbox', private: true, description: 'two', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now }] }) : route.fallback()));
  await page.route('**/api/repo/sandbox/other', route => route.fulfill({ json: { full_name: 'sandbox/other', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: false, sha: 'c'.repeat(40) }] } }));
  const asked = [];
  await page.route('**/api/repo/sandbox/other/**', route => {
    const { pathname } = new URL(route.request().url());
    asked.push([route.request().method(), pathname]);
    if (pathname.endsWith('/actions')) return route.fulfill({ json: [{ id: 7, name: 'Other CI', status: 'completed', conclusion: 'success', branch: 'fix/<b>bold</b>', event: 'push', sha: '7'.repeat(40), created_at: now, html_url: 'https://github.com/sandbox/other/actions/runs/7', number: 7 }] });
    return route.fulfill({ json: [] });
  });
  let release;
  const held = new Promise(resolve => { release = resolve; });
  let first = true;
  await page.route(url => url.pathname === '/api/repo/sandbox/demo/actions', async route => {
    if (first) { first = false; await held; }
    return route.fallback();
  });
  await page.goto('/#/sandbox/demo@main/actions');
  await expect(page.locator('#actionsList .skeleton').first()).toBeVisible();
  await page.getByRole('button', { name: 'Back to repositories' }).click();
  await ui.screen(page, 'repos').waitFor();
  await page.locator('.repo-card', { hasText: 'sandbox/other' }).click();
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/other');
  await tabsShown(page);
  return { asked, release };
}

test('the runs of a repository left, answered late, are not drawn over the one opened since', async ({ page }) => {
  await actions(page);
  const { asked, release } = await twoRepositories(page);
  await ui.openTab(page, 'actions');
  await expect(runs(page)).toHaveCount(1);
  release();
  await page.waitForTimeout(1000);
  await expect(page.locator('#actionsList .li-title')).toHaveText(['Other CI']);
  /* Its words are text: a branch named with markup is shown as named. */
  await expect(runs(page).first().locator('.li-meta .mono').first()).toHaveText('fix/<b>bold</b>');
  await expect(runs(page).first().locator('.li-meta b')).toHaveCount(0);
  /* Its own run's re-run goes to its own repository. */
  await runs(page).first().locator('.run-toggle').click();
  await runs(page).first().getByRole('button', { name: 'Re-run', exact: true }).click();
  await expect.poll(() => asked.filter(([method]) => method === 'POST').map(([, path]) => path)).toEqual(['/api/repo/sandbox/other/actions/7/rerun']);
});

test('the runs of a repository left, answered while the next is open elsewhere, are not what its Actions show', async ({ page }) => {
  await actions(page);
  const { release } = await twoRepositories(page);
  release();
  await page.waitForTimeout(1000);
  await ui.openTab(page, 'actions');
  await expect(page.locator('#actionsList .li-title')).toHaveText(['Other CI']);
});

test('the runs, opened again within half a minute, are answered from memory; Refresh over them asks again', async ({ page }) => {
  await actions(page);
  let asked = 0;
  page.on('request', request => { if (new URL(request.url()).pathname === '/api/repo/sandbox/demo/actions') asked += 1; });
  await page.goto('/#/sandbox/demo@main/actions');
  await expect(runs(page)).toHaveCount(25);
  expect(asked).toBe(1);
  /* The repository left and opened again: its runs drawn afresh from what was kept. */
  await page.getByRole('button', { name: 'Back to repositories' }).click();
  await ui.screen(page, 'repos').waitFor();
  await page.locator('.repo-card', { hasText: 'sandbox/demo' }).click();
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/demo');
  await tabsShown(page);
  await ui.openTab(page, 'actions');
  await expect(runs(page)).toHaveCount(25);
  await page.waitForTimeout(500);
  expect(asked).toBe(1);
  await page.locator('#actionsRefreshBtn').click();
  await expect.poll(() => asked).toBe(2);
  await expect(runs(page)).toHaveCount(25);
});

test('a run opened at the foot of the screen is brought into view, below the bars', async ({ page }) => {
  await actions(page);
  await page.goto('/#/sandbox/demo@main/actions');
  await expect(runs(page)).toHaveCount(25);
  const run = runs(page).nth(20);
  await run.locator('.run-toggle').evaluate(el => el.scrollIntoView({ block: 'end' }));
  await run.locator('.run-toggle').click();
  await expect(run.locator('.detail-actions')).toBeVisible();
  await expect.poll(() => run.locator('.run-jobs').evaluate(box => {
    const top = box.getBoundingClientRect().top;
    const bars = [...document.querySelectorAll('.topbar')].filter(bar => bar.offsetParent !== null);
    const below = bars.length ? Math.max(...bars.map(bar => bar.getBoundingClientRect().bottom)) : 0;
    return top >= below - 1 && top < innerHeight - 120;
  })).toBe(true);
});

test('where runs cannot be re-run here, a run offers no Re-run, and its provider\u2019s page opens apart', async ({ page }) => {
  await actions(page, { demote: ['workflows.rerun'] });
  await page.goto('/#/sandbox/demo@main/actions');
  const run = runs(page).nth(2);
  await expect(run.locator('.li-meta span').last()).toHaveText(/ago$|just now|\//);
  await run.locator('.run-toggle').click();
  await expect(run.locator('.detail-actions')).toBeVisible();
  await expect(run.getByRole('button', { name: 'Re-run', exact: true })).toHaveCount(0);
  await page.context().route('https://github.com/**', route => route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>provider</title>' }));
  const popup = page.waitForEvent('popup');
  await run.getByRole('button', { name: 'Open on the provider', exact: true }).click();
  const opened = await popup;
  await opened.waitForURL('https://github.com/sandbox/demo/actions/runs/1002');
  expect(await opened.evaluate(() => window.opener)).toBeNull();
});

test('the runs read in every theme, a run open', async ({ page }) => {
  await actions(page);
  await page.goto('/#/sandbox/demo@main/actions');
  await runs(page).nth(2).locator('.run-toggle').click();
  await expect(runs(page).nth(2).locator('.detail-actions')).toBeVisible();
  for (const design of ['', 'obsidian']) {
    for (const theme of ['dark', 'light']) {
      await page.evaluate(([d, t]) => { document.documentElement.dataset.theme = t; if (d) document.documentElement.dataset.design = d; else delete document.documentElement.dataset.design; }, [design, theme]);
      const result = await new AxeBuilder({ page }).include('#tab-actions').withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
      expect(result.violations.map(v => [v.id, v.nodes.map(n => n.target.join(' '))]), `${design || 'nebula'} ${theme}`).toEqual([]);
    }
  }
});

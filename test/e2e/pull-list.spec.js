'use strict';

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * The pull request list where a reader meets it: each row's head a button
 * that opens the detail under it, by keyboard as by pointer, and Close
 * giving focus back to it; the list and the detail belonging to the state,
 * pull request and repository they were read for; and the detail kept on
 * the page whatever empties the list, so the next repository's pull
 * requests list and open.
 */

const now = new Date().toISOString();
const pull = (number, title, extra = {}) => ({ number, title, state: 'open', draft: false, merged: false, user: 'u', head: `h${number}`, base: 'main', updated_at: now, ...extra });
const titles = page => page.locator('#prList .li-title').allTextContents();

async function twoRepositories(page, otherPulls = [pull(9, 'In other')]) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => url.pathname === '/api/repos', route => (route.request().method() === 'GET' ? route.fulfill({ json: [
    { full_name: 'sandbox/demo', name: 'demo', owner: 'sandbox', private: true, description: 'one', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now },
    { full_name: 'sandbox/other', name: 'other', owner: 'sandbox', private: true, description: 'two', language: 'JavaScript', stars: 0, forks: 0, pushed_at: now }
  ] }) : route.fallback()));
  await page.route('**/api/repo/sandbox/other', route => route.fulfill({ json: { full_name: 'sandbox/other', private: true, default_branch: 'main', homepage: null, branches: [{ name: 'main', protected: false, sha: 'd'.repeat(40) }] } }));
  await page.route('**/api/repo/sandbox/other/**', route => {
    const { pathname } = new URL(route.request().url());
    if (pathname.endsWith('/pulls')) return route.fulfill({ json: otherPulls });
    if (/\/pulls\/9$/.test(pathname)) return route.fulfill({ json: { ...pull(9, 'Other detail', { state: 'closed' }), files: [] } });
    if (pathname.endsWith('/tree')) return route.fulfill({ json: [] });
    return route.fulfill({ json: {} });
  });
}
async function openRepository(page, name) {
  if (!(await ui.screen(page, 'repos').isVisible())) {
    if (await page.getByRole('button', { name: 'Back to repositories' }).isVisible()) {
      await page.getByRole('button', { name: 'Back to repositories' }).click();
      await ui.screen(page, 'repos').waitFor();
    } else await ui.enterRepositories(page);
  }
  await page.locator('.repo-card', { hasText: name }).click();
  await page.locator('#page-work.active').waitFor();
  await expect(page.locator('#workRepoName')).toHaveText(name);
}

test('a pull request\'s head is a button that opens its detail by keyboard, and Close gives focus back to it', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/pulls');
  const head = page.locator('#prList .list-item').first().locator('.li-head');
  await expect(head).toHaveAttribute('role', 'button');
  await expect(head).toHaveAttribute('aria-expanded', 'false');
  await expect(head).toHaveAttribute('aria-controls', 'prDetail');
  await head.focus();
  await page.keyboard.press('Enter');
  await expect(head).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator('#prDetail .detail-title')).not.toBeEmpty();
  await page.locator('#prCloseDetail').click();
  await expect(page.locator('#prDetail')).toBeHidden();
  await expect(head).toBeFocused();
  await expect(head).toHaveAttribute('aria-expanded', 'false');
  await page.keyboard.press('Space');
  await expect(page.locator('#prDetail')).toBeVisible();
});

test('the list of the state chosen last is the one shown, whichever answer arrives last', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route('**/api/repo/sandbox/demo/pulls?**', async route => {
    const state = new URL(route.request().url()).searchParams.get('state');
    if (state === 'closed') { await held; return route.fulfill({ json: [pull(7, 'Closed one', { state: 'closed' })] }); }
    if (state === 'all') return route.fulfill({ json: [pull(8, 'Every one')] });
    return route.fallback();
  });
  await page.goto('/#/sandbox/demo@main/pulls');
  await page.locator('#prList .list-item').first().waitFor();
  await page.locator('#prState [data-v="closed"]').click();
  await page.locator('#prState [data-v="all"]').click();
  await expect(page.locator('#prList .li-title')).toHaveText(['Every one']);
  const answered = page.waitForResponse(response => /state=closed/.test(response.url()));
  release();
  await answered;
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(await titles(page)).toEqual(['Every one']);
});

test('the detail of the pull request opened last is the one shown, under its row', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/pulls?**', route => route.fulfill({ json: [pull(1, 'First'), pull(2, 'Second')] }));
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route('**/api/repo/sandbox/demo/pulls/*', async route => {
    const number = Number(new URL(route.request().url()).pathname.split('/').pop());
    if (number === 1) await held;
    return route.fulfill({ json: { ...pull(number, number === 1 ? 'Detail of the first' : 'Detail of the second'), additions: 1, deletions: 1, changed_files: 1, files: [] } });
  });
  await page.goto('/#/sandbox/demo@main/pulls');
  await page.locator('#prList .list-item').nth(1).waitFor();
  await page.locator('#prList .list-item').nth(0).click();
  await page.locator('#prList .list-item').nth(1).click();
  await expect(page.locator('#prDetail .detail-title')).toHaveText('Detail of the second');
  const answered = page.waitForResponse(response => /\/pulls\/1$/.test(response.url()));
  release();
  await answered;
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(page.locator('#prDetail .detail-title')).toHaveText('Detail of the second');
  expect(await page.evaluate(() => document.querySelector('#prList .list-item:nth-child(2)').nextElementSibling.id)).toBe('prDetail');
});

test('a repository left while its pull requests were read does not lend them to the next one opened', async ({ page }) => {
  await twoRepositories(page);
  let release;
  const held = new Promise(resolve => { release = resolve; });
  let asked = 0;
  await page.route('**/api/repo/sandbox/demo/pulls?**', async route => { asked += 1; await held; return route.fulfill({ json: [pull(3, 'In demo')] }); });
  await page.goto('/');
  await openRepository(page, 'sandbox/demo');
  await ui.openTab(page, 'pulls');
  await expect.poll(() => asked).toBe(1);
  await openRepository(page, 'sandbox/other');
  const answered = page.waitForResponse(response => /sandbox\/demo\/pulls/.test(response.url()));
  release();
  await answered;
  await ui.openTab(page, 'pulls');
  await expect(page.locator('#prList .li-title')).toHaveText(['In other']);
});

test('a pull request\'s detail seen in one repository leaves the next repository\'s pull requests listed and opening', async ({ page }) => {
  await twoRepositories(page);
  await page.goto('/');
  await openRepository(page, 'sandbox/demo');
  await ui.openTab(page, 'pulls');
  await page.locator('#prList .list-item').first().click();
  await expect(page.locator('#prDetail .detail-title')).not.toBeEmpty();
  await openRepository(page, 'sandbox/other');
  await ui.openTab(page, 'pulls');
  await expect(page.locator('#prList .li-title')).toHaveText(['In other']);
  await page.locator('#prList .list-item').first().click();
  await expect(page.locator('#prDetail .detail-title')).toHaveText('Other detail');
});

/*
 * What a row and a detail say, and where the reader is taken: a row says when
 * its pull request last moved; a list that cannot be read says why; a detail
 * opened far down the list is brought into view; its comments are its own
 * pull request's; and a pull request a card on the Overview asked for is
 * opened once, not again each time the list is read.
 */
test('a detail opened far down the list is brought into view, its comments its own, and each row says when it last moved', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/pulls?**', route => route.fulfill({ json: Array.from({ length: 60 }, (_, i) => pull(i + 1, `Pull ${i + 1}`)) }));
  await page.route('**/api/repo/sandbox/demo/pulls/*', route => {
    const number = Number(new URL(route.request().url()).pathname.split('/').pop());
    return route.fulfill({ json: { ...pull(number, `Pull ${number}`), additions: 1, deletions: 0, changed_files: 1, files: [] } });
  });
  const comments = [];
  page.on('request', request => {
    const found = /\/api\/repo\/sandbox\/demo\/issues\/(\d+)$/.exec(new URL(request.url()).pathname);
    if (found && request.method() === 'GET') comments.push(Number(found[1]));
  });
  await page.goto('/#/sandbox/demo@main/pulls');
  await expect(page.locator('#prList .list-item')).toHaveCount(60);
  await expect(page.locator('#prList .list-item').first().locator('.li-meta span').nth(3)).toHaveText(/\S/);
  /* Reached by keyboard, the row is at the foot of the screen with more below it: the detail opens out of view unless it is brought in. */
  const last = page.locator('#prList .list-item').nth(29).locator('.li-head');
  await last.focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#prDetail .detail-title')).toHaveText('Pull 30');
  /* Its head, whole: what the reader needs first. */
  await expect(page.locator('#prDetail .detail-head')).toBeInViewport({ ratio: 1 });
  await expect.poll(() => comments).toEqual([30]);
});

/*
 * Where a smooth scroll ends is not always where it was aimed: content that
 * arrives while it moves, and the browser keeping what it shows in place,
 * can carry it past the detail's head. Here the scroll is carried on, as
 * that would, until the head sits just above what scrolls it -- inside the
 * window on a desk, where only the pane cuts it off. Once the scrolling
 * stops the head is in view; but a reader who turns the wheel meanwhile has
 * taken the scroll, and the page does not pull it back.
 */
async function openCarried(page, { reader = false, short = false } = {}) {
  let answer;
  const answered = new Promise(resolve => { answer = resolve; });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/pulls?**', route => route.fulfill({ json: Array.from({ length: 60 }, (_, i) => pull(i + 1, `Pull ${i + 1}`)) }));
  await page.route('**/api/repo/sandbox/demo/pulls/*', async route => {
    await answered;
    const number = Number(new URL(route.request().url()).pathname.split('/').pop());
    return route.fulfill({ json: { ...pull(number, `Pull ${number}`, { body: Array.from({ length: 14 }, (_, i) => `Paragraph ${i + 1} of a long description.`).join('\n\n') }), additions: 1, deletions: 0, changed_files: 1, files: [] } });
  });
  await page.goto('/#/sandbox/demo@main/pulls');
  await expect(page.locator('#prList .list-item')).toHaveCount(60);
  await page.locator('#prList .list-item').nth(29).locator('.li-head').focus();
  await page.keyboard.press('Enter');
  /* The placeholder brought into view first, and that scroll left to stop. */
  await expect(page.locator('#prDetail .skeleton')).toBeVisible();
  await page.waitForTimeout(800);
  /*
   * Then the detail drawn, taller than the screen, and -- two frames on, once
   * the scroll that brings its top into view has begun -- whatever scrolls it
   * carried on until its head is 80 pixels above what it can show.
   */
  await page.evaluate(([reading, back]) => {
    const box = document.getElementById('prDetail');
    const watch = new MutationObserver(() => {
      if (!box.querySelector('.detail-title')?.textContent) return;
      watch.disconnect();
      requestAnimationFrame(() => requestAnimationFrame(() => {
        let scroller = box.parentElement;
        while (scroller && !(/^(auto|scroll)$/.test(getComputedStyle(scroller).overflowY) && scroller.scrollHeight > scroller.clientHeight)) scroller = scroller.parentElement;
        scroller = scroller || document.scrollingElement;
        const shown = scroller === document.scrollingElement ? { top: 0, bottom: innerHeight } : scroller.getBoundingClientRect();
        const head = box.querySelector('.detail-head').getBoundingClientRect().top;
        /* Past its head, to 80 pixels above what shows it; or, carried back, to 80 pixels below. */
        scroller.scrollTop += back ? head - shown.bottom - 80 : head - shown.top + 80;
        if (reading) window.dispatchEvent(new WheelEvent('wheel', { deltaY: 40 }));
        window.__carried = scroller.scrollTop;
      }));
    });
    watch.observe(box, { childList: true, subtree: true, characterData: true });
  }, [reader, short]);
  answer();
  await expect(page.locator('#prDetail .detail-title')).toHaveText('Pull 30');
  await expect.poll(() => page.evaluate(() => window.__carried)).toBeGreaterThan(0);
}

test('a detail carried past its head while it is brought into view ends with its head in view', async ({ page }) => {
  await openCarried(page);
  await expect(page.locator('#prDetail .detail-head')).toBeInViewport({ ratio: 1 });
});

test('a detail carried back short of its head while it is brought into view ends with its head in view', async ({ page }) => {
  await openCarried(page, { short: true });
  await expect(page.locator('#prDetail .detail-head')).toBeInViewport({ ratio: 1 });
});

test('a reader who takes the scroll while a detail is brought into view is not pulled back to it', async ({ page }) => {
  await openCarried(page, { reader: true });
  /* Longer than a reveal waits for the scrolling to stop, at most. */
  await page.waitForTimeout(2500);
  await expect(page.locator('#prDetail .detail-head')).not.toBeInViewport();
});

/* A detail taller than most of the screen starts at its top, wherever its row was: here, from a row near the middle of the screen. */
test('a detail taller than the screen, opened from the middle of it, starts at its top', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/pulls?**', route => route.fulfill({ json: Array.from({ length: 60 }, (_, i) => pull(i + 1, `Pull ${i + 1}`)) }));
  await page.route('**/api/repo/sandbox/demo/pulls/*', route => {
    const number = Number(new URL(route.request().url()).pathname.split('/').pop());
    return route.fulfill({ json: { ...pull(number, `Pull ${number}`, { body: Array.from({ length: 14 }, (_, i) => `Paragraph ${i + 1} of a long description.`).join('\n\n') }), additions: 1, deletions: 0, changed_files: 1, files: [] } });
  });
  await page.goto('/#/sandbox/demo@main/pulls');
  await expect(page.locator('#prList .list-item')).toHaveCount(60);
  /* What shows the list, and the row whose head sits nearest the middle of it. */
  const { index, port } = await page.evaluate(() => {
    let scroller = document.getElementById('prList').parentElement;
    while (scroller && !(/^(auto|scroll)$/.test(getComputedStyle(scroller).overflowY) && scroller.scrollHeight > scroller.clientHeight)) scroller = scroller.parentElement;
    const shown = scroller ? scroller.getBoundingClientRect() : { top: 0, bottom: innerHeight };
    const middle = (shown.top + shown.bottom) / 2;
    const heads = [...document.querySelectorAll('#prList .list-item .li-head')];
    const distance = head => Math.abs(head.getBoundingClientRect().top - middle);
    const nearest = heads.reduce((best, head, i) => (distance(head) < distance(heads[best]) ? i : best), 0);
    return { index: nearest, port: { top: shown.top, height: shown.bottom - shown.top } };
  });
  await page.locator('#prList .list-item').nth(index).locator('.li-head').click();
  await expect(page.locator('#prDetail .detail-title')).toHaveText(`Pull ${index + 1}`);
  await expect.poll(async () => {
    const top = await page.locator('#prDetail .detail-head').evaluate(head => head.getBoundingClientRect().top);
    return top - port.top < port.height * 0.25;
  }, { message: 'the head brought up to the top of what shows the list' }).toBe(true);
  await expect(page.locator('#prDetail .detail-head')).toBeInViewport({ ratio: 1 });
});

test('a list of pull requests that cannot be read says why', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/pulls?**', route => route.fulfill({ status: 503, json: { error: 'GitHub did not answer' } }));
  await page.goto('/#/sandbox/demo@main/pulls');
  await expect(page.locator('.toast').filter({ hasText: 'GitHub did not answer' })).toHaveCount(1);
  await expect(page.locator('#prList .list-item')).toHaveCount(0);
});

test('a pull request a card asked for is opened once, not again each time the list is read', async ({ page }) => {
  await page.setViewportSize({ width: page.viewportSize().width, height: 700 });
  await mockPublicAlphaApi(page, { access: 'active' });
  await page.goto('/#/overview');
  const card = page.locator('#wpPulls');
  await expect(page.locator('#wpPullsSection')).toBeVisible();
  await card.scrollIntoViewIfNeeded();
  await (await ui.settle(card.getByRole('button', { name: /Open pull request #42 in sandbox\/demo/ }))).click();
  await expect(page.locator('#prDetail')).toContainText('Pin the release workflow\'s actions to commits');
  await page.locator('#prCloseDetail').click();
  await page.locator('#prState [data-v="all"]').click();
  await expect(page.locator('#prList .list-item').first()).toBeVisible();
  await page.locator('#prState [data-v="open"]').click();
  await expect(page.locator('#prList .list-item').first()).toBeVisible();
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(page.locator('#prDetail')).toBeHidden();
});

// @ts-check
'use strict';

/*
 * Neural, the investigation workbench, in a real browser on a desktop and on a phone (NX-9; ADR-119, ADR-129): over the
 * hub of a workspace's records, over one advisory, finding or earlier result that is followed, and over its sites. The
 * plane's answers are synthetic: the small ones that it wrote itself (workspace-fixtures.js, site-fixtures.js) and the
 * generated ones of about 100, 500 and 2,000 records (neural-fixtures.js).
 *
 * What is held: the map is the middle of the page and never cuts a column off without saying so; the list holds what the
 * map holds; what is folded is one card and opens where it stands; a moment and a comparison say the same in every view;
 * a record says how it is known, from when, and what is not known of it; all of it works by keyboard alone and by
 * fingers; an answer that is late, cut, stale or refused never reads as another; and nothing here speaks of an attack.
 *
 * With NV_WORKSPACE_SCREENSHOTS set, the pages are captured there, with synthetic data only.
 */
const path = require('node:path');
const { test, expect } = require('@playwright/test');
const { default: AxeBuilder } = require('@axe-core/playwright');
const fixtures = require('./workspace-fixtures.js');
const siteFixtures = require('./site-fixtures.js');
const made = require('./neural-fixtures.js');
const { AT, INVESTIGATION, WORKSPACE_ID, followable, openNeural, tell } = require('./neural-page.js');

test.use({ serviceWorkers: 'block' });

const { named: NAMED, corrected: CORRECTED } = fixtures.INVESTIGATIONS;
const ADVISORY = 'GHSA-synt-hetc-node';
const [payments, second] = fixtures.REPOSITORIES;
const q = encodeURIComponent;
const following = (rest = '') => `/workspace/neural?investigate=advisory%3A${ADVISORY}${rest}`;
const ofMade = (rest = '') => `/workspace/neural?investigate=${q(`advisory:${made.ADVISORY}`)}${rest}`;
const isPhone = info => info.project.name === 'mobile';
/* The document that a question is answered with, or each in its turn and then the last. */
const saying = (...documents) => { let nth = 0; return where => (where.pathname === INVESTIGATION ? documents[Math.min(nth++, documents.length - 1)] : undefined); };
const recordOf = (kind, of = () => true, document = CORRECTED) => document.nodes.find(one => one.kind === kind && of(one));

const bench = page => page.locator('.ws-bench');
const details = page => page.getByRole('complementary', { name: 'Details' });
const row = (page, id) => page.locator(`[data-record="${id}"]`);
const card = (page, id) => page.locator(`[data-spot="${id}"]`);
const tool = (page, name) => bench(page).getByRole('button', { name, exact: true });
const answer = page => page.locator('.ws-bench-answer');
const title = page => page.locator('.ws-bench-title');
/* The choices that stand in the row of tools where there is room, and behind the filters where there is not. */
async function openChoices(page) {
  const button = bench(page).getByRole('button', { name: /^Filters/ });
  if ((await button.getAttribute('aria-expanded')) === 'false') await button.click();
}
async function choose(page, label, value) {
  const select = bench(page).getByRole('combobox', { name: label, exact: true });
  if (!(await select.isVisible())) await openChoices(page);
  await select.selectOption(value);
}
/* Whatever stands beside the stage put away, so that a phone has its tools again. */
const putAway = async page => { if (await details(page).count()) await details(page).getByRole('button', { name: 'Close the details' }).click(); };
async function shoot(page, info, name) {
  if (process.env.NV_WORKSPACE_SCREENSHOTS) await page.screenshot({ path: path.join(process.env.NV_WORKSPACE_SCREENSHOTS, `neural-${name}-${info.project.name}.png`) });
}
async function noGraveViolation(page) {
  await page.evaluate(() => { for (const one of document.getAnimations()) if (Number.isFinite(one.effect.getComputedTiming().endTime)) one.finish(); });
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(violations.filter(one => ['critical', 'serious'].includes(one.impact || '')).map(one => `${one.id}: ${one.nodes.map(node => node.target.join(' ')).join(', ')}`)).toEqual([]);
}
/* Against the size that was asked for, as in workspace-page.js: on a phone the window itself grows with a page that is too wide. */
const noSidewaysScroll = page => expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize().width);

/* ---- The map is the middle of the page ---- */

test('the map takes the middle of the page: most of the window, all the width, and no column cut without a sign', async ({ page }, info) => {
  test.skip(isPhone(info), 'the sizes are set here; once is enough');
  await openNeural(page, ofMade(), saying(made.sized(100)));
  for (const [width, height] of [[1440, 900], [1280, 800], [1024, 768], [768, 1024], [390, 844], [320, 640]]) {
    await page.setViewportSize({ width, height });
    await expect(page.locator('.ws-map-card').first()).toBeVisible();
    await page.waitForTimeout(150);
    const seen = await page.evaluate(() => {
      const stage = document.querySelector('.ws-bench-stage').getBoundingClientRect(), main = document.querySelector('.ws-main').getBoundingClientRect();
      const heads = [...document.querySelectorAll('.ws-map-head')].map(one => one.getBoundingClientRect());
      return { top: stage.top, share: stage.height / window.innerHeight, wide: Math.round(stage.width) === Math.round(main.width), cut: heads.filter(one => one.right > stage.right + 4 || one.left < stage.left - 4).length, sideways: document.documentElement.scrollWidth - window.innerWidth };
    });
    if (width === 1440) expect(seen.top, 'at 1440 it begins under 200 pixels from the top').toBeLessThan(200);
    expect(seen.share, `at ${width} it takes most of the window`).toBeGreaterThanOrEqual(width >= 390 ? 0.58 : 0.4);
    expect([seen.wide, seen.sideways], `at ${width}`).toEqual([true, 0]);
    const told = await page.locator('.ws-map-past').evaluateAll(all => all.reduce((sum, one) => sum + Number.parseInt(one.textContent, 10), 0));
    expect(told, `at ${width} the columns that are cut are the ones told of`).toBe(seen.cut);
  }
  /* At the widest all five columns are there at once. */
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(page.locator('.ws-map-past')).toHaveCount(0);
  await noGraveViolation(page);
});

/* A tool that goes on in a second row pushes the map down, so nothing that takes a little more room may do that: a filter that is counted, a bar to scroll, another machine's letters. */
test('the tools stand in one row at every width of a desktop, with a filter set as well', async ({ page }, info) => {
  test.skip(isPhone(info), 'the sizes are set here; once is enough');
  await openNeural(page, ofMade(), saying(made.sized(100)));
  await expect(page.locator('.ws-map-card').first()).toBeVisible();
  /* In how many rows they stand; and the search, which gives way to the others, still has room for some words. */
  const rows = () => page.locator('.ws-bench-tools > *').evaluateAll(all => new Set(all.map(one => { const { top, height } = one.getBoundingClientRect(); return Math.round(top + height / 2); })).size);
  const search = async () => (await page.locator('.ws-bench-search').boundingBox()).width;
  const everywhere = async said => {
    for (const width of [1920, 1455, 1440, 1439, 1400, 1366, 1280, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await expect.poll(rows, `at ${width}, ${said}`).toBe(1);
      expect(await search(), `at ${width}, ${said}, the search`).toBeGreaterThan(200);
      await noSidewaysScroll(page);
    }
  };
  await everywhere('nothing set');
  await page.setViewportSize({ width: 1440, height: 900 });
  await openChoices(page);
  await bench(page).getByRole('group', { name: 'Show' }).getByRole('button').first().click();
  await page.keyboard.press('Escape');
  await expect(bench(page).getByRole('button', { name: /^Filters \d/ })).toBeVisible();
  await everywhere('a filter set');
  /* With larger letters they go on in as many rows as they take, and none of them past the window. */
  for (const [width, percent] of [[1440, 125], [1440, 150], [1440, 200], [1920, 150], [1024, 200]]) {
    await page.setViewportSize({ width, height: 900 });
    await page.evaluate(to => { document.documentElement.style.fontSize = `${to}%`; }, percent);
    await noSidewaysScroll(page);
    expect(await search(), `at ${width} with letters of ${percent} %, the search`).toBeGreaterThan(140);
    /* Nor does what they open run past it. */
    await openChoices(page);
    const panel = await page.getByRole('group', { name: 'Filters', exact: true }).boundingBox(), main = await page.locator('.ws-bench-main').boundingBox();
    expect([panel.x >= main.x, panel.x + panel.width <= main.x + main.width], `at ${width} with letters of ${percent} %, the filters`).toEqual([true, true]);
    await noSidewaysScroll(page);
    await page.keyboard.press('Escape');
  }
});

test('on a narrow screen the search is its glass until it is used, and then has room for its hint and for what is typed', async ({ page }) => {
  await openNeural(page, `/workspace/neural?open=${payments.assetId}&view=list&fold=none`);
  const search = bench(page).getByRole('searchbox', { name: 'Search' }), filters = bench(page).getByRole('button', { name: /^Filters/ });
  /* The room that the field has for text, less what its hint takes. */
  const spare = () => search.evaluate(field => {
    const style = getComputedStyle(field), pen = document.createElement('canvas').getContext('2d');
    pen.font = `${style.fontStyle} ${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
    return field.offsetWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight) - pen.measureText(field.placeholder).width;
  });
  await page.evaluate(() => document.fonts.ready);
  for (const width of [320, 390, 519, 520, 719, 1024]) {
    await page.setViewportSize({ width, height: 844 });
    const tools = async () => (await filters.boundingBox()).y, before = await tools();
    if (width < 520) expect((await search.boundingBox()).width, `at ${width} it is as wide as a button`).toBe(44);
    else expect(await spare(), `at ${width} there is room for its hint`).toBeGreaterThanOrEqual(0);
    await search.click();
    expect(await spare(), `at ${width} there is room for its hint in use`).toBeGreaterThanOrEqual(0);
    expect(await tools(), `at ${width} the tools stay where they are`).toBe(before);
    /* The tools that it lies over are the next stop of the tab key, and then nothing lies over them. */
    await page.keyboard.press('Tab');
    await expect(filters).toBeFocused();
    await filters.click({ trial: true });
    await search.fill('lodash');
    await filters.click({ trial: true });
    expect(await spare(), `at ${width} there is room for what was typed`).toBeGreaterThanOrEqual(0);
    await noSidewaysScroll(page);
    await search.fill('');
    await search.blur();
  }
  await noGraveViolation(page);
});

test('enlarged it takes the whole window, and Escape gives the page and the focus back', async ({ page }, info) => {
  await openNeural(page, following());
  await tool(page, 'Enlarge').click();
  await expect(tool(page, 'Leave the enlarged view')).toBeFocused();
  await expect(page).toHaveURL(/wide=1/);
  const box = await bench(page).boundingBox(), size = page.viewportSize();
  expect([box.x, box.y, Math.round(box.width), Math.round(box.height)]).toEqual([0, 0, size.width, size.height]);
  expect(await page.locator('.ws-top').evaluate(one => one.inert), 'what lies behind takes no focus').toBe(true);
  await noGraveViolation(page);
  await shoot(page, info, 'enlarged');
  await page.keyboard.press('Escape');
  await expect(tool(page, 'Enlarge')).toBeFocused();
  await expect(page).not.toHaveURL(/wide/);
  expect(await page.locator('.ws-top').evaluate(one => one.inert)).toBe(false);
});

/* ---- One advisory followed ---- */

test('an advisory is followed from its address: what it comes to, every record in the list, and the same after a reload', async ({ page }, info) => {
  const asked = await openNeural(page, following('&view=list&fold=none'));
  await expect(answer(page)).toContainText('It names node@26.15.0 in octo-owner/payments-api. 2 earlier results are in doubt because of it.');  expect(asked.filter(one => one.startsWith(INVESTIGATION)).length, 'one answer holds all of it').toBe(1);
  expect(asked.filter(one => one.includes('/relationships')), 'and nothing of the hub is asked for').toEqual([]);
  const list = page.locator('.ws-neural-list');
  for (const [name, says] of [['Versions it names, 2', 'Affected'], ['Results it put in doubt, 2', 'Requalification required'], ['What became of them, 4', 'Because an advisory names a version it rests on'], ['Not named in any of its reasons, 3', 'about all packages at once']]) {
    await expect(list.getByRole('region', { name })).toContainText(says);
  }
  await expect(list.locator('.ws-neural-row'), 'every record of the answer is in the list').toHaveCount(NAMED.nodes.length);
  await noGraveViolation(page);
  await shoot(page, info, 'list');

  /* A record chosen is in the address; a reload opens the same. */
  const doubted = recordOf('claim', one => one.facts.touched === 'now' && !one.facts.stated, NAMED);
  await row(page, doubted.id).click();
  await expect(details(page).getByRole('heading', { name: doubted.label })).toBeVisible();
  await expect(details(page).locator('.ws-chip').first()).toHaveText('Requalification required');
  await expect(page).toHaveURL(new RegExp(`node=${q(doubted.id)}`));
  const there = page.url();
  await page.reload();
  await expect(details(page).getByRole('heading', { name: doubted.label })).toBeVisible();
  expect(page.url()).toBe(there);
  /* Why it is here: from the advisory on, step by step, each with the record that says so. */
  const way = details(page).getByRole('list', { name: /^Path in \d+ steps?$/ });
  await expect(way.getByRole('button').first()).toHaveText(`Advisory: ${ADVISORY}`);
  await expect(way.getByRole('button').last()).toHaveText(`Earlier result: ${doubted.label}`);
  await expect(way).toContainText('held by');
  await expect(way).not.toContainText('Inferred');
  await noGraveViolation(page);
  await noSidewaysScroll(page);
});

test('a record says what it is in one order: how it is known, what it is of, when, its ids, its relations, what is not known, and where the evidence is', async ({ page }) => {
  const version = recordOf('dependency', () => true, NAMED);
  await openNeural(page, following(`&node=${q(version.id)}`));
  const panel = details(page);
  await expect(panel.getByRole('heading', { level: 4 }).first()).toBeVisible();
  const order = (await panel.getByRole('heading', { level: 4 }).allTextContents()).map(one => one.replace(/ \d+$/, ''));
  expect(order).toEqual(['How it is known', 'What it is of', 'When', 'What it says', 'Identifiers', 'Relations', 'How it is joined to', 'What is not known', 'Where the evidence is']);
  await expect(panel).toContainText('A scan listed this version, and the advisory\'s range names it. Nobody has seen it deployed.');
  await expect(panel).toContainText('Named since');
  await expect(panel.getByRole('button', { name: /^Copy the match: / })).toBeVisible();
  /* Relations stand by what they say, each with what holds it. */
  const relations = panel.locator('.ws-neural-relations');
  await expect(relations.locator('.ws-neural-relation').first()).toHaveText(/^Named by 1$/);
  await expect(relations).toContainText('Observed, held by the comparison of its packages with the feed');
  await expect(panel).toContainText('What is deployed is seen by nobody here, now or at any other moment.');
  await expect(panel.getByRole('link', { name: `Open it in Dependencies: ${version.label}` })).toHaveAttribute('href', /dependencies\?repo=.+&package=node$/);
});

test('the map lights the way to the record chosen, names its relations, and the list holds what the map holds', async ({ page }, info) => {
  const doubted = recordOf('claim', one => one.facts.touched === 'now' && !one.facts.stated, NAMED);
  await openNeural(page, following(`&fold=none&node=${q(doubted.id)}`));
  const chosen = card(page, doubted.id);
  await expect(chosen).toHaveAttribute('aria-pressed', 'true');
  await expect(chosen).toBeInViewport();
  await expect(page.locator('.ws-map-card[data-node]'), 'every record of the answer has a card').toHaveCount(NAMED.nodes.length);
  expect(await page.locator('.ws-neural-edge[data-lit="way"]').count()).toBeGreaterThan(0);
  await expect(page.locator('.ws-neural-edge[data-basis="verified"]'), 'nothing here was verified').toHaveCount(0);
  expect(await page.locator('.ws-map-tab').allTextContents(), 'the relations are named where they are lit').toEqual(expect.arrayContaining(['Named by']));
  expect(await page.locator('.ws-map-card[data-dim]').count(), 'and the rest is quiet').toBeGreaterThan(0);
  /* One step around it is a small map of its own; everything brings the rest back. */
  await details(page).getByRole('button', { name: 'One step' }).click();
  await expect(page).toHaveURL(/near=1/);
  expect(await page.locator('.ws-map-card[data-node]').count()).toBeLessThan(NAMED.nodes.length);
  await details(page).getByRole('button', { name: 'Everything' }).click();
  await expect(page.locator('.ws-map-card[data-node]')).toHaveCount(NAMED.nodes.length);
  await noGraveViolation(page);
  await shoot(page, info, 'map');
  /* The record stays chosen from one view to the next. */
  await putAway(page);
  await tool(page, 'List').click();
  await expect(row(page, doubted.id)).toHaveAttribute('aria-pressed', 'true');
  await tool(page, 'Timeline').click();
  await expect(row(page, doubted.id).first()).toHaveAttribute('aria-pressed', 'true');
});

test('what the lines, the shapes and the signs mean is one press away', async ({ page }, info) => {
  await openNeural(page, following());
  if (isPhone(info)) { await tool(page, /^Not known|^Summary/).click(); await details(page).getByRole('button', { name: 'Legend' }).click(); }
  else await tool(page, 'Legend').click();
  for (const words of ['Observed. A field of one record names the other.', 'Inferred. Joined by the rule that is shown with it, and by no record.', 'Appeared.', 'Ended.', 'Arrow keys']) await expect(details(page)).toContainText(words);
  await noGraveViolation(page);
  await shoot(page, info, 'legend');
});

/* ---- Groups ---- */

test('what is folded is one card that says what it holds, opens where it stands, and is kept in the address', async ({ page }, info) => {
  const story = made.findingInvestigation(), heap = page.locator('.ws-map-folded[data-group^="replaced@"]');
  await openNeural(page, `/workspace/neural?investigate=${q(`finding:${made.asset(0)}/f-made-merge`)}`, saying(story));
  await expect(heap).toHaveAccessibleName(/^\d+ results that another took the place of: Another check took its place ×\d+/);
  await expect(heap).toHaveAttribute('aria-expanded', 'false');
  const place = await heap.evaluate(one => [one.style.left, one.style.top]), cards = page.locator('.ws-map-card[data-node]'), before = await cards.count();
  await heap.evaluate(one => one.click());
  await expect(heap).toHaveAttribute('aria-expanded', 'true');
  expect(await heap.evaluate(one => [one.style.left, one.style.top]), 'it opens where it stands').toEqual(place);
  const held = Number.parseInt(await heap.locator('.ws-map-name').textContent(), 10);
  await expect(cards).toHaveCount(before + held);
  await expect(page).toHaveURL(/fold=replaced%40/);
  await shoot(page, info, 'group-open');
  await page.reload();
  await expect(cards).toHaveCount(before + held);
  /* The list has the same folded. */
  await heap.evaluate(one => one.click());
  await tool(page, 'List').click();
  const fold = page.locator('.ws-neural-fold[data-fold^="replaced@"]');
  await expect(fold).toHaveAttribute('aria-expanded', 'false');
  await fold.click();
  await expect(page.locator('.ws-neural-heap').filter({ has: fold }).locator('.ws-neural-row')).toHaveCount(held);
});

test('groups are by repository, commit, package or result; a record in the address opens its group, and one group is no group', async ({ page }) => {
  const story = made.sized(100), others = [...new Set(story.nodes.map(one => one.assetId).filter(Boolean))].slice(1);
  const elsewhere = story.nodes.find(one => one.kind === 'claim' && one.assetId === others[0]);
  await openNeural(page, ofMade(), saying(story));
  await expect(page.locator('.ws-map-frame'), 'the first repository is open').toHaveCount(1);
  await expect(page.locator('.ws-map-folded[data-group^="asset:"]'), 'and the others are one card each').toHaveCount(others.length);
  await choose(page, 'Group by', 'commit');
  await expect(page.locator('.ws-map-folded[data-group^="commit:"]').first()).toBeAttached();
  await expect(page).toHaveURL(/group=commit/);
  await page.goto(ofMade(`&node=${q(elsewhere.id)}`));
  await expect(card(page, elsewhere.id)).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('.ws-map-frame')).toHaveCount(2);
  /* Of one repository there is nothing to part. */
  await page.goto(following());
  await expect(page.locator('.ws-map-card').first()).toBeVisible();
});

/* ---- Time ---- */

test('time is moved by its buttons, its bar and its lists, and every view tells the moment that is looked at', async ({ page }, info) => {
  await openNeural(page, following('&view=list&fold=none'), saying(CORRECTED));
  const version = recordOf('dependency'), result = recordOf('claim', one => one.facts.touched === 'before' && !one.facts.stated), chip = row(page, result.id).locator('.ws-chip');
  await expect(row(page, version.id)).toContainText('Advisory corrected');
  await expect(chip).toHaveText('Current');
  const earlier = tool(page, 'Earlier'), bar = page.getByRole('slider', { name: 'The moment looked at' });
  await expect(tool(page, 'Later')).toHaveAttribute('aria-disabled', 'true');
  await expect(bar).toHaveAttribute('aria-valuetext', 'Now');
  /* Back one instant at a time, from now to before the advisory was heard of. */
  const instants = [...new Set(CORRECTED.nodes.flatMap(one => [one.at, one.until]).filter(Boolean))].length, seen = [];
  for (let nth = 0; nth < instants; nth += 1) {
    await earlier.click();
    seen.push([await row(page, version.id).count(), (await chip.count()) ? await chip.innerText() : 'not there']);
  }
  expect(seen, 'from the correction back to the first scan').toEqual([[0, 'Current'], [0, 'Requalification required'], [1, 'Requalification required'], [1, 'Current'], [0, 'Current'], [0, 'Current'], [0, 'not there']]);
  await expect(earlier).toHaveAttribute('aria-disabled', 'true');
  await expect(earlier, 'the button that did it keeps the focus').toBeFocused();
  const advised = row(page, recordOf('advisory').id);
  await expect(advised).toContainText('Not told yet');
  await expect(page).toHaveURL(/[?&]at=2026-12-18T09%3A41%3A12Z/);
  /* By the bar, with the keyboard: each place says when it is and what changed then. */
  await bar.focus();
  await page.keyboard.press('ArrowRight');
  await expect(bar).toHaveAttribute('aria-valuetext', /: /);
  await page.keyboard.press('End');
  await expect(bar).toHaveAttribute('aria-valuetext', 'Now');
  /* And by its date. */
  await choose(page, 'As of', version.at);
  await expect(row(page, version.id)).toContainText('Affected');
  await expect(answer(page)).toContainText(/^As it was .+/);
  await page.reload();
  await expect(advised).toContainText('Critical');
  /* What an earlier moment cannot show is said where the rest of what is not known is. */
  await tool(page, /^Not known/).click();
  await expect(details(page)).toContainText('What an earlier moment cannot show');
  await expect(details(page)).toContainText('Of findings only those of the latest scan are told.');
  await shoot(page, info, 'moment');
});

test('what happened opens as a row under the map, and leads to each instant', async ({ page }, info) => {
  await openNeural(page, following(), saying(CORRECTED));
  await tool(page, /^What happened/).click();
  const strip = page.getByRole('list', { name: 'What happened, the latest first' });
  await expect(strip.getByRole('button').first()).toBeVisible();
  await noSidewaysScroll(page);
  await strip.getByRole('button').nth(1).click();
  await expect(strip.getByRole('button').nth(1)).toHaveAttribute('aria-pressed', 'true');
  await expect(page).toHaveURL(/[?&]at=/);
  await expect(answer(page)).toContainText('As it was');
  await noGraveViolation(page);
  await shoot(page, info, 'what-happened');
});

test('two moments are compared alike in the map, the list and the timeline, with a sign and a word for each change', async ({ page }, info) => {
  const version = recordOf('dependency'), result = recordOf('claim', one => one.facts.touched === 'before' && !one.facts.stated);
  const [first, doubted] = [recordOf('record').at, recordOf('standing', one => one.state === 'stale').at];
  await openNeural(page, following(`&view=list&at=${q(doubted)}&with=${q(first)}`), saying(CORRECTED));
  const region = name => bench(page).getByRole('region', { name });
  await expect(region('Changed, 3')).toContainText('Current → Requalification required');
  await expect(row(page, recordOf('advisory').id)).toContainText('Not told yet → Critical');
  await expect(region(/^Appeared, /)).toContainText('Appeared: affected');
  await expect(row(page, result.id).locator('[data-change="changed"]').first()).toBeVisible();
  await expect(answer(page)).toContainText('Nothing ended.');
  /* What is unchanged is in the list as well, for there is no other way to it by keyboard. */
  const untouched = CORRECTED.nodes.filter(one => one.kind === 'claim' && one.facts.touched === 'never' && one.at <= first);
  for (const { id } of untouched) await expect(region(/^Unchanged, /).locator(`[data-record="${id}"]`)).toBeVisible();
  await noGraveViolation(page);
  await shoot(page, info, 'compared');
  await tool(page, 'Map').click();
  await expect(page.locator(`[data-spot="${result.id}"][data-change="changed"]`)).toContainText('Changed: requalification required');
  await expect(card(page, version.id)).toHaveAttribute('data-change', 'began');
  await expect(page.locator('.ws-time-track[data-between]')).toBeVisible();
  /* Now against before the advisory: what came and went in between is said, and is in the timeline. */
  await choose(page, 'As of', '');
  await page.keyboard.press('Escape');
  await expect(answer(page)).toContainText('came and went in between: the timeline has them.');
  await tool(page, 'Timeline').click();
  await expect(row(page, version.id)).toHaveCount(2);
  await expect(row(page, version.id).last()).toContainText('Ended');
  /* An answer that is in force is not said to be at neither moment. */
  await page.goto(following(`&view=list&with=${q(first)}&node=${q(recordOf('standing', one => one.state === 'current' && one.until === null).id)}`));
  await expect(details(page)).toContainText('An answer is not compared for itself: its result says from what to what it went.');
});

test('what an advisory said before stands beside it, and is what it says at a moment of then', async ({ page }) => {
  const [text, advisory] = [recordOf('text'), recordOf('advisory')];
  await openNeural(page, following(`&view=list&node=${q(text.id)}`), saying(CORRECTED));
  await expect(details(page)).toContainText('Told until');
  await expect(details(page)).toContainText('held by what this workspace was told of it before');
  await page.goto(following(`&view=list&node=${q(text.id)}&at=${q(text.at)}`));
  await expect(details(page), 'a record that is chosen stays, and says what is shown for it').toContainText('An earlier text is not shown for itself here');
  await page.goto(following(`&view=list&at=${q(text.at)}`));
  await expect(row(page, advisory.id)).toContainText(text.facts.summary);
  await expect(row(page, text.id)).toHaveCount(0);
});

/* ---- By keyboard, by pointer and by fingers ---- */

test('an investigation is gone through by keyboard alone: the map, its details, out to the evidence, and back to the same place', async ({ page }, info) => {
  await openNeural(page, '/workspace/neural');
  const field = page.getByRole('textbox', { name: 'Follow an advisory by its id' });
  await field.fill('not an id');
  await field.press('Enter');
  await expect(page.locator('.ws-bench-refused')).toContainText('An advisory\'s id begins with a letter');
  await field.fill('ghsa-synt-hetc-node');
  await field.press('Enter');
  await expect(title(page)).toBeFocused();
  await expect(page).toHaveURL(/investigate=advisory%3AGHSA-synt-hetc-node$/);
  /* One card is in the order of the tab key; the arrow keys go from there, and what has the focus is in sight. */
  await expect(page.locator('.ws-neural-stage [tabindex="0"]')).toHaveCount(1);
  await page.locator('.ws-neural-stage [tabindex="0"]').focus();
  const focused = () => page.evaluate(() => document.activeElement.getAttribute('data-spot'));
  const seen = [await focused()];
  for (const key of ['ArrowRight', 'ArrowRight', 'ArrowDown']) { await page.keyboard.press(key); seen.push(await focused()); await expect(page.locator(':focus')).toBeInViewport(); }
  expect(new Set(seen).size, 'each key goes to another').toBe(4);
  await page.keyboard.press('ArrowLeft');
  while ((await page.locator(':focus').getAttribute('data-node')) === null) await page.keyboard.press('ArrowRight');
  const own = await focused();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(new RegExp(`node=${q(own)}`));
  const name = details(page).getByRole('heading', { level: 3 });
  if (!isPhone(info)) {
    /* Pressed again it leads to its details, which come after all that is on the map. */
    await expect(card(page, own)).toBeFocused();
    await expect(page.getByText(/^Chosen: .+ Press it again to go to its details\.$/)).toBeAttached();
    await page.keyboard.press('Enter');
  }
  await expect(name).toBeFocused();
  /* From one record to the next by its relation. */
  const next = details(page).locator('.ws-neural-relations .ws-link-button').first();
  await next.focus();
  await page.keyboard.press('Enter');
  await expect(name).toBeFocused();
  /* Escape puts the details away, and the focus is on the card again. */
  await page.keyboard.press('Escape');
  await expect(details(page)).toHaveCount(0);
  await expect(page.locator('.ws-map-card:focus'), 'the focus is on a card').toHaveCount(1);

  /* Out to the page that has the evidence, and back to the link that led there. */
  const version = recordOf('dependency', () => true, NAMED);
  await page.goto(following(`&view=list&node=${q(version.id)}`));
  const out = details(page).getByRole('link', { name: `Open it in Dependencies: ${version.label}` });
  await out.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Dependencies');
  await page.goBack();
  await expect(out).toBeFocused();
  await details(page).getByRole('button', { name: 'Let go of it' }).focus();
  await page.keyboard.press('Enter');
  await expect(row(page, version.id)).toBeFocused();
  await expect(page).not.toHaveURL(/node=/);
});

test('the map moves by a drag and by single presses alike, and a press on its ground lets go', async ({ page }, info) => {
  test.skip(isPhone(info), 'a pointer\'s; the fingers have a test of their own');
  await openNeural(page, ofMade('&fold=none'), saying(made.sized(100)));
  const world = page.locator('.ws-map-world'), stage = page.locator('.ws-neural-stage'), at = () => world.evaluate(one => one.style.transform);
  await expect(page.locator('.ws-map-card').first()).toBeVisible();
  const box = await stage.boundingBox(), start = await at();
  await page.mouse.move(box.x + 300, box.y + 400);
  await page.mouse.down();
  await page.mouse.move(box.x + 300, box.y + 250, { steps: 5 });
  await page.mouse.up();
  const dragged = await at();
  expect(dragged).not.toBe(start);
  await expect(page, 'a drag chooses nothing').not.toHaveURL(/node=/);
  for (const name of ['Move down', 'Move up', 'Move right', 'Move left', 'Zoom in', 'Zoom out', 'Fit all of it']) {
    const before = await at();
    await tool(page, name).click();
    await expect.poll(at, `${name} moves it`).not.toBe(before);
  }
  await expect(page.locator('.ws-map-past'), 'all of it is all of it').toHaveCount(0);
  await expect(tool(page, 'Fit the record chosen')).toHaveAttribute('aria-disabled', 'true');
  await tool(page, 'Zoom in').click();
  /* The wheel moves it, and with Ctrl zooms about the pointer. */
  const zoomOf = async () => Number(/scale\(([\d.]+)\)/.exec(await at())[1]), zoom = await zoomOf();
  await page.mouse.move(box.x + 300, box.y + 300);
  await page.keyboard.down('Control');
  await page.mouse.wheel(0, -100);
  await page.keyboard.up('Control');
  await expect.poll(zoomOf).toBeGreaterThan(zoom);
  const still = await at();
  await page.mouse.wheel(0, 120);
  await expect.poll(at).not.toBe(still);
  /* The small map goes where it is pressed. */
  const mini = await page.locator('.ws-map-mini').boundingBox(), here = await at();
  await page.mouse.click(mini.x + mini.width / 2, mini.y + mini.height - 6);
  await expect.poll(at).not.toBe(here);
  /* A card under a pointer says what a press does, with its whole name. */
  await page.goto(ofMade(), { waitUntil: 'load' });
  const root = card(page, `advisory:${made.ADVISORY}`);
  await root.hover();
  await expect(page.locator('.ws-map-hint')).toContainText(`${made.ADVISORY}Press to light its way and see its evidence`);
  await root.click();
  await expect(root).toHaveAttribute('aria-pressed', 'true');
  await page.mouse.click(box.x + 60, box.y + box.height - 160);
  await expect(root).toHaveAttribute('aria-pressed', 'false');
});

test('on a phone the details come from below at two heights, by the finger or by a press, and nothing lies under them', async ({ page }, info) => {
  test.skip(!isPhone(info), 'a phone\'s');
  await openNeural(page, following('&fold=none'));
  const size = page.viewportSize(), stage = page.locator('.ws-bench-stage'), root = card(page, `advisory:${ADVISORY}`);
  await root.tap();
  const sheet = details(page), handle = sheet.getByRole('button', { name: /^Make the details/ });
  const share = async () => { const box = await sheet.boundingBox(); return Math.round((size.height - box.y) / size.height * 10) / 10; };
  await expect.poll(share).toBe(0.4);
  const [under, over] = [await stage.boundingBox(), await sheet.boundingBox()];
  expect(under.y + under.height, 'the map ends where the details begin').toBeLessThanOrEqual(over.y + 16);
  await expect(root).toBeInViewport();
  await noGraveViolation(page);
  await shoot(page, info, 'sheet-low');
  /* Its handle is a button: a press goes to the other height, and then only it can be used. */
  await handle.tap();
  await expect.poll(share).toBe(0.9);
  await expect(handle).toHaveAccessibleName('Make the details lower');
  expect(await page.locator('.ws-bench-main').evaluate(one => one.inert)).toBe(true);
  await noGraveViolation(page);
  await shoot(page, info, 'sheet-high');
  await handle.tap();
  await expect.poll(share).toBe(0.4);
  /* Dragged it follows the finger and settles; dragged down far enough it is put away. */
  const grip = await handle.boundingBox(), x = grip.x + grip.width / 2, client = await page.context().newCDPSession(page);
  const touch = (type, y) => client.send('Input.dispatchTouchEvent', { type, touchPoints: type === 'touchEnd' ? [] : [{ x, y }] });
  const drag = async (from, to) => { await touch('touchStart', from); for (const part of [0.3, 0.6, 1]) await touch('touchMove', from + (to - from) * part); await touch('touchEnd', to); };
  await drag(grip.y + 10, size.height * 0.15);
  await expect.poll(share).toBe(0.9);
  const high = await handle.boundingBox();
  await drag(high.y + 10, size.height * 0.95);
  await expect(sheet).toHaveCount(0);
  await expect(root, 'and the focus is where the record stands').toBeFocused();
  /* What is pressed is as large as a finger. */
  const small = await bench(page).locator('button:visible, input:visible, select:visible').evaluateAll(all => all.filter(one => !one.matches('.ws-time-range,.ws-map-fold')).map(one => [one.getAttribute('aria-label') || one.textContent, one.getBoundingClientRect()])
    .filter(([, box]) => box.height < 39.5 || box.width < 39.5).map(([name, box]) => `${name} ${Math.round(box.width)}x${Math.round(box.height)}`));
  expect(small).toEqual([]);
});

test('on a phone the view chosen is the first one next time', async ({ page }, info) => {
  test.skip(!isPhone(info), 'a phone\'s');
  await openNeural(page, ofMade(), saying(made.sized(100)));
  await expect(tool(page, 'Map')).toHaveAttribute('aria-pressed', 'true');
  await tool(page, 'List').tap();
  await expect(page.locator('.ws-neural-list')).toBeVisible();
  await page.goto('/workspace/neural');
  await expect(tool(page, 'List')).toHaveAttribute('aria-pressed', 'true');
});

/*
 * Nothing is tapped after it: for a third of a second after two fingers have left, Chromium itself may take a tap for a
 * part of their gesture. The button then gets the press, and no click arrives even at the window.
 */
test('on a phone the map is moved by one finger and zoomed by two', async ({ page }, info) => {
  test.skip(!isPhone(info), 'a phone\'s');
  await openNeural(page, ofMade(), saying(made.sized(100)));
  await expect(tool(page, 'Map')).toHaveAttribute('aria-pressed', 'true');
  const at = () => page.locator('.ws-map-world').evaluate(one => one.style.transform), zoomOf = async () => Number(/scale\(([\d.]+)\)/.exec(await at())[1]);
  const client = await page.context().newCDPSession(page), touch = (type, ...points) => client.send('Input.dispatchTouchEvent', { type, touchPoints: points.map(([x, y], id) => ({ x, y, id })) });
  const start = await at(), zoom = await zoomOf();
  await touch('touchStart', [200, 500]);
  await touch('touchMove', [150, 440]);
  await touch('touchMove', [80, 380]);
  await touch('touchEnd');
  await expect.poll(at).not.toBe(start);
  await touch('touchStart', [150, 450], [250, 450]);
  await touch('touchMove', [110, 450], [290, 450]);
  await touch('touchMove', [70, 450], [330, 450]);
  await touch('touchEnd');
  await expect.poll(zoomOf).toBeGreaterThan(zoom);
  await expect(page, 'neither chose anything').not.toHaveURL(/node=/);
  /* And one finger moves it again after the two. */
  const pinched = await at();
  await touch('touchStart', [100, 400]);
  await touch('touchMove', [140, 450]);
  await touch('touchMove', [200, 520]);
  await touch('touchEnd');
  await expect.poll(at).not.toBe(pinched);
});

test('the details are as wide as they are dragged, by a pointer or by keys, and stay so', async ({ page }, info) => {
  test.skip(isPhone(info), 'a phone has them from below');
  await openNeural(page, following(`&node=${q(`advisory:${ADVISORY}`)}`));
  const edge = page.getByRole('separator', { name: 'How wide the details are' }), width = async () => Math.round((await details(page).boundingBox()).width);
  expect(await width()).toBe(360);
  await edge.focus();
  await page.keyboard.press('ArrowLeft');
  await expect(edge).toHaveAttribute('aria-valuenow', '384');
  expect(await width()).toBe(384);
  await page.keyboard.press('End');
  expect(await width()).toBe(300);
  const box = await edge.boundingBox();
  await page.mouse.move(box.x + 3, box.y + 200);
  await page.mouse.down();
  await page.mouse.move(box.x - 97, box.y + 200, { steps: 4 });
  await page.mouse.up();
  expect(await width()).toBe(400);
  await page.reload();
  await expect.poll(width).toBe(400);
  await details(page).getByRole('button', { name: 'Close the details' }).click();
  await expect(details(page)).toHaveCount(0);
  await expect(card(page, `advisory:${ADVISORY}`), 'the record stays chosen').toHaveAttribute('aria-pressed', 'true');
});

/* ---- What is read, and when it goes wrong ---- */

test('an open investigation reads once more after a burst, keeps each record where it stood, and says what changed', async ({ page }) => {
  await page.addInitScript(() => { Math.random = () => 0; });
  await followable(page);
  const asked = await openNeural(page, following('&view=map&fold=none'), saying(NAMED, NAMED, CORRECTED));
  const reads = () => asked.filter(one => one.startsWith(INVESTIGATION)).length;
  await expect(answer(page)).toContainText('It names node@26.15.0 in octo-owner/payments-api.');
  await expect.poll(() => page.evaluate(() => window.__streams.at(-1)?.url)).toBe(`/api/assets/v1/activity/stream?workspace=${WORKSPACE_ID}`);
  await tell(page, 'open');
  await expect.poll(reads, 'what came before the stream opened is read once').toBe(2);
  const places = () => page.locator('.ws-map-card[data-node]').evaluateAll(all => Object.fromEntries(all.map(one => [one.dataset.node, `${one.style.left} ${one.style.top}`])));
  const camera = () => page.locator('.ws-map-world').evaluate(one => one.style.transform), [before, held] = [await places(), await camera()];
  const event = (stage, assetId, nth, reason = stage === 'advisory' ? 'advisory_changed' : 'claims_changed') => ({ at: '2026-12-20T10:19:58Z', stage, decision: 'record', reason, actor: 'service', assetId, fullName: 'x/y', scanId: null,
    eventId: `e0a1b2c3-0000-4000-8000-0000000000e${nth}`, scanStage: null, findingId: null });
  /* What is of a repository that it does not tell of changes nothing, once a burst would be over. */
  await tell(page, 'activity', { events: [event('triage', second.assetId, 1), event('assurance', second.assetId, 5)] });
  await page.waitForTimeout(1_800);
  expect(reads()).toBe(2);
  /* Three records at once are one read. */
  await tell(page, 'activity', { events: [event('advisory', payments.assetId, 2), event('assurance', payments.assetId, 3)] });
  await tell(page, 'activity', { events: [event('assurance', payments.assetId, 4)] });
  await expect(answer(page)).toContainText('It names no version that is listed here now.');
  expect(reads()).toBe(3);
  const after = await places();
  for (const [id, place] of Object.entries(before)) expect(after[id], `${id} stands where it stood`).toBe(place);
  expect(Object.keys(after).length).toBe(CORRECTED.nodes.length);
  expect(await camera(), 'and the map is not moved').toBe(held);
  await tool(page, 'Changed since you opened it').click();
  await expect(page).toHaveURL(new RegExp(`with=${q(NAMED.asOf)}`));
  await expect(answer(page)).toContainText('3 changed');
  await expect(title(page), 'the button that did it is gone').toBeFocused();
  /* A record added to a repository that is not told of may bring it in, and so may a scan of it. */
  for (const [stage, reason, nth, times] of [['assurance', 'record_taken', 6, 4], ['scan', 'published', 7, 5]]) {
    await expect(tool(page, 'Refresh this investigation')).not.toHaveAttribute('aria-disabled', 'true');
    await tell(page, 'activity', { events: [event(stage, second.assetId, nth, reason)] });
    await expect.poll(reads, `${reason} is a reason to read`).toBe(times);
  }
});

test('a read again that fails keeps the last answer and says so; an answer that access has ended takes it away', async ({ page }, info) => {
  await openNeural(page, following('&view=list&fold=none'), saying([503], NAMED, [503], [401, { code: 'ACCOUNT_REVERIFY', error: 'x' }], NAMED, [404], [503], NAMED));
  const again = tool(page, 'Refresh this investigation'), alert = bench(page).getByRole('alert'), versions = bench(page).getByRole('region', { name: 'Versions it names, 2' });
  const idle = () => expect(again).not.toHaveAttribute('aria-disabled', 'true');
  /* The first read may fail too: when it comes, the button that asked for it is gone, and the focus goes on. */
  await tool(page, 'Try again').click();
  await expect(versions).toBeVisible();
  await expect(title(page)).toBeFocused();
  await again.click();
  await expect(alert).toContainText('What is shown is of the moment above, and may no longer be so.');
  await expect(versions, 'what was read stays').toBeVisible();
  await noGraveViolation(page);
  await shoot(page, info, 'stale');
  /* A sign-in that is only to be confirmed again, as after a night, has ended nothing. */
  await idle();
  await again.click();
  await idle();
  await expect(versions, 'nor does that take it away').toBeVisible();
  await again.click();
  await expect(alert).toHaveCount(0);
  await again.click();
  await expect(alert).toContainText(`Nothing in this workspace has to do with ${ADVISORY}`);
  await expect(page.locator('.ws-neural-row'), 'nothing of the old picture is left').toHaveCount(0);
  await expect(bench(page)).not.toContainText('payments-api');
  await expect(title(page), 'the button that asked is gone with the records').toBeFocused();
  const retry = tool(page, 'Try again');
  await retry.click();
  await expect(alert).toContainText('is not known yet. x');
  await expect(retry).toBeFocused();
  await retry.click();
  await expect(versions).toBeVisible();
  await expect(title(page)).toBeFocused();
});

test('of two questions asked in a hurry the last is shown, whichever is answered first', async ({ page }) => {
  let release;
  const slow = new Promise(resolve => { release = resolve; });
  await openNeural(page, following('&view=list'), async where => {
    if (where.pathname !== INVESTIGATION) return undefined;
    if (where.searchParams.get('assetId') === payments.assetId) { await slow; return CORRECTED; }
    return NAMED;
  });
  await expect(answer(page)).toContainText('It names node@26.15.0');
  await choose(page, 'Repository (asked at once)', payments.assetId);
  await expect(bench(page)).toContainText('Following it through the records');
  await expect(bench(page), 'the answer of before is not shown as this one').not.toContainText('It names node@26.15.0');
  await page.goBack().catch(() => {});
  release();
  await page.goto(following('&view=list'));
  await expect(answer(page)).toContainText('It names node@26.15.0');
});

test('an answer that was cut says what is left out, and follows one repository more when asked', async ({ page }, info) => {
  const cut = structuredClone(NAMED), [repository] = cut.nodes.filter(one => one.kind === 'repository');
  cut.nodes.push({ ...structuredClone(repository), id: `repository:${second.assetId}`, label: second.fullName, assetId: second.assetId, facts: { access: true, followed: false } });
  cut.limits = cut.limits.map(one => (one.part === 'followed' ? { ...one, read: 1, truncated: true } : one));
  const own = structuredClone(NAMED);
  own.nodes = [own.nodes[0], { ...structuredClone(cut.nodes.at(-1)), facts: { access: true, followed: true } }, { ...structuredClone(recordOf('claim', one => one.facts.touched === 'never', NAMED)), id: 'claim:0a1b2c3d-0000-4000-8000-00000000abcd', assetId: second.assetId, label: 'Its packages were read' }];
  own.edges = [];
  const others = structuredClone(own);
  Object.assign(others.nodes[0], { id: 'advisory:PYSEC-2026-1', label: 'PYSEC-2026-1' });
  others.root = others.nodes[0].id;
  let mode = 'own';
  await openNeural(page, following('&view=list&fold=none'), where => {
    if (where.pathname !== INVESTIGATION) return undefined;
    if (where.searchParams.get('assetId') !== second.assetId) return cut;
    return { own, others, down: [503, { code: 'X', error: 'The service is full.' }] }[mode];
  });
  await expect(answer(page)).toContainText('At least 2 earlier results are in doubt because of it.');
  await tool(page, /^Not known/).click();
  await expect(details(page)).toContainText('1 of 2 are followed to their scans, findings and results.');
  await details(page).getByRole('button', { name: `Follow one more: ${second.fullName}` }).click();
  await expect(page.getByText('Its packages were read')).toBeAttached();
  await expect(page).toHaveURL(new RegExp(`open=${second.assetId}`));
  await shoot(page, info, 'followed');
  await details(page).getByRole('button', { name: `Stop following ${second.fullName}` }).click();
  await expect(page.getByText('Its packages were read')).toHaveCount(0);
  /* From its own details: how it is read is said there, and it is asked for again there. */
  mode = 'down';
  await putAway(page);
  await row(page, `repository:${second.assetId}`).click();
  const told = details(page).getByRole('status').first();
  await details(page).getByRole('button', { name: 'Follow it to its scans, findings and results' }).click();
  await expect(told).toHaveText('The service is full.');
  mode = 'others';
  await details(page).getByRole('button', { name: 'Try again' }).click();
  await expect(told).toHaveText('What is told of it alone is about another advisory that goes by the same id, and is not shown here.');
  mode = 'own';
  await details(page).getByRole('button', { name: 'Try again' }).click();
  await expect(details(page).getByRole('button', { name: /^(Try again|Follow it)/ })).toHaveCount(0);
  await expect(details(page).getByRole('heading', { name: second.fullName }), 'the button is gone, and the focus is not').toBeFocused();
});

test('a large answer says that it is cut, folds what it can, and draws no more cards than a map holds', async ({ page }, info) => {
  const story = made.sized(2000);
  story.limits = story.limits.map(one => (one.part === 'matches' ? { ...one, truncated: true } : one));
  await openNeural(page, ofMade(), saying(story));
  await expect(page.locator('.ws-map-card').first()).toBeVisible();
  expect(await page.locator('.ws-map-card').count()).toBeLessThanOrEqual(480);
  await tool(page, /^Not known/).click();
  await expect(details(page)).toContainText('What was cut');
  await expect(details(page)).toContainText('The workspace may not read this repository now. What is told of it was recorded before.');
  await noGraveViolation(page);
  await shoot(page, info, 'partial');
  await putAway(page);
  /* The list has every record: each section shows its first rows, and the rest when it is asked. */
  await tool(page, 'List').click();
  await openChoices(page);
  await bench(page).getByRole('button', { name: 'Open every group' }).click();
  await page.keyboard.press('Escape');
  const total = await page.locator('.ws-neural-lane .ws-neural-count').evaluateAll(all => all.reduce((sum, one) => sum + Number(one.textContent), 0));
  expect(total).toBe(made.sized(2000).nodes.length);
});

test('what has to be known before an investigation is believed lies open, and the rest is folded', async ({ page }, info) => {
  const told = structuredClone(NAMED), first = page.locator('.ws-bench-first');
  told.unknown.push(...['id_only', 'to_compare', 'told_before', 'of_unnamed_source', 'others_go_by_it'].map(reason => ({ part: 'advisory', reason, assetId: null })));
  await openNeural(page, following(), saying(told));
  for (const words of ['Only the id of it was kept', 'Something here is still to be compared with the feed as it is now', 'That one says nothing of it here', 'The feed that stated this did not say where it was from', 'More than one advisory goes by the id']) await expect(first.getByText(words)).toBeVisible();
  await expect(page.getByText('What is deployed is seen by nobody here').first()).toBeHidden();
  await noGraveViolation(page);
  await noSidewaysScroll(page);
  await shoot(page, info, 'first');
  /* The reader may fold it, and has the room of it for the map. */
  await first.locator('summary').click();
  await expect(first.getByText('Only the id of it was kept')).toBeHidden();
  await tool(page, /^Not known/).click();
  await expect(details(page)).toContainText('What is deployed is seen by nobody here');
  await expect(details(page)).toContainText('It does not say that the fault can be reached in what is built here, and neither does this page.');
});

test('an investigation asks again for what is still to be settled, and tells of another advisory that goes by the same id', async ({ page }) => {
  const [root] = NAMED.nodes, waiting = structuredClone(NAMED), other = { ...structuredClone(root), id: 'advisory:PYSEC-2026-1', label: 'PYSEC-2026-1' };
  waiting.nodes.push(other);
  waiting.edges.push({ ...structuredClone(waiting.edges.find(one => one.relation === 'names')), id: `goes_by:${root.id}>${other.id}`, relation: 'goes_by', target: other.id, at: null, until: null,
    evidence: { record: 'nv_advisories', key: other.label, path: `${INVESTIGATION}?advisory=${other.label}` } });
  waiting.unknown.push({ part: 'repositories', reason: 'not_compared', assetId: null }, { part: 'advisory', reason: 'others_go_by_it', assetId: null });
  await followable(page);
  await page.clock.install({ time: AT });
  const asked = await openNeural(page, following('&view=list&fold=none'), saying(waiting, waiting, NAMED)), reads = () => asked.filter(one => one.startsWith(INVESTIGATION)).length;
  await expect(answer(page)).toContainText('It names node@26.15.0 at least in octo-owner/payments-api.');
  await expect(tool(page, /^Not known/), 'that has to be read first').toHaveAttribute('data-tone', 'warning');
  await tool(page, /^Not known/).click();
  await expect(details(page)).toContainText('Read this first');
  await expect(details(page)).toContainText('More than one advisory goes by the id that was asked for');
  await putAway(page);
  await row(page, other.id).click();
  await expect(details(page).getByRole('link', { name: `Investigate this advisory: ${other.label}` })).toHaveAttribute('href', `/workspace/neural?investigate=advisory%3A${other.label}`);
  /* A comparison that comes to nothing new is recorded nowhere, so nobody tells of it. */
  expect(reads()).toBe(1);
  await page.clock.runFor(6000);
  await expect.poll(reads).toBe(2);
  await page.clock.runFor(12_000);
  await expect.poll(reads).toBe(3);
  await expect(answer(page)).toContainText('It names node@26.15.0 in octo-owner/payments-api.');
  await page.clock.runFor(200_000);
  expect(reads(), 'nothing is waited for any more').toBe(3);
});

test('an advisory asked of one repository says so and leads to all of them, and asking of another loses no focus', async ({ page }, info) => {
  await openNeural(page, following(`&repo=${payments.assetId}&view=list`), where => (where.pathname === INVESTIGATION && where.searchParams.get('assetId') === second.assetId ? [404, { code: 'ASSET_NOT_FOUND', error: 'x' }] : undefined));
  if (!isPhone(info)) await expect(page.locator('.ws-bench-about')).toContainText(`asked of ${payments.fullName} alone.`);
  for (const to of ['all', payments.assetId]) {
    await choose(page, 'Repository (asked at once)', to);
    await expect(title(page)).toBeFocused();
    await expect(answer(page)).toContainText('It names node@26.15.0');
  }
  /* What nothing of a repository has to do with is said of that repository, and not of the feed; and the way on is to all of them. */
  await page.goto(following(`&repo=${second.assetId}`));
  await expect(bench(page).getByRole('alert')).toContainText(`This workspace does not hold that repository, or nothing of it has to do with ${ADVISORY}`);
  await noGraveViolation(page);
  await bench(page).getByRole('alert').getByRole('link', { name: /^Ask it of the whole workspace/ }).click();
  await expect(answer(page)).toContainText('It names node@26.15.0 in octo-owner/payments-api.');
  await page.goto(`/workspace/neural?investigate=finding%3A${payments.assetId}%2Ff-gone`);
  await expect(bench(page).getByRole('alert')).toContainText('None of the latest scans of its repository has this finding');
});

/* ---- An earlier result as the start ---- */

test('an earlier result is followed: what it came to, how it stands and why, and a guessed one is refused as an unknown one', async ({ page }, info) => {
  const story = made.claimInvestigation(), [, own] = story.root.split(':'), of = id => `/workspace/neural?investigate=${q(`claim:${made.asset(0)}/${id}`)}`;
  const asked = await openNeural(page, of(own), where => (where.pathname === INVESTIGATION ? where.searchParams.get('claimId') === own ? story : [404, { code: 'ASSET_NOT_FOUND', error: 'x' }] : undefined));
  await expect(title(page)).toHaveText('The server\'s tests pass');
  await expect(answer(page)).toContainText(/^Passed, as a record states\. Now: requalification required, since /);
  expect(asked.filter(one => one.startsWith(INVESTIGATION))).toEqual([`${INVESTIGATION}?assetId=${made.asset(0)}&claimId=${own}`]);
  await expect(page.locator('.ws-map-head').first()).toContainText('Where it comes from');
  await noGraveViolation(page);
  await shoot(page, info, 'claim');
  await page.goto(of('76543210-89ab-4cde-8f01-23456789abcd'));
  await expect(bench(page).getByRole('alert')).toContainText('None of the results that this workspace has of that repository is this one');
  await expect(page.locator('.ws-map-card')).toHaveCount(0);
});

test('an advisory, a finding and a result are followed from where they are told, and so is a record of the activity that names a finding', async ({ page }) => {
  await openNeural(page, `/workspace/security/code/dependencies?repo=${payments.assetId}`);
  const known = page.getByRole('region', { name: 'Advisory matches' });
  await known.getByRole('table').getByRole('button').first().click();
  await expect(known.getByRole('link', { name: /^Investigate / }).first()).toHaveAttribute('href', /\/workspace\/neural\?investigate=advisory%3A[A-Za-z0-9-]+&repo=/);
  await page.goto(`/workspace/findings?status=all&finding=${payments.assetId}%2Ff-sql-orders`);
  await page.getByRole('link', { name: 'Investigate: SQL query built from request input' }).click();
  await expect(answer(page)).toContainText('2 of the latest 3 scans have it. It was reopened');
  await page.goto(`/workspace/security/code/assurance?repo=${payments.assetId}`);
  const result = page.getByRole('link', { name: /^Investigate this result: / });
  const openRows = async () => { const rows = page.locator('.ws-claims .ws-row-fold[aria-expanded="false"]'); while (await rows.count()) await rows.first().click(); };
  await expect(page.locator('.ws-claims .ws-row-fold').first()).toBeVisible();
  await openRows();
  await expect(result.first()).toHaveAttribute('href', new RegExp(`investigate=claim%3A${payments.assetId}%2F[0-9a-f-]{36}$`));
  await page.locator('.ws-claims-fold .ws-fold').click();
  await openRows();
  await expect(result, 'every result that is told leads here').toHaveCount(await page.locator('.ws-claims > li:not(.ws-claims-fold)').count());
  expect(await result.count()).toBeGreaterThan(1);
  await page.goto('/workspace/activity?show=all');
  await expect(page.getByRole('link', { name: /^Investigate the finding of: / }).first()).toHaveAttribute('href', new RegExp(`investigate=finding%3A${payments.assetId}%2F`));
  /* A finding and a repository each lead to where they stand in the hub, too. */
  const inHub = id => `/workspace/neural?open=${payments.assetId}&node=${q(id)}`;
  await page.goto(`/workspace/findings?status=all&finding=${payments.assetId}%2Ff-sql-orders`);
  await expect(page.getByRole('link', { name: /^See how it relates/ })).toHaveAttribute('href', inHub(`finding:${payments.assetId}/f-sql-orders`));
  await page.goto('/workspace/security/code');
  await expect(page.getByRole('link', { name: `See how it relates: ${payments.fullName}` })).toHaveAttribute('href', inHub(`repository:${payments.assetId}`));
  /* A reason of Assurance that names an advisory leads to it, in the repository it is of. */
  const store = fixtures.assuranceStore();
  store.affect();
  store.review();
  await page.route(url => url.pathname.includes('/assurance'), (route, request) => { const told = store(request.url(), request.method()); return told ? route.fulfill({ status: told.status, contentType: 'application/json', body: JSON.stringify(told.body) }) : route.fallback(); });
  await page.goto(`/workspace/security/code/assurance?repo=${payments.assetId}`);
  await page.locator('.ws-claims .ws-result').filter({ hasText: ADVISORY }).first().locator('.ws-row-fold').click();
  await expect(page.getByRole('link', { name: `Investigate ${ADVISORY} in ${payments.fullName}` })).toHaveAttribute('href', following(`&repo=${payments.assetId}`));
});

/* ---- What somebody else wrote ---- */

test('a name that is markup, very long, turned about or missing is shown as what it is, and breaks nothing', async ({ page }, info) => {
  await page.addInitScript(() => { window.__ran = 0; });
  await openNeural(page, ofMade('&fold=none'), saying(made.hostile(made.sized(100))));
  await expect(page.locator('.ws-map-card').first()).toBeVisible();
  const { ran, marks, named, out } = await page.evaluate(() => ({
    ran: window.__ran, marks: /[\u202A-\u202E\u2066-\u2069]/.test(document.querySelector('.ws-bench').textContent),
    named: [...document.querySelectorAll('.ws-map-name')].every(one => one.textContent.trim()), out: [...document.querySelectorAll('.ws-map-card')].filter(one => one.scrollWidth > one.clientWidth + 1).length
  }));
  expect([ran, marks, named, out]).toEqual([0, false, true, 0]);
  expect(await page.locator('.ws-bench :is(script,img,iframe)').count(), 'markup in a name is text').toBe(0);
  await noSidewaysScroll(page);
  await tool(page, 'List').click();
  await expect(page.locator('.ws-neural-list')).toContainText('‹U+202E›');
  await noSidewaysScroll(page);
  await noGraveViolation(page);
  await shoot(page, info, 'hostile');
});

test('an investigation says nothing of an attack', async ({ page }, info) => {
  test.skip(isPhone(info), 'once is enough');
  const DENIED = /attack|exploit|vulnerab|\bsecure\b|\bsafe\b|protected|\bfixed by\b|repaired/i;
  await openNeural(page, following('&view=list&fold=none'), saying(CORRECTED));
  for (const view of ['list', 'timeline', 'map']) {
    await page.goto(following(`&view=${view}&fold=none`));
    await expect(answer(page)).toContainText('It names no version that is listed here now.');
    expect(await bench(page).innerText()).not.toMatch(DENIED);
  }
  for (const { id } of CORRECTED.nodes) {
    await page.goto(following(`&view=list&node=${q(id)}`));
    await expect(details(page).getByRole('heading', { level: 3 })).toBeVisible();
    expect(await details(page).innerText(), id).not.toMatch(DENIED);
  }
});

/* ---- The hub ---- */

test('neural opens on the hub, reads a repository only when it is opened, and once', async ({ page }, info) => {
  const asked = await openNeural(page, '/workspace/neural?view=list'), reads = () => asked.filter(one => one.endsWith('/relationships')).length;
  await expect(page.getByRole('region', { name: 'How this workspace connects' })).toBeVisible();
  await expect(answer(page)).toContainText('none of them opened yet. Press one to read');
  expect(asked.filter(one => /\/(findings|activity|scans|relationships)(\/|$)/.test(one)), 'the hub is the overview alone').toEqual([]);
  await row(page, `repository:${payments.assetId}`).click();
  const panel = details(page);
  await expect(panel).toContainText('How its records relate is shown');
  expect(reads()).toBe(1);
  await expect(answer(page)).toContainText('1 opened.');
  await expect(panel.locator('.ws-neural-relations')).toContainText('Verified, held by the access verified with GitHub');
  /* An inferred relation says its rule, and never a record in its place. */
  await putAway(page);
  await page.locator('.ws-neural-row').filter({ hasText: 'Title f-sql-1' }).first().click();
  await expect(panel.locator('.ws-neural-relations')).toContainText('Inferred, by a rule and not a record: Findings of the same rule in this repository');
  await expect(panel).toContainText('Last observed');
  /* How the finding is joined to a package, step by step. */
  const toward = panel.getByRole('combobox', { name: 'How it is joined to' }), lodash = await toward.locator('option').filter({ hasText: 'lodash' }).first().getAttribute('value');
  await toward.selectOption(lodash);
  const way = panel.getByRole('list', { name: /^Path in \d+ steps?$/ });
  await expect(way).toContainText('Scan listed the package');
  await expect(way).not.toContainText('Inferred');
  /* Read again it may fail: what is shown stays, and the button that asked keeps the focus. */
  await putAway(page);
  await row(page, `repository:${payments.assetId}`).click();
  expect(reads(), 'opened again it is not read again').toBe(1);
  await page.route(url => url.pathname === `/api/code-security/v1/assets/${payments.assetId}/relationships`, route => route.fulfill({ status: 500, contentType: 'application/json', body: '{}' }), { times: 1 });
  const again = panel.getByRole('button', { name: 'Refresh', exact: true });
  await again.click();
  await expect(panel.getByRole('alert')).toContainText('What is shown is as last updated.');
  await expect(again).toBeFocused();
  await again.click();
  await expect(panel.getByRole('alert')).toHaveCount(0);
  await expect(page.locator('.ws-neural-list'), 'no identifier is printed but where it can be copied').not.toContainText(/[0-9a-f]{8}-[0-9a-f]{4}-/);
  await noGraveViolation(page);
  await shoot(page, info, 'hub-repository');
  await putAway(page);
  await tool(page, 'Map').click();
  await expect(page.locator('.ws-neural-edge[data-basis="inferred"]').first()).toBeAttached();
  await expect(page.locator('.ws-neural-edge[data-basis="verified"]').first()).toBeAttached();
  await noGraveViolation(page);
});

test('the hub narrows, searches and dates what was read, and says what a search does not reach', async ({ page }) => {
  await openNeural(page, `/workspace/neural?open=${payments.assetId}&view=list&fold=none`);
  const list = page.locator('.ws-neural-list'), search = bench(page).getByRole('searchbox', { name: 'Search' });
  await expect(list.getByRole('region', { name: 'Findings, 3' })).toBeVisible();
  /* A full commit, a package's URL and a rule find their records, though no row prints them. */
  await search.fill('pkg:npm/lodash@4.17.20');
  await expect(list.locator('.ws-neural-row')).toHaveCount(1);
  await expect(answer(page)).toHaveText('1 record matches the search.');
  await expect(bench(page)).toContainText('4 repositories are not opened, and not searched.');
  await search.fill('nothing-of-this-name');
  await expect(answer(page)).toHaveText('No record matches the search.');
  await search.fill('');
  /* On a phone it lies over the filters for as long as it is in use. */
  await search.blur();
  /* A kind hidden keeps its count, so it is not read as none. */
  await openChoices(page);
  const kinds = bench(page).getByRole('group', { name: 'Show' });
  await kinds.getByRole('button', { name: 'Findings 3' }).click();
  await expect(kinds.getByRole('button', { name: 'Findings 3' })).toHaveAttribute('aria-pressed', 'false');
  await expect(list.getByRole('region', { name: /^Findings/ })).toHaveCount(0);
  await bench(page).getByRole('button', { name: 'Clear filters' }).click();
  await expect(search).toBeFocused();
  await expect(list.getByRole('region', { name: 'Findings, 3' })).toBeVisible();
  /* A record that the filters leave out stays chosen, and says so. */
  await page.goto(`/workspace/neural?open=${payments.assetId}&view=list&severity=warning&node=finding:${payments.assetId}/f-sql-1`);
  await expect(details(page)).toContainText('The filters leave it out of what is shown.');
  /* By day, newest first; what gives no time stands apart and is not dated by another. */
  await page.goto(`/workspace/neural?open=${payments.assetId}&view=timeline`);
  await expect(list.getByRole('region', { name: /^No time recorded/ })).toContainText('src/db.js');
  await expect(bench(page)).toContainText('This view keeps no past');
});

test('the hub opens the record an address names, keeps it through a reload, and never draws one it did not read', async ({ page }) => {
  const asked = await openNeural(page, `/workspace/neural?open=${payments.assetId}&node=finding:${payments.assetId}/f-sql-1`), read = `/api/code-security/v1/assets/${payments.assetId}/relationships`;
  await expect(details(page)).toContainText('src/db.js');
  expect(asked.filter(one => one.endsWith('/relationships'))).toEqual([read]);
  await page.reload();
  await expect(details(page)).toContainText('src/db.js');
  const out = details(page).getByRole('link', { name: /^Open the finding/ });
  await out.click();
  await expect(page).toHaveURL(/\/workspace\/findings/);
  await page.goBack();
  await expect(out).toBeFocused();
  /* An id of nothing here opens nothing, is asked of nobody, and is said to be missing rather than empty. */
  asked.length = 0;
  await page.goto(`/workspace/neural?open=${payments.assetId},ffffffff-0000-4000-8000-00000000000f&node=finding:${payments.assetId}/gone`);
  await expect(bench(page)).toContainText('The record this address names is not in what was read.');
  expect(asked.filter(one => one.endsWith('/relationships'))).toEqual([read]);
  await noGraveViolation(page);
  await tool(page, 'Go on without it').click();
  await expect(bench(page)).not.toContainText('is not in what was read');
});

test('the hub says which reads failed and what was left out, never calls a workspace empty that it could not read, and keeps nothing of one that is gone', async ({ page }, info) => {
  const mode = { overview: [500, {}], gone: false }, [, , mobileApp] = fixtures.REPOSITORIES;
  const asked = await openNeural(page, '/workspace/neural?view=list', where => {
    if (where.pathname === '/api/assets/v1/overview' && mode.overview) return mode.overview;
    if (where.pathname === `/api/code-security/v1/assets/${payments.assetId}/relationships` && mode.gone) return [404, { code: 'ASSET_NOT_FOUND', error: 'No such asset.' }];
    return undefined;
  });
  const alert = bench(page).getByRole('alert');
  await expect(alert).toContainText('The request was not completed (status 500).');
  await expect(page.getByText('Nothing to relate yet')).toHaveCount(0);
  mode.overview = null;
  await alert.getByRole('button', { name: 'Try again' }).click();
  await expect(page.locator('.ws-neural-list')).toBeVisible();
  await expect(alert).toHaveCount(0);
  /* What a read left out is said where what is not known is. */
  await row(page, `repository:${second.assetId}`).click();
  await expect(details(page)).toContainText('No verified access covers this repository now');
  await details(page).getByRole('button', { name: 'Summary' }).click();
  await expect(details(page)).toContainText('octo-owner/website, as read');
  await putAway(page);
  /* One that could not be read is named over the whole, too, and asked for again there. */
  await choose(page, 'Repository', mobileApp.assetId);
  await page.keyboard.press('Escape');
  await expect(alert).toContainText(`${mobileApp.fullName}: Connected assets are unavailable right now.`);
  const times = () => asked.filter(one => one.includes(mobileApp.assetId)).length, before = times();
  await alert.getByRole('button', { name: 'Try again' }).press('Enter');
  await expect.poll(times).toBe(before + 1);
  await noGraveViolation(page);
  await shoot(page, info, 'hub-failed');
  /* Once the service answers that a repository is not the workspace's any more, what was read of it goes. */
  await page.goto(`/workspace/neural?view=list&fold=none&open=${payments.assetId}`);
  await expect(page.locator('.ws-neural-list')).toContainText('Title f-sql-1');
  mode.gone = true;
  await tool(page, 'Refresh the repositories and those opened').click();
  await expect(page.locator('.ws-neural-list')).not.toContainText('Title f-sql-1');
  await expect(alert).toContainText(payments.fullName);
});

test('nothing is kept of an answer that has ended, in either picture, and a sign-in to be confirmed again takes nothing away', async ({ page }) => {
  const ended = [[401, { code: 'ACCOUNT_SIGNED_OUT', error: 'You are signed out.' }], [403, { code: 'ASSET_OWNER_ONLY', error: 'Only the owner can do this.' }], [404, { code: 'ASSET_NOT_FOUND', error: 'No such asset.' }]];
  const related = `/api/code-security/v1/assets/${payments.assetId}/relationships`, now = { where: '', answer: null };
  await openNeural(page, '/workspace/neural', where => (now.answer && where.pathname === now.where ? now.answer : undefined));
  const opened = `/workspace/neural?open=${payments.assetId}&view=list&fold=none`, main = page.getByRole('main');
  for (const answer_ of ended) {
    /* One repository's records go, and what the workspace lists stays. */
    Object.assign(now, { where: related, answer: null });
    await page.goto(`${opened}&node=finding:${payments.assetId}/f-sql-1`);
    await expect(details(page)).toContainText('src/db.js');
    now.answer = [401, { code: 'ACCOUNT_REVERIFY', error: 'Confirm your sign-in to continue.' }];
    await putAway(page);
    await tool(page, 'Refresh the repositories and those opened').click();
    await expect(bench(page).getByRole('alert').filter({ hasText: payments.fullName })).toContainText('What is shown is as last updated.');
    await expect(page.locator('.ws-neural-list'), 'a sign-in to be confirmed again takes nothing away').toContainText('src/db.js');
    now.answer = answer_;
    await tool(page, 'Refresh the repositories and those opened').click();
    await expect(bench(page).getByRole('alert').filter({ hasText: payments.fullName })).toContainText('What was shown before is not kept here.');
    await expect(bench(page), `${answer_[0]} leaves nothing of what was read`).not.toContainText(/f-sql|src\/db\.js|lodash/);
    await expect(row(page, `repository:${second.assetId}`)).toBeVisible();
    /* The whole of either picture goes with the list that it is made of. */
    for (const [where, address, name, button] of [['/api/assets/v1/overview', opened, 'How this workspace connects', 'Refresh the repositories and those opened'], ['/api/assets/v1/sites', '/workspace/neural?experience=assessments&view=list', 'How this workspace\'s sites are assessed', 'Refresh this workspace\'s sites']]) {
      Object.assign(now, { where, answer: null });
      await page.goto(address);
      await expect(page.locator('.ws-neural-row').first()).toBeVisible();
      now.answer = answer_;
      await tool(page, button).press('Enter');
      await expect(main.getByRole('alert')).toContainText('What was shown before is not kept here.');
      await expect(page.getByRole('region', { name }).locator('.ws-neural-row,.ws-bench-stage')).toHaveCount(0);
      await expect(main).not.toContainText(/octo-owner|f-sql|lodash|example-fixture/);
      await expect(main.getByRole('button', { name: 'Try again' }), 'the button that asked is gone with the picture').toBeFocused();
    }
  }
});

test('a read that failed is never a missing record or a missing relation, and what a later read no longer holds is said', async ({ page }) => {
  const [, , mobileApp] = fixtures.REPOSITORIES, lost = `finding:${mobileApp.assetId}/f-1`, related = `/api/code-security/v1/assets/${payments.assetId}/relationships`;
  const whole = structuredClone(fixtures.answer(`http://fixture.test${related}`).body), lodash = whole.nodes.find(one => one.kind === 'package' && one.facts.name === 'lodash');
  const without = { ...whole, edges: whole.edges.filter(one => one.source !== lodash.id && one.target !== lodash.id) };
  const now = { answer: whole };
  await openNeural(page, `/workspace/neural?open=${mobileApp.assetId}&view=list&node=${lost}`, where => (where.pathname === related ? now.answer : undefined));
  await expect(bench(page).getByRole('alert')).toContainText(`${mobileApp.fullName}: Connected assets are unavailable right now.`);
  await expect(bench(page)).toContainText('It may be of a repository that could not be read, as said above.');
  /* A way asked to a record that could not be read is not one that no relation makes. */
  await page.goto(`/workspace/neural?open=${payments.assetId},${mobileApp.assetId}&view=list&node=finding:${payments.assetId}/f-sql-1&to=${lost}`);
  await expect(details(page)).toContainText('The other record is not in what was read, so how the two are joined is not known.');
  await expect(details(page)).not.toContainText('No recorded relation joins them.');
  await noGraveViolation(page);
  /* A package that nothing holds is said to be joined by nothing, and the focus is not left on a button that is gone. */
  now.answer = without;
  await page.goto(`/workspace/neural?open=${payments.assetId}&view=list&node=finding:${payments.assetId}/f-sql-1`);
  await details(page).getByRole('combobox', { name: 'How it is joined to' }).selectOption(lodash.id);
  await expect(details(page)).toContainText('No recorded relation joins them.');
  await details(page).getByRole('button', { name: 'Look among inferred relations too' }).press('Enter');
  await expect(details(page).getByText('Nothing read joins them, by a record or by a rule.')).toBeFocused();
  /* Coming back long after reads all of it again; a repository that cannot be is named, and what is shown keeps its own time. */
  now.answer = [500, {}];
  await page.clock.setFixedTime(new Date(AT.getTime() + 600_000));
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await expect(bench(page).getByRole('alert').filter({ hasText: payments.fullName })).toContainText('What is shown is as last updated');
  await expect(details(page)).toContainText('src/db.js');
  /* A record that a later read no longer holds. */
  now.answer = whole;
  await page.clock.setFixedTime(AT);
  await page.goto(`/workspace/neural?open=${payments.assetId}&view=list&node=${q(lodash.id)}`);
  await expect(details(page)).toContainText('4.17.20');
  now.answer = { ...without, nodes: whole.nodes.filter(one => one.id !== lodash.id) };
  await page.clock.setFixedTime(new Date(AT.getTime() + 600_000));
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await expect(bench(page).getByRole('status').filter({ hasText: 'The record this address names is not in what was read.' })).toHaveCount(1);
  await expect(bench(page)).toContainText('It may be of an earlier scan than the one read');
});

/* ---- Security Assessments ---- */

test('neural switches to security assessments, where only proven sites are linked', async ({ page }, info) => {
  await openNeural(page, `/workspace/neural?open=${payments.assetId}&node=repository:${payments.assetId}&view=list`);
  await expect(details(page)).toBeVisible();
  await putAway(page);
  await page.getByRole('group', { name: 'Experience' }).getByRole('button', { name: 'Security Assessments' }).click();
  await expect(page.getByRole('region', { name: 'How this workspace\'s sites are assessed' })).toBeVisible();
  await expect(page, 'a record of one means nothing in the other').not.toHaveURL(/node=|open=/);
  await expect(answer(page)).toHaveText('2 sites, 1 not proven. 3 checks: 3 current. 6 findings: 2 medium, 4 low.');
  await tool(page, 'List').click();
  await row(page, `site:${siteFixtures.DOMAIN}`).click();
  await expect(details(page).locator('.ws-neural-relations')).toContainText('Verified');
  await expect(details(page).getByRole('link', { name: /^Open in Domains & sites/ })).toBeVisible();
  await putAway(page);
  await row(page, `site:${siteFixtures.HOST}`).click();
  await expect(details(page)).toContainText('Not linked: control of this name is not proven, so nothing about it is read.');
  await noGraveViolation(page);
  await noSidewaysScroll(page);
  await shoot(page, info, 'assessments');
});

test('the assessments say what was never read, what is of the read before, and what a deployment does not read', async ({ page }) => {
  const unread = { observations: [], findings: [], unjudged: [] }, never = one => ({ class: one, current: false, reason: 'never_read', due: true, nextDue: null, lastAttempt: null });
  const [fresh, off] = [siteFixtures.siteStore({ change: one => (one.assetId === siteFixtures.DOMAIN ? { ...one, ...unread, checks: one.policy.classes.map(never) } : one) }), siteFixtures.siteStore({ checks: 'off' })];
  let answer_ = where => fresh(where.href, 'GET').body;
  await openNeural(page, '/workspace/neural?experience=assessments&view=list', where => (where.pathname === '/api/assets/v1/sites' ? answer_(where) : undefined));
  await expect(answer(page)).toContainText('3 checks: 3 not read yet. No finding in what was read.');
  await expect(bench(page).getByRole('region', { name: 'Checks, 3' })).not.toContainText('nothing found');
  /* Read again and not answered: what is shown stays, and is said to be of the read before. */
  answer_ = () => [503, siteFixtures.refuse(503, 'ASSETS_UNAVAILABLE').body];
  await tool(page, 'Refresh this workspace\'s sites').click();
  await expect(bench(page).getByRole('alert')).toContainText('What is shown is as last updated');
  await expect(bench(page).getByRole('region', { name: 'Checks, 3' })).toBeVisible();
  /* Where the deployment reads no site, that is said above what is drawn, and where there is nothing to draw. */
  answer_ = where => off(where.href, 'GET').body;
  await page.reload();
  await expect(bench(page)).toContainText('Site checks are off in this deployment.');
  answer_ = () => ({ checks: 'off', sites: [] });
  await page.reload();
  await expect(page.getByText('No site to relate yet')).toBeVisible();
  await expect(bench(page)).toContainText('Site checks are off in this deployment.');
  await expect(bench(page)).not.toContainText('prove you control it to start');
});

test('a site is looked at over time from its recorded tries: ended only where a later read did not show it, and a failed try is not known', async ({ page }, info) => {
  const seen = (id, day, rules, state = 'recorded') => ({
    observationId: `0a1b2c3d-0000-4000-8000-00000000000${id}`, class: 'dns_email_policy', state, scheduled: true, admittedAt: `2026-12-${day}T08:00:00Z`, endedAt: `2026-12-${day}T08:00:05Z`, result: state === 'recorded' ? { spf: [], dmarc: [] } : null, unjudged: [],
    findings: rules.map(rule => ({ findingId: `dns_email_policy/${rule}`, observationId: `0a1b2c3d-0000-4000-8000-00000000000${id}`, observedAt: `2026-12-${day}T08:00:05Z`, class: 'dns_email_policy', rule, severity: 'medium', subject: '', evidence: {}, currentSince: null }))
  });
  const tries = [seen(4, '10', ['dmarc_monitor_only']), seen(3, '08', [], 'unavailable'), seen(2, '05', ['spf_missing', 'dmarc_monitor_only']), seen(1, '02', ['spf_missing'])];
  let isDown = true;
  await openNeural(page, `/workspace/neural?experience=assessments&view=list&node=site:${siteFixtures.DOMAIN}`, where => {
    if (!where.pathname.endsWith('/observations')) return undefined;
    return isDown ? [503, siteFixtures.refuse(503, 'ASSETS_UNAVAILABLE').body] : { observations: where.searchParams.get('class') === 'dns_email_policy' ? tries : [], nextCursor: null };
  });
  await details(page).getByRole('button', { name: 'See this site over time' }).click();
  await putAway(page);
  await expect(page.locator('.ws-time-note')).toContainText('Sites cannot be reached just now');
  isDown = false;
  await page.locator('.ws-time-note').getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('slider', { name: 'The moment looked at' })).toBeVisible();
  const finding = rule => row(page, `finding:${siteFixtures.DOMAIN}/dns_email_policy/${rule}`);
  await choose(page, 'As of', '2026-12-05T08:00:05Z');
  await expect(finding('spf_missing')).toHaveCount(1);
  await expect(answer(page)).toContainText('DNS email policy: 1 appeared');
  await page.keyboard.press('Escape');
  await choose(page, 'As of', '2026-12-10T08:00:05Z');
  await choose(page, 'Compare with', '2026-12-05T08:00:05Z');
  await page.keyboard.press('Escape');
  await expect(bench(page).getByRole('region', { name: /^Ended, 1/ }).locator(`[data-record$="spf_missing"]`)).toBeVisible();
  await choose(page, 'As of', '2026-12-08T08:00:05Z');
  await page.keyboard.press('Escape');
  await expect(bench(page).getByRole('region', { name: /^Not known, / }).locator(`[data-record$="spf_missing"]`), 'a try that came to nothing ends nothing').toBeVisible();
  await tool(page, /^Summary|^Not known/).click();
  await expect(details(page)).toContainText('The tries of a check are kept for 90 days, and what happened between two reads nobody saw.');
  await noGraveViolation(page);
  await shoot(page, info, 'site-time');
});

/* ---- For every reader ---- */

test('it reflows from 320 to 1440 and at twice the text, keeps still where that is asked, and is told apart in forced colours', async ({ page }, info) => {
  test.skip(isPhone(info), 'the sizes are set here; once is enough');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openNeural(page, ofMade(), saying(made.sized(100)));
  await expect(page.locator('.ws-map-card').first()).toBeVisible();
  const glide = await page.locator('.ws-map-world').evaluate(one => getComputedStyle(one).transitionDuration);
  expect(glide.split(',').every(part => parseFloat(part) === 0), `the map does not glide (${glide})`).toBe(true);
  for (const [width, height] of [[320, 640], [390, 844], [600, 900], [844, 390], [1100, 700], [1440, 900]]) for (const view of ['map', 'list', 'timeline']) {
    await page.setViewportSize({ width, height });
    await page.goto(ofMade(`&view=${view}`));
    await expect(bench(page)).toBeVisible();
    await noSidewaysScroll(page);
  }
  /* A reader's own text at twice its size: nothing is lost, and nothing scrolls sideways. */
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(ofMade(`&node=${q(`advisory:${made.ADVISORY}`)}`));
  await page.addStyleTag({ content: 'html{font-size:200%}' });
  await expect(details(page).getByRole('heading', { level: 3 })).toBeVisible();
  await noSidewaysScroll(page);
  await expect(page.locator('.ws-bench-stage')).toBeInViewport();
  await page.emulateMedia({ reducedMotion: 'reduce', forcedColors: 'active' });
  await page.goto(ofMade(`&node=${q(`advisory:${made.ADVISORY}`)}`));
  const chosen = card(page, `advisory:${made.ADVISORY}`);
  await expect(chosen).toBeVisible();
  expect(await chosen.evaluate(one => getComputedStyle(one).outlineStyle), 'the record chosen has an edge of its own').toBe('solid');
});

test('the light theme and the dark hold their contrast in every view and beside it', async ({ page }) => {
  /* Six pages are looked through, each by every rule. */
  test.slow();
  const doubted = made.sized(100).nodes.find(one => one.kind === 'claim' && one.facts.touched === 'now');
  await openNeural(page, ofMade(), saying(made.sized(100)));
  for (const scheme of ['light', 'dark']) for (const rest of [`&node=${q(doubted.id)}`, '&view=list', `&view=timeline`]) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto(ofMade(rest));
    await expect(bench(page).locator('.ws-map-card,.ws-neural-row').first()).toBeVisible();
    await noGraveViolation(page);
  }
});

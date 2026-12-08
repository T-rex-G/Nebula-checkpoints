'use strict';

/*
 * The application shell: a sidebar a reader can narrow, and one floating
 * action that carries whatever the screen in front of them actually needs.
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

async function openWorkspace(page) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
}

test.describe('desktop shell', () => {
  test.skip(({ viewport }) => !viewport || viewport.width < 1140, 'the sidebar exists above 1140px');

  test('the sidebar narrows and remembers that it was narrowed', async ({ page }) => {
    await openWorkspace(page);
    const rail = page.getByRole('navigation', { name: 'Primary' });
    const expanded = (await rail.boundingBox()).width;

    /*
     * The rail animates to its narrow width, so its box has to be read once it
     * has settled rather than on the frame after the click -- measuring
     * immediately caught it still at its full width and reported a working
     * collapse as a broken one.
     */
    await ui.button(page, 'Collapse the sidebar').click();
    await expect.poll(async () => (await rail.boundingBox()).width,
      { message: 'collapsing must actually narrow the rail' }).toBeLessThan(expanded - 80);
    const collapsed = (await rail.boundingBox()).width;

    /*
     * Narrowed to marks, the entries still have to say what they are: a rail
     * of unlabelled icons is unusable by anyone navigating with a screen
     * reader, and unguessable for everyone else.
     */
    const entry = page.getByRole('button', { name: 'Repositories', exact: false }).first();
    await expect(entry).toHaveAttribute('title', /Repositories/i);
    await expect(ui.button(page, 'Expand the sidebar')).toBeVisible();

    /* The preference is the reader's, so it survives a reload. */
    await page.reload();
    await expect(ui.screen(page, 'overview')).toBeVisible();
    await expect.poll(async () => (await rail.boundingBox()).width).toBeLessThan(expanded - 80);

    await ui.button(page, 'Expand the sidebar').click();
    await expect.poll(async () => (await rail.boundingBox()).width).toBeGreaterThan(collapsed + 80);
  });
});

/*
 * Below the breakpoint only. Above it the top bar has room for these actions
 * and carries them directly, so the dock is not on the screen at all -- a
 * check that ran there was reading attributes off a control no one can press.
 */
test.describe('the floating action', () => {
  test.skip(({ viewport }) => !viewport || viewport.width >= 901, 'the dock exists below 901px');

  /*
   * It is offered where the screen cannot place its own actions, and nowhere
   * else. On a phone the overview shows five controls and the inventory ten,
   * and everything a floating menu would carry is already among them -- so on
   * those screens it was a second way to reach what was on screen anyway. The
   * workbench is the screen with the problem, and it is the screen that has
   * one. Guarding its absence matters as much as guarding its contents: a
   * control that turns up everywhere is the defect this replaced.
   */
  test('appears only where the screen cannot place its own actions', async ({ page }) => {
    await openWorkspace(page);
    const dock = page.locator('#paletteFab');
    await expect(dock).toBeHidden();

    await ui.enterRepositories(page);
    await expect(ui.screen(page, 'repos')).toBeVisible();
    await expect(dock).toBeHidden();

    await page.locator('.repo-card').first().click();
    await page.locator('#page-work.active').waitFor();
    await expect(dock).toBeVisible();
  });

  test('carries the actions the workbench has nowhere else to put', async ({ page }) => {
    await openWorkspace(page);
    await ui.enterRepositories(page);
    await page.locator('.repo-card').first().click();
    await page.locator('#page-work.active').waitFor();

    const dock = page.locator('#paletteFab');
    await expect(dock).toHaveAttribute('aria-controls', 'fabMenu');
    await dock.click();
    await expect(page.locator('#fabMenu')).toBeVisible();

    /* Settings and the command palette, and nothing else. */
    const entries = await page.locator('#fabMenu .nv-fab-item').allInnerTexts();
    expect(entries).toEqual(['Settings', 'Command palette']);

    /*
     * And each entry has to be something the screen does not already show. A
     * menu that repeats a control a thumb can already reach is the duplicate
     * this was meant to stop being.
     */
    for (const entry of entries) {
      const elsewhere = page.locator('.page.active').getByRole('button', { name: entry, exact: true });
      await expect(elsewhere).toBeHidden();
    }

    await page.keyboard.press('Escape');
    await expect(page.locator('#fabMenu')).toBeHidden();
    await expect(dock).toBeFocused();
    await expect(dock).toHaveAttribute('aria-expanded', 'false');
  });

  /*
   * The gate travels with the control: an action this deployment refuses in
   * the bar is refused in the menu too, or the menu would offer it with
   * nothing to stop it. Neither action the dock carries today has a gate, so
   * the palette's is given that of a feature this deployment does not offer
   * -- notifications -- as a gated action would arrive in the bar.
   */
  test('an action the deployment refuses in the bar is not offered by the menu either', async ({ page }) => {
    await page.addInitScript(() => {
      document.addEventListener('DOMContentLoaded', () => { document.querySelector('#paletteBtn').dataset.feature = 'notifications'; });
    });
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current', demote: ['notifications'] });
    await page.goto('/');
    await expect(ui.screen(page, 'overview')).toBeVisible();
    await ui.enterRepositories(page);
    await page.locator('.repo-card').first().click();
    await page.locator('#page-work.active').waitFor();

    await page.locator('#paletteFab').click();
    await expect(page.locator('#fabMenu')).toBeVisible();
    await expect(page.locator('#fabMenu .nv-fab-item').filter({ hasText: 'Settings' })).toBeVisible();
    await expect(page.locator('#fabMenu .nv-fab-item').filter({ hasText: 'Command palette' })).toBeHidden();
  });
});

test.describe('desktop shell regions', () => {
  test.skip(({ viewport }) => !viewport || viewport.width < 1140, 'the sidebar exists above 1140px');

  test('no screen lays its content underneath the sidebar', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();

    const rail = page.getByRole('navigation', { name: 'Primary' });
    const regions = [
      {
        name: 'workbench',
        open: async () => {
          /* The rail no longer carries a workbench entry -- a repository is
             reached through the inventory rather than as a destination of its
             own. Neural is a view of the open repository, so it lands on this
             same screen, which is what this test measures. */
          await rail.getByRole('button', { name: 'Neural' }).click();
          await page.locator('#page-work.active').waitFor();
        },
        locator: page.locator('#page-work .workspace')
      },
      {
        name: 'overview',
        open: async () => {
          await rail.getByRole('button', { name: 'Overview' }).click();
          await expect(ui.screen(page, 'overview')).toBeVisible();
        },
        locator: page.locator('#page-overview .container')
      },
      {
        name: 'repositories',
        open: async () => {
          await rail.getByRole('button', { name: 'Repositories' }).click();
          await expect(ui.screen(page, 'repos')).toBeVisible();
        },
        locator: page.locator('#page-repos .container')
      }
    ];

    for (const collapsed of [false, true]) {
      if (collapsed) await ui.button(page, 'Collapse the sidebar').click();
      for (const region of regions) {
        await region.open();
        /* Polled, because the inset animates: the frame after a click still
         * holds the previous width. */
        await expect.poll(async () => {
          const edge = await rail.boundingBox();
          const content = await region.locator.boundingBox();
          return content ? Math.round(content.x - (edge.x + edge.width)) : null;
        }, { message: `${region.name} must start after the rail ends` }).toBeGreaterThanOrEqual(0);
      }
    }
  });
});

/*
 * The shell runs to the window's own edges. The rail is a region at the left
 * edge, top to bottom; the screen beside it has all the rest -- its bar across
 * the top from where the rail ends to the right edge, and its content under
 * that, down to the bottom edge. Nothing frames the two, nothing is left
 * unused round them, and none of the three is drawn as a card: a frame
 * floated inside the window is what spent a wide screen on a margin.
 *
 * Measured with the rail wide and with it narrowed, because the screen takes
 * back exactly what the rail gives up.
 */
test.describe('the application shell', () => {
  test.skip(({ viewport }) => !viewport || viewport.width < 1140, 'the rail stands beside the screens above 1140px');

  for (const [name, address, screen, region] of [
    ['the overview', '/', 'overview', '.container'],
    ['the workbench', '/#/sandbox/demo@main/files', 'work', '.workspace']
  ]) {
    test(`runs to every edge of the window on ${name}`, async ({ page }) => {
      await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
      await page.goto(address);
      const shown = ui.screen(page, screen);
      await expect(shown).toBeVisible();

      const parts = [
        await page.getByRole('navigation', { name: 'Primary' }).elementHandle(),
        await shown.locator('header').first().elementHandle(),
        await shown.locator(region).first().elementHandle()
      ];
      const measure = () => page.evaluate(([railNode, barNode, regionNode]) => {
        const read = node => {
          const rect = node.getBoundingClientRect();
          const style = getComputedStyle(node);
          return {
            left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom,
            corners: [style.borderTopLeftRadius, style.borderTopRightRadius, style.borderBottomRightRadius, style.borderBottomLeftRadius]
          };
        };
        return {
          window: { width: innerWidth, height: innerHeight },
          page: { width: document.documentElement.scrollWidth, height: document.documentElement.scrollHeight },
          rail: read(railNode), bar: read(barNode), region: read(regionNode)
        };
      }, parts);
      const near = (received, expected, what) => expect(Math.abs(received - expected), `${what}: ${received} against ${expected}`).toBeLessThanOrEqual(0.5);

      for (const narrowed of [false, true]) {
        if (narrowed) {
          const wide = (await measure()).rail.right;
          await ui.button(page, 'Collapse the sidebar').click();
          /* The rail and the screen beside it move together and take a moment to arrive. */
          await expect.poll(async () => {
            const now = await measure();
            return now.rail.right < wide - 80 && Math.abs(now.bar.left - now.rail.right) <= 0.5 && Math.abs(now.region.left - now.rail.right) <= 0.5;
          }, { message: 'the screen takes back what the rail gives up' }).toBe(true);
        }
        const seen = await measure();
        const state = narrowed ? 'narrowed' : 'wide';

        near(seen.rail.left, 0, `${state}: the rail starts at the left edge`);
        near(seen.rail.top, 0, `${state}: the rail starts at the top edge`);
        near(seen.rail.bottom, seen.window.height, `${state}: the rail ends at the bottom edge`);

        near(seen.bar.left, seen.rail.right, `${state}: the bar starts where the rail ends`);
        near(seen.bar.top, 0, `${state}: the bar is at the top edge`);
        near(seen.bar.right, seen.window.width, `${state}: the bar ends at the right edge`);

        near(seen.region.left, seen.rail.right, `${state}: the content starts where the rail ends`);
        expect(Math.abs(seen.region.top - seen.bar.bottom), `${state}: the content starts under the bar`).toBeLessThanOrEqual(1);
        near(seen.region.right, seen.window.width, `${state}: the content ends at the right edge`);
        near(seen.region.bottom, seen.window.height, `${state}: the content ends at the bottom edge`);

        /* A region of the shell has square corners; a rounded one is a card floated on it. */
        for (const part of ['rail', 'bar', 'region']) {
          expect(seen[part].corners, `${state}: the ${part} is not drawn as a card`).toEqual(['0px', '0px', '0px', '0px']);
        }
        /* And the window is the whole of it: nothing hangs past an edge to be scrolled to. */
        expect(seen.page.width, `${state}: the page is as wide as the window`).toBeLessThanOrEqual(seen.window.width);
        expect(seen.page.height, `${state}: the page is as tall as the window`).toBeLessThanOrEqual(seen.window.height);
      }
    });
  }
});

/*
 * The mobile menu had no height limit and no overflow. It carries fourteen
 * entries, so it grew past the bottom of the screen and everything below the
 * fold was clipped away with no way to reach it -- Settings, the last entry,
 * simply did not exist on a phone. The guard is that the last entry can be
 * brought into view, which is the property that actually matters; capping the
 * height without making it scroll would pass a check on height alone.
 */
test.describe('the mobile menu', () => {
  test.skip(({ viewport }) => !viewport || viewport.width >= 900, 'the menu is a phone surface');

  test('scrolls, so its last entry can be reached', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();

    await page.locator('[data-nav="more"]').click();
    const sheet = page.locator('#sheet');
    await expect(sheet).toBeVisible();

    /*
     * It must not extend past the screen it is drawn on -- measured against
     * the viewport, which is what a fixed layer is positioned against.
     * boundingBox() reports document coordinates, so on a page scrolled down a
     * little it put a sheet that fits perfectly well past the bottom of the
     * screen by exactly the scroll offset.
     *
     * And measured once it has arrived. The sheet slides up from thirty pixels
     * below its resting place, so a rect read while that is still running is
     * the rect of a sheet part way through the journey: it reported a sheet
     * hanging off the bottom of the screen by whatever was left of the slide.
     */
    const box = await sheet.evaluate(async node => {
      await Promise.all(node.getAnimations().map(animation => animation.finished.catch(() => {})));
      const rect = node.getBoundingClientRect();
      return { top: rect.top, bottom: rect.bottom, viewport: window.innerHeight };
    });
    expect(box.top).toBeGreaterThanOrEqual(0);
    expect(box.bottom).toBeLessThanOrEqual(box.viewport + 1);

    /*
     * The entry has to end up inside the sheet's own box, not merely inside
     * the viewport. Asking Playwright to scroll it into view and then checking
     * the viewport passes either way: with no scroll container it scrolls the
     * page instead, which moves the whole sheet and satisfies the check while
     * the entry is still clipped away by the sheet's overflow. The clipping is
     * the defect, so the clipping is what the guard has to measure.
     */
    const last = sheet.locator('.sheet-item').last();
    const reading = await sheet.evaluate(node => {
      const overflows = node.scrollHeight > node.clientHeight + 1;
      /*
       * overflow:hidden is still scrollable from script -- setting scrollTop
       * moves it -- and is not scrollable by a finger at all. So the state is
       * read before scrolling: an overflowing box that is not auto or scroll
       * is a box whose tail no one can reach, however well scrollTop works.
       */
      const usable = /^(auto|scroll)$/.test(getComputedStyle(node).overflowY);
      node.scrollTop = node.scrollHeight;
      const box = node.getBoundingClientRect();
      const entry = node.querySelector('.sheet-item:last-of-type').getBoundingClientRect();
      return { overflows, usable, top: entry.top - box.top, bottom: box.bottom - entry.bottom };
    });
    if (reading.overflows) expect(reading.usable, 'an overflowing menu has to be scrollable').toBe(true);
    expect(reading.top).toBeGreaterThanOrEqual(-1);
    expect(reading.bottom).toBeGreaterThanOrEqual(-1);

    /* And it has to be pressable where it ended up, not merely painted. */
    await expect(last).toBeEnabled();
  });
});

/*
 * The inventory's controls stay reachable while the list moves.
 *
 * An inventory is a list you scroll and then want to narrow, and the control
 * for narrowing it sat at the top of that scroll -- so filtering meant
 * scrolling all the way back before you could begin. On a phone, where the
 * list is one card per row and the scroll is long, that is most of the screen's
 * work.
 */
test.describe('the inventory toolbar', () => {
  test.skip(({ viewport }) => !viewport || viewport.width >= 901, 'the phone layout');

  test('stays under the bar while the list scrolls past it', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/');
    await expect(ui.screen(page, 'overview')).toBeVisible();
    await ui.enterRepositories(page);
    await expect(ui.screen(page, 'repos')).toBeVisible();

    /* A single repository does not scroll, so there is nothing to stay put
       through. The list is lengthened here to give it something. */
    await page.evaluate(() => {
      const grid = document.getElementById('repoGrid');
      const card = grid.firstElementChild;
      for (let index = 0; index < 8; index += 1) grid.appendChild(card.cloneNode(true));
    });

    const filter = page.getByRole('searchbox', { name: 'Filter repositories' });
    await expect(filter).toBeInViewport();

    await page.evaluate(() => window.scrollTo(0, 1200));
    await expect.poll(() => page.evaluate(() => Math.round(window.scrollY))).toBeGreaterThan(600);

    /* Still on screen, and still under the bar rather than behind it. */
    await expect(filter).toBeInViewport();
    const placement = await page.evaluate(() => {
      const head = document.querySelector('#page-repos .page-head').getBoundingClientRect();
      const bar = document.querySelector('#page-repos .topbar').getBoundingClientRect();
      return { headTop: head.top, barBottom: bar.bottom };
    });
    expect(placement.headTop).toBeGreaterThanOrEqual(placement.barBottom - 1);
  });
});

/*
 * The workbench's tab strip shows every destination it carries.
 *
 * It used to scroll. Ten destinations needed 944px in an 835px box, so the
 * tenth -- Governance -- was drawn at x1400 against an edge at x1417: 17px of
 * a 120px tab, underneath the 18px fade that was supposed to announce it. The
 * fade worked and the outcome did not, which is the whole lesson: a strip that
 * declares "there is more" still reads as a strip that ends, and a reader who
 * never drags never learns the destination exists.
 *
 * So the strip wraps instead, and this asserts the outcome rather than the
 * apparatus: every tab is fully inside the strip's box. A guard on the fade
 * passed the entire time the tab was invisible.
 */
test.describe('the workbench tab strip', () => {
  /* Below the breakpoint the bottom navigation carries these destinations and
     the strip is not on the screen at all. */
  test.skip(({ viewport }) => !viewport || viewport.width < 901, 'the strip exists above 900px');

  test('shows every destination without scrolling', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();

    const strip = page.locator('.tabs').first();
    await expect(strip).toBeVisible();

    const clipped = await strip.evaluate(node => {
      const box = node.getBoundingClientRect();
      return [...node.querySelectorAll('.tab')]
        .filter(tab => tab.offsetParent !== null)
        .map(tab => {
          const r = tab.getBoundingClientRect();
          return { name: tab.textContent.trim(), over: Math.round(Math.max(box.left - r.left, r.right - box.right)) };
        })
        .filter(entry => entry.over > 1);
    });
    expect(clipped, 'every destination has to be fully on screen').toEqual([]);

    /* And the box itself does not scroll: nothing is parked outside it. */
    const scrolls = await strip.evaluate(node => node.scrollWidth - node.clientWidth);
    expect(scrolls, 'a wrapped strip has nothing to scroll to').toBeLessThanOrEqual(1);
  });
});

/*
 * The artwork stays on the screen it decorates. On a phone it hung sixty-four
 * pixels past the right edge, so the viewport clipped the spiral through its
 * middle and left a straight cut where the arm should have faded -- which
 * reads as a rendering fault rather than as decoration.
 */
test('the inventory artwork is not clipped by the edge of the screen', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  await ui.enterRepositories(page);
  await expect(ui.screen(page, 'repos')).toBeVisible();

  const art = page.locator('#gxHeroArt');
  const box = await art.evaluate(node => {
    const rect = node.getBoundingClientRect();
    const hero = node.closest('.gx-hero').getBoundingClientRect();
    const words = [...node.closest('.gx-hero').querySelectorAll('.gx-title, .gx-lede')].map(item => item.getBoundingClientRect());
    return { left: rect.left, right: rect.right, top: rect.top, bottom: rect.bottom, viewport: window.innerWidth,
      hero: { top: hero.top, bottom: hero.bottom, left: hero.left, width: hero.width },
      words: Math.max(...words.map(item => item.right)), drawn: node.dataset.nebulaMounted === 'true',
      layered: getComputedStyle(node).position === 'absolute' };
  });
  expect(box.left).toBeGreaterThanOrEqual(-1);
  expect(box.right).toBeLessThanOrEqual(box.viewport + 1);
  /* Inside its hero top to bottom, so the hero's clip never cuts it into a band. */
  expect(box.top).toBeGreaterThanOrEqual(box.hero.top - 1);
  expect(box.bottom).toBeLessThanOrEqual(box.hero.bottom + 1);
  /*
   * Beside the copy on every screen, never stacked above it: on a phone a
   * stage of its own pushed the headline down and made the hero a picture
   * with a caption. The headline and the sentence end before the disc's
   * middle, so only the mask's fading edge ever meets them.
   */
  expect(box.layered, 'the artwork is layered beside the copy, not given a row of its own').toBe(true);
  expect(box.left, 'the artwork keeps to the right side of the hero').toBeGreaterThanOrEqual(box.hero.left + box.hero.width * 0.4);
  if (box.drawn) expect(box.words, 'the copy stops short of the disc').toBeLessThanOrEqual((box.left + box.right) / 2);

  /* And the page it sits on gains no horizontal scroll from it. */
  const overflow = await page.evaluate(() => document.body.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(1);
});

/*
 * The neural section, which is where two layout faults surfaced at once.
 *
 * On a phone, opening it pushed the layout viewport from 393 pixels out to
 * 892 and zoomed the whole application down to fit -- because three
 * long-labelled buttons in its header could not wrap and could not shrink, so
 * their combined minimum width became the page's. Nothing about that is
 * visible as an overflow: the document reports no horizontal scroll, because
 * the viewport itself moved. The width of the viewport is the thing to watch.
 *
 * On a desktop its three columns were chosen by a media query, which asks how
 * wide the window is. The pane is not the window -- beside the rail and the
 * file tree it is a little over eight hundred pixels on a 1440px screen -- so a
 * layout whose tracks add up to 946 overflowed its own container while the
 * window stayed comfortably above the breakpoint.
 */
test.describe('the neural section', () => {
  async function openNeural(page) {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();
    await ui.openTab(page, 'neural');
    await expect(page.locator('#tab-neural.active')).toBeVisible();
  }

  test('does not widen the page it opens on', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();

    const before = await page.evaluate(() => window.innerWidth);
    await ui.openTab(page, 'neural');
    await expect(page.locator('#tab-neural.active')).toBeVisible();

    await expect.poll(() => page.evaluate(() => window.innerWidth),
      { message: 'opening the neural section must not move the viewport' }).toBe(before);
    const overflow = await page.evaluate(() => document.body.scrollWidth - window.innerWidth);
    expect(overflow).toBeLessThanOrEqual(1);

    /*
     * And the mechanism, because the symptom is not reliably reproducible.
     *
     * The fault was a child of the pane that could not shrink: a grid item's
     * minimum width defaults to its content's minimum, so an item whose
     * content will not fold becomes a floor the track cannot go below, and
     * that floor propagates outward until the browser widens the layout
     * viewport and zooms the page down to fit. Nothing reports it as an
     * overflow, because the viewport is what moved.
     *
     * Whether it bites depends on what the section has loaded -- with an empty
     * signal replay everything folds and the broken layout looks fine, which
     * is why a check written against the symptom alone passed on the code that
     * had the defect. What holds regardless is that no child of the pane
     * carries that floor.
     */
    const floors = await page.evaluate(() => {
      const shell = document.querySelector('.neural-shell');
      return [...shell.children]
        .map(node => ({ tag: node.tagName + '.' + String(node.className).split(' ')[0], min: getComputedStyle(node).minWidth }))
        .filter(entry => entry.min === 'auto');
    });
    expect(floors, 'every child of the neural pane must be able to shrink').toEqual([]);
  });

  test('lays itself out inside its own pane, not the window', async ({ page }) => {
    await openNeural(page);

    /*
     * Measured against the pane rather than the viewport, because the defect
     * was a pane narrower than the window: everything fitted the screen and
     * still overflowed the surface it was drawn on.
     */
    const escaping = await page.evaluate(() => {
      const shell = document.querySelector('.neural-shell');
      const bounds = shell.getBoundingClientRect();
      const out = [];
      for (const node of shell.children) {
        const box = node.getBoundingClientRect();
        if (box.width === 0) continue;
        if (box.right > bounds.right + 1 || box.left < bounds.left - 1) {
          out.push({ tag: node.tagName, over: Math.round(box.right - bounds.right) });
        }
      }
      return out;
    });
    expect(escaping).toEqual([]);
  });
});

/*
 * Arriving by link leaves the workbench with something in it.
 *
 * The route's fourth segment is a tab name, and it was handed to switchTab
 * unchecked. switchTab marks the chosen tab by toggling `active` against every
 * tab and every pane -- so a name that matches nothing does not select
 * nothing, it *deselects everything*, and the workbench draws its chrome
 * around an empty hole.
 *
 * The segment this suite has always used, /files, is one of those names: it is
 * never a tab, so ten tests in this file have been entering a blanked
 * workbench and asserting happily around the hole. Nothing here asserted that
 * the workbench had any content, which is why the suite could not see it.
 *
 * Both halves are guarded: an unrecognised segment still lands somewhere, and
 * whatever it lands on is exactly one tab and its one pane.
 */
test.describe('entering the workbench by link', () => {
  /* 'nosuchtab' is the unknown-but-parseable case: the route's own segment
     matcher is [a-z]+, so a hyphenated name never reaches the workbench at all
     -- it fails to parse and the app goes home, which is right. */
  for (const route of ['files', 'editor', 'commits', 'nosuchtab']) {
    test(`leaves exactly one section showing for /${route}`, async ({ page }) => {
      await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
      await page.goto(`/#/sandbox/demo@main/${route}`);
      await page.locator('#page-work.active').waitFor();

      await expect.poll(async () => page.evaluate(() => {
        const shown = [...document.querySelectorAll('.tabpane')]
          .filter(pane => getComputedStyle(pane).display !== 'none');
        return {
          tabs: document.querySelectorAll('.tab.active').length,
          panes: shown.length,
          height: shown.length === 1 ? Math.round(shown[0].getBoundingClientRect().height) : 0
        };
      }), { message: 'a link must land on one section, and that section must be drawn' })
        .toEqual({ tabs: 1, panes: 1, height: expect.any(Number) });

      const height = await page.evaluate(() => {
        const pane = [...document.querySelectorAll('.tabpane')]
          .find(node => getComputedStyle(node).display !== 'none');
        return Math.round(pane.getBoundingClientRect().height);
      });
      expect(height, 'the section that is showing has to occupy real space').toBeGreaterThan(80);
    });
  }
});

/*
 * The work surface is on the screen when the workbench opens.
 *
 * The trust summary is five fields of prose, and on a phone it drew all five
 * as full cards: 393px of an 820px screen, before anything the reader came to
 * do. The editor pane below it kept a near-viewport minimum height, so its
 * empty state -- centred in that pane by margin:auto -- was pushed past the
 * fold and came to rest underneath the bottom navigation, clipped off the
 * bottom of the screen.
 *
 * Collapsing the detail is not the same as hiding the signal: the rollup keeps
 * every evidence state on the screen, and the prose is one tap away. What this
 * asserts is the outcome that was actually broken -- that the active pane has
 * real, unobstructed room above the navigation when the workbench opens.
 */
test.describe('the workbench work surface', () => {
  test.skip(({ viewport }) => !viewport || viewport.width > 900, 'the fold is a phone problem');

  test('is on the screen, above the navigation, when the workbench opens', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/editor');
    await page.locator('#page-work.active').waitFor();
    await page.locator('#trustSummary').waitFor();
    await page.waitForTimeout(600);

    const reading = await page.evaluate(() => {
      const pane = [...document.querySelectorAll('.tabpane')]
        .find(node => getComputedStyle(node).display !== 'none');
      const nav = document.querySelector('#bottomNav');
      const navTop = nav && getComputedStyle(nav).display !== 'none'
        ? nav.getBoundingClientRect().top : window.innerHeight;
      const card = document.querySelector('#editorEmpty');
      const rect = card.getBoundingClientRect();
      return {
        paneTop: Math.round(pane.getBoundingClientRect().top),
        cardTop: Math.round(rect.top),
        cardBottom: Math.round(rect.bottom),
        navTop: Math.round(navTop)
      };
    });

    /* The pane has to begin above the halfway line: what sits over it is
       context, and context must not own most of the first screen. */
    expect(reading.paneTop, 'the work surface must start in the top half of the screen')
      .toBeLessThan(410);
    /* And the thing it draws has to be entirely clear of the navigation. */
    expect(reading.cardBottom, 'the pane content must clear the bottom navigation')
      .toBeLessThanOrEqual(reading.navTop);
    expect(reading.cardTop, 'the pane content must not start off the top').toBeGreaterThan(0);
  });
});

/*
 * The file tree draws icons, not typography.
 *
 * A directory was a Unicode triangle and a file was U+00B7 -- a period -- set
 * at 15px in the muted colour. Against a list of filenames that reads as
 * nothing at all, and the tree is the workbench's primary navigation: it is
 * the control a reader uses most and the one that said least.
 *
 * The rest of the product draws stroked SVG at 1.7, so this asserts the tree
 * agrees with it: every row's icon slot holds a drawn mark and carries no text
 * of its own.
 */
test('every row in the file tree is marked with a drawn icon', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/tree*', route => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify([
      { name: 'src', path: 'src', type: 'dir' },
      { name: 'README.md', path: 'README.md', type: 'file', size: 4821 }
    ])
  }));
  await page.goto('/#/sandbox/demo@main/editor');
  await page.locator('#page-work.active').waitFor();
  await page.locator('#tree .tree-item').first().waitFor();

  const rows = await page.evaluate(() => [...document.querySelectorAll('#tree .tree-item')]
    .map(row => {
      const slot = row.querySelector('.ti-icon');
      return {
        name: row.querySelector('.ti-name') ? row.querySelector('.ti-name').textContent : '',
        hasSlot: !!slot,
        drawn: !!(slot && slot.querySelector('svg')),
        text: slot ? slot.textContent.trim() : ''
      };
    }));

  expect(rows.length, 'the fixture has to produce rows to inspect').toBeGreaterThan(0);
  expect(rows.filter(row => !row.drawn), 'every row needs a drawn mark').toEqual([]);
  expect(rows.filter(row => row.text !== ''), 'no row may fall back to a text glyph').toEqual([]);
});

/*
 * An empty repository is not told to pick a file.
 *
 * The editor's resting state says "Pick a file from the constellation on the
 * left, or press Ctrl K to jump anywhere" -- correct when there are files, and
 * an instruction that cannot be followed when there are none. The tree said
 * "Empty repository" in the same breath, so the workbench contradicted itself
 * on the first screen a new repository ever shows.
 */
test('an empty repository is not asked to open a file that does not exist', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/editor');
  await page.locator('#page-work.active').waitFor();
  /* The fixture's tree is empty, which is the case under test. */
  await expect(page.locator('#tree')).toContainText('Empty repository');

  /*
   * Read as innerText, not textContent: both wordings live in the DOM and one
   * is hidden, so textContent contains the sentence that is not on the screen
   * and would report the contradiction as unfixed forever.
   */
  const empty = page.locator('#editorEmpty');
  await expect(empty).toBeVisible();
  await expect(empty, 'nothing may point at a file list that has no files')
    .not.toContainText(/Pick a file|tap Files/i, { useInnerText: true });
  await expect(empty, 'the reader needs the action that does apply')
    .toContainText(/add the first one/i, { useInnerText: true });
});

/*
 * Every icon slot in the workbench holds a drawn mark.
 *
 * The product draws stroked SVG on a 24 box everywhere it was designed, and
 * typed Unicode everywhere it was not: a period for a file, a diamond for
 * provider-verified evidence, a sparkle standing equally for an unopened file
 * and an untagged release, and five geometric shapes for the neural modes.
 * Typed glyphs take their weight, alignment and often their very presence from
 * whichever font answers, which is why they never matched the icons beside
 * them.
 *
 * Written as one guard over the slots rather than one guard per slot, because
 * the failure was systemic: each was defensible alone and they were only wrong
 * together.
 */
test('no icon slot falls back to a typed glyph', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/repo/sandbox/demo/tree*', route => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify([
      { name: 'src', path: 'src', type: 'dir' },
      { name: 'README.md', path: 'README.md', type: 'file', size: 4821 }
    ])
  }));
  await page.goto('/#/sandbox/demo@main/editor');
  await page.locator('#page-work.active').waitFor();
  await page.locator('#tree .tree-item').first().waitFor();
  await page.locator('#trustSummary').waitFor();

  const offenders = await page.evaluate(() => {
    const slots = [
      ['file tree', '#tree .tree-item .ti-icon'],
      ['trust evidence', '.trust-evidence-icon'],
      ['empty state', '#editorEmpty .empty-icon'],
      ['neural mode', '.neural-mode > span']
    ];
    const bad = [];
    for (const [where, selector] of slots) {
      const found = [...document.querySelectorAll(selector)];
      if (!found.length) { bad.push({ where, why: 'no slot found to inspect' }); continue; }
      for (const slot of found) {
        /* An svg with nothing in it draws nothing: the mark is a shape inside one. */
        if (!slot.querySelector('svg :is(path, circle, ellipse, rect, line, polyline, polygon, use)')) bad.push({ where, why: 'slot holds no drawn mark' });
        else if (slot.textContent.trim() !== '') {
          bad.push({ where, why: `slot carries text: ${slot.textContent.trim()}` });
        }
      }
    }
    return bad;
  });

  expect(offenders, 'every icon slot must draw its mark').toEqual([]);
});

/*
 * The containment control is painted from the theme it is shown in.
 *
 * Activate Emergency Shield ran a gradient from rose to brand violet -- the
 * only gradient in the product that crosses hues, where the primary button
 * runs accent into deeper accent and stays in its family. Half the most
 * destructive control in the application was wearing the brand colour.
 *
 * Underneath that was something a screenshot would not show: the rose was the
 * literal #F43F6E, which is the *dark* theme's red. In light mode this one
 * control painted itself out of the wrong palette. So the assertion is on the
 * mechanism that failed -- the control resolves its colour from the theme in
 * force -- rather than on any particular colour being pretty.
 */
test('the emergency control takes its colour from the active theme', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/neural');
  await page.locator('#page-work.active').waitFor();
  const control = page.locator('#neuralEmergencyBtn');
  await control.waitFor();

  const read = async theme => page.evaluate(async wanted => {
    document.documentElement.dataset.theme = wanted;
    await new Promise(resolve => requestAnimationFrame(resolve));
    const node = document.getElementById('neuralEmergencyBtn');
    return {
      painted: getComputedStyle(node).backgroundImage,
      red: getComputedStyle(document.documentElement).getPropertyValue('--danger').trim()
    };
  }, theme);

  const dark = await read('dark');
  const light = await read('light');

  expect(dark.red, 'the two themes must actually define different reds').not.toBe(light.red);
  expect(dark.painted, 'the control has to be painted with a gradient').toContain('gradient');
  expect(light.painted, 'switching theme has to repaint this control')
    .not.toBe(dark.painted);

  /*
   * And every stop in it is a red, whichever theme is in force: the control
   * that contains a repository wears the one hue kept for what destroys.
   */
  for (const [name, reading] of [['dark', dark], ['light', light]]) {
    const stops = [...reading.painted.matchAll(/rgba?\((\d+),\s*(\d+),\s*(\d+)/g)].map(stop => stop.slice(1, 4).map(Number));
    expect(stops.length, `${name}: the gradient names its stops`).toBeGreaterThanOrEqual(2);
    for (const [red, green, blue] of stops) {
      expect(red, `${name}: rgb(${red}, ${green}, ${blue}) is a red`).toBeGreaterThan(Math.max(green, blue) * 1.5);
    }
  }
});

/*
 * Controls are big enough to hit.
 *
 * WCAG 2.2 asks for 24 by 24 (2.5.8), and the neural pane missed it twice. The
 * signal-filter checkboxes were 15 square with 14px between them, which is too
 * small and too close for the spacing exception to rescue. The replay slider
 * was worse and not really a WCAG question at all: the input was four pixels
 * tall. Eight hundred and five wide, four tall. Dragging it was a matter of
 * luck, and the same file already had the answer -- the Time Machine scrubber
 * is a 34px control with an 8px track and a 26px thumb.
 *
 * Measured on the elements a pointer actually lands on, in the pane where they
 * live, because that is where the sizes came out wrong.
 */
test('controls are large enough to hit', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/editor');
  await page.reload();
  await page.locator('#page-work.active').waitFor();

  /*
   * Visited pane by pane, because a control only has a size where it is drawn:
   * an undersized checkbox on Push files measures zero from the neural pane
   * and is filtered out as invisible, which is how the first version of this
   * guard passed while the upload page's own checkbox was still 18 square.
   */
  const undersized = [];
  for (const tab of ['neural', 'upload']) {
    await ui.openTab(page, tab);
    await page.waitForTimeout(700);
    undersized.push(...await page.evaluate(pane => {
      const targets = [
        ...document.querySelectorAll('#tab-neural input[data-neural-filter]'),
        ...document.querySelectorAll('#neuralTimeline'),
        ...document.querySelectorAll('.check input[type=checkbox]')
      ];
      return targets
        .filter(node => node.offsetParent !== null)
        .map(node => {
          const box = node.getBoundingClientRect();
          return {
            pane,
            what: node.id || node.getAttribute('data-neural-filter'),
            width: Math.round(box.width),
            height: Math.round(box.height)
          };
        })
        .filter(entry => entry.width < 24 || entry.height < 24);
    }, tab));
  }

  expect(undersized, 'every one of these must be at least 24 by 24').toEqual([]);
});
/*
 * Governance fits a 320px screen, including when it has bad news.
 *
 * WCAG 1.4.10 asks that content work at 320 CSS px without scrolling in two
 * directions. The governance pane did, until it had to show an error: the
 * message carries the request that failed, a URL is one long unbreakable
 * token, and .gov-shell is a grid whose items keep the default min-width:auto.
 * That automatic minimum is the item's min-content width, so the URL set the
 * width of the row -- 334px of content in a 264px box -- and the heading
 * stretched to match. Forty-two pixels of the page hung off the side.
 *
 * The same shape as the neural pane's blowout: a propagating minimum nobody
 * asked for, on a grid, discovered only at a width nobody had looked at.
 *
 * Resized rather than loaded at 320, because that is what zooming and rotating
 * a device do -- and the fault only appeared on resize.
 */
test('the governance pane fits a 320px screen while reporting a failure', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/editor');
  await page.reload();
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'governance');
  await page.waitForTimeout(800);

  await page.setViewportSize({ width: 320, height: 560 });
  await page.waitForTimeout(900);

  const reading = await page.evaluate(() => {
    const limit = document.documentElement.clientWidth;
    const escaping = [];
    for (const node of document.querySelectorAll('#tab-governance *')) {
      const box = node.getBoundingClientRect();
      if (!box.width || !box.height) continue;
      if (box.right > limit + 2 && getComputedStyle(node).position !== 'fixed') {
        escaping.push(`${node.tagName.toLowerCase()} ${Math.round(box.width)}px`);
      }
    }
    return { limit, documentOverflow: document.body.scrollWidth - limit, escaping: escaping.slice(0, 4) };
  });

  expect(reading.limit).toBe(320);
  expect(reading.escaping, 'nothing in the governance pane may hang off a 320px screen').toEqual([]);
  expect(reading.documentOverflow, 'the page must not scroll sideways at 320px').toBeLessThanOrEqual(2);
});

/*
 * Every intelligence mode is on the screen at once.
 *
 * Below 900px the mode list became a horizontal strip with its scrollbar
 * hidden and a fade at the edge -- 774px of destinations inside a 270px
 * scroller, about one and four fifths of them visible. That is the same
 * arrangement, and the same argument, as the tab strip: a fade tells a reader
 * there is more, and a reader who never drags still never learns the other
 * three modes exist. Primary navigation does not go behind a sideways scroll.
 *
 * It wraps now, and this asserts the outcome rather than the apparatus: every
 * mode inside its container, and nothing to scroll to. A mode's name is one
 * line at every phone width: where two columns would break a name inside the
 * word, the list is one column.
 */
test('every neural mode is reachable without dragging', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/editor');
  await page.reload();
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'neural');
  await page.waitForTimeout(800);
  await page.setViewportSize({ width: 320, height: 640 });
  await page.waitForTimeout(900);

  const reading = await page.evaluate(() => {
    const list = document.querySelector('.neural-mode-list');
    if (!list) return { missing: true };
    const box = list.getBoundingClientRect();
    const clipped = [...list.querySelectorAll('.neural-mode')]
      .filter(node => node.offsetParent !== null)
      .map(node => {
        const rect = node.getBoundingClientRect();
        return {
          name: (node.textContent || '').trim().slice(0, 18),
          over: Math.round(Math.max(box.left - rect.left, rect.right - box.right))
        };
      })
      .filter(entry => entry.over > 1);
    const broken = [...list.querySelectorAll('.neural-mode b')]
      .filter(name => name.getBoundingClientRect().height > parseFloat(getComputedStyle(name).fontSize) * 1.9)
      .map(name => (name.textContent || '').trim());
    return { clipped, broken, scrolls: list.scrollWidth - list.clientWidth, modes: list.querySelectorAll('.neural-mode').length };
  });

  expect(reading.missing, 'the mode list has to be present to inspect').toBeUndefined();
  expect(reading.modes, 'all five modes should be rendered').toBeGreaterThanOrEqual(5);
  expect(reading.clipped, 'every mode must be fully inside the list').toEqual([]);
  expect(reading.broken, 'a mode\'s name is one line, never broken inside a word').toEqual([]);
  expect(reading.scrolls, 'a wrapped list has nothing to scroll to').toBeLessThanOrEqual(1);

  /* Wide enough for two columns, a phone has two: one column there is a longer rail for nothing. */
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(600);
  const wide = await page.evaluate(() => {
    const modes = [...document.querySelectorAll('.neural-mode-list .neural-mode')].filter(node => node.offsetParent !== null);
    return {
      columns: new Set(modes.map(node => Math.round(node.getBoundingClientRect().left))).size,
      broken: modes.map(node => node.querySelector('b')).filter(name => name.getBoundingClientRect().height > parseFloat(getComputedStyle(name).fontSize) * 1.9).length
    };
  });
  expect(wide).toEqual({ columns: 2, broken: 0 });
});

/*
 * The floating action stands in the bottom navigation's band.
 *
 * It was anchored above the navigation, and on a narrow screen that put it
 * over whatever the page had in its lower right: the end of a field on Push,
 * a button on Safeguards, the graph's own controls on Neural, another at
 * every height. It stepped aside while the reader moved down the page, which
 * did nothing for a reader who had not moved.
 *
 * So it has a place of its own: the trailing end of the band the navigation
 * already holds, with the navigation ending short of it. What passes under
 * that band passes under the navigation as well, and the page keeps room
 * below its last line for it. It no longer moves, so there is no state in
 * which it is on screen and out of reach.
 */
test.describe('the floating action', () => {
  test.skip(({ viewport }) => !viewport || viewport.width > 900, 'it exists below 901px');

  const band = page => page.evaluate(() => {
    const box = element => { const r = element.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom }; };
    const dock = document.querySelector('#paletteFab');
    const middle = dock.getBoundingClientRect();
    const reached = document.elementFromPoint(middle.left + middle.width / 2, middle.top + middle.height / 2);
    return {
      dock: box(dock), nav: box(document.querySelector('#bottomNav')),
      width: document.documentElement.clientWidth, height: window.innerHeight,
      reached: Boolean(reached && reached.closest('#paletteFab')),
      opacity: getComputedStyle(dock).opacity
    };
  });
  const open = async (page, section) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto(`/#/sandbox/demo@main/${section}`);
    await page.locator('#page-work.active').waitFor();
    await expect(page.locator('#paletteFab')).toBeVisible();
    await page.waitForTimeout(600);
  };

  /* The sections where it lay over a control of the page. */
  for (const section of ['upload', 'neural', 'safeguards', 'audit']) {
    test(`stands beside the navigation, inside its band, on ${section}`, async ({ page }) => {
      await open(page, section);
      const at = await band(page);
      expect(at.dock.top, 'no higher than the navigation').toBeGreaterThanOrEqual(at.nav.top - 0.5);
      expect(at.dock.bottom, 'no lower than the navigation').toBeLessThanOrEqual(at.nav.bottom + 0.5);
      expect(Math.abs((at.dock.top + at.dock.bottom) - (at.nav.top + at.nav.bottom)), 'centred on the band').toBeLessThanOrEqual(1);
      const gap = at.dock.left - at.nav.right;
      expect(gap, 'the navigation ends short of it').toBeGreaterThanOrEqual(6);
      expect(gap, 'and no further than that').toBeLessThanOrEqual(12);
      expect(Math.round(at.width - at.dock.right), 'the margin the navigation keeps on its other side').toBe(Math.round(at.nav.left));
      expect(at.reached, 'a press on it reaches it').toBe(true);
    });
  }

  test('stays where it is as the page is read down and back', async ({ page }) => {
    await open(page, 'neural');
    const before = await band(page);
    await page.evaluate(() => window.scrollTo(0, 600));
    await page.waitForTimeout(500);
    const down = await band(page);
    expect(down.dock, 'reading down does not move it').toEqual(before.dock);
    expect([down.opacity, down.reached], 'or take it away').toEqual(['1', true]);
    await page.evaluate(() => window.scrollTo(0, 120));
    await page.waitForTimeout(500);
    expect((await band(page)).dock).toEqual(before.dock);
  });

  test('its menu opens over the page, above the band, and Escape hands the press back', async ({ page }) => {
    await open(page, 'upload');
    await page.locator('#paletteFab').click();
    const menu = page.locator('#fabMenu');
    await expect(menu).toBeVisible();
    const at = await band(page);
    /* Measured once it has arrived: it rises into place a little smaller than it ends. */
    await expect.poll(async () => { const box = await menu.boundingBox(); return Math.round(box.x + box.width); },
      { message: 'ending where the button ends' }).toBe(Math.round(at.dock.right));
    const box = await menu.boundingBox();
    expect(box.y + box.height, 'the menu ends above the band').toBeLessThanOrEqual(at.nav.top + 0.5);
    expect(box.x, 'inside the screen').toBeGreaterThanOrEqual(0);
    await page.keyboard.press('Escape');
    await expect(menu).toBeHidden();
    await expect(page.locator('#paletteFab')).toBeFocused();
  });

  test('with nothing to carry, the navigation has the whole band', async ({ page }) => {
    await open(page, 'files');
    const carried = await band(page);
    await page.evaluate(() => { document.querySelector('#paletteFab').hidden = true; });
    const alone = await band(page);
    expect(Math.round(alone.width - alone.nav.right), 'the same margin on both sides').toBe(Math.round(alone.nav.left));
    expect(alone.nav.right, 'wider than with the button beside it').toBeGreaterThan(carried.nav.right + 40);
  });

  for (const section of ['upload', 'safeguards', 'commits']) {
    test(`the end of ${section} scrolls clear of the band`, async ({ page }) => {
      await open(page, section);
      await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
      await page.waitForTimeout(500);
      const reading = await page.evaluate(name => {
        const pane = document.querySelector(`#tab-${name}`).getBoundingClientRect();
        return { end: pane.bottom, height: pane.height, navTop: document.querySelector('#bottomNav').getBoundingClientRect().top };
      }, section);
      expect(reading.height, 'the section is on the page').toBeGreaterThan(100);
      expect(reading.end, 'the section ends above the band').toBeLessThanOrEqual(reading.navTop);
    });
  }
});

/*
 * A message must not land on the navigation. Anchored to the bottom of a
 * phone, a toast sat squarely over the bar and covered every destination in it
 * for as long as it was up.
 */
test('a message never covers the bottom navigation', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();

  const nav = page.locator('#bottomNav');
  if (!(await nav.isVisible())) return;

  /* A message raised the way any is: here, the workbench saying it refreshed. */
  await (await ui.action(page, 'Refresh repo')).click();
  const toast = page.locator('#toasts');
  await expect(toast).toBeVisible();
  await expect(toast.locator('.toast').last()).toContainText('Refreshed');

  const clash = await page.evaluate(() => {
    const box = id => document.getElementById(id).getBoundingClientRect();
    const message = box('toasts');
    const bar = box('bottomNav');
    return !(message.bottom <= bar.top || message.top >= bar.bottom);
  });
  expect(clash, 'the message overlaps the navigation').toBe(false);
});

/*
 * On a phone a message lies over content, so it has to be solid there. The
 * opaque rule for it sat before the translucent panel at the same weight and
 * lost, so every phone toast stayed see-through: the Neural gesture hint
 * showed the header's text through its own.
 */
for (const theme of ['dark', 'light']) {
  test(`a phone message is solid in ${theme}`, async ({ page }) => {
    test.skip(page.viewportSize().width > 900, 'on a wider screen the message sits beside content, over the page ground');
    await page.addInitScript(mode => {
      localStorage.setItem('nv_theme', mode);
      localStorage.setItem('nv_settings', JSON.stringify({ motion: true }));
    }, theme);
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();

    await (await ui.action(page, 'Refresh repo')).click();
    const message = page.locator('#toasts .toast').last();
    await expect(message).toBeVisible();
    await expect(message).toContainText('Refreshed');
    const look = await message.evaluate(element => {
      const style = getComputedStyle(element);
      const probe = document.createElement('canvas').getContext('2d');
      probe.fillStyle = style.backgroundColor;
      probe.fillRect(0, 0, 1, 1);
      return {
        alpha: probe.getImageData(0, 0, 1, 1).data[3],
        filter: style.backdropFilter,
        animation: style.animationName,
        theme: document.documentElement.dataset.theme
      };
    });
    expect(look.theme).toBe(theme);
    expect(look.alpha, 'nothing behind the message shows through it').toBe(255);
    expect(look.filter).toBe('none');
    expect(look.animation, 'it drops from the top it lives at').toBe('toastDrop');
  });
}

test('a message does not move for a reader who asked for less motion', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  await (await ui.action(page, 'Refresh repo')).click();
  const message = page.locator('#toasts .toast').last();
  await expect(message).toBeVisible();
  await expect(message).toContainText('Refreshed');
  expect(await message.evaluate(element => getComputedStyle(element).animationName)).toBe('none');
});

/*
 * Every destination the rail claims to offer, it reaches -- and the two tabs
 * that are destinations rather than views of an open file are both there.
 *
 * Neural and Governance sit side by side in the workbench's tab strip as the
 * only two named surfaces with their own identity and their own capability
 * gate, and only Neural had been promoted to the rail. Governance was also the
 * tenth tab, the one past the fold, so the surface hardest to reach in the
 * whole application was the one with no entry of its own.
 */
test.describe('the rail', () => {
  test.skip(({ viewport }) => !viewport || viewport.width < 1140, 'the rail exists above 1140px');

  test('offers every destination, and each one arrives', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();

    const rail = page.getByRole('navigation', { name: 'Primary' });

    /*
     * The tabs that are applications rather than views.
     *
     * Named here rather than derived, because the first attempt to derive them
     * -- any tab carrying a capability gate -- swept in Push files, which is a
     * gated view of the open repository and not a destination at all. What
     * actually separates these two is that each is its own module with its own
     * state and its own top-level heading inside the pane: the nervous system
     * and the policy twin are applications embedded in the workbench, while
     * commits, issues, releases and the rest are views over provider data.
     * That is a product decision, so it is written down rather than guessed at.
     */
    const promoted = ['neural', 'governance', 'exposure'];
    for (const name of promoted) {
      const entry = rail.locator(`[data-rail="${name}"]`);
      await expect(entry, `${name} is an application of its own and has no rail entry`).toHaveCount(1);
    }

    /* And pressing each entry lands on the thing it names. */
    for (const name of promoted) {
      await rail.locator(`[data-rail="${name}"]`).click();
      await expect(page.locator(`#tab-${name}.active`)).toBeVisible();
      await expect(rail.locator(`[data-rail="${name}"]`)).toHaveAttribute('aria-current', 'page');
    }
  });
});

/*
 * One name, one thing.
 *
 * "Governance" had been the name of two different things at once: the
 * destination where policy is authored, and a view filter inside the graph
 * that hides every node type except the protected-asset-shaped ones. The
 * filter reads no policy data at all -- its whole implementation is a set of
 * node types -- so the shared name promised a relationship that does not
 * exist, and a reader who found one while looking for the other had no way to
 * tell which they had.
 *
 * The filter is named for what it does now. This guards the separation rather
 * than the wording: whatever these two end up called, they must not be called
 * the same thing.
 */
test('the graph filter and the policy destination do not share a name', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'neural');
  await expect(page.locator('#tab-neural.active')).toBeVisible();

  const names = await page.evaluate(() => {
    const clean = node => (node.textContent || '').replace(/[^\p{L}\p{N} ]/gu, ' ').replace(/\s+/g, ' ').trim().toLowerCase();
    return {
      destination: clean(document.querySelector('[data-tab="governance"]')),
      filter: clean(document.querySelector('[data-neural-mode="governance"] b'))
    };
  });

  expect(names.destination.length).toBeGreaterThan(0);
  expect(names.filter.length).toBeGreaterThan(0);
  expect(names.filter,
    'the graph filter and the policy destination must not answer to the same name').not.toBe(names.destination);

  /*
   * And the destination is the one that keeps the word, since it is the one a
   * reader goes looking for. Where the sidebar is on screen it has to agree
   * with the tab; below that width the sidebar is not drawn at all.
   */
  const rail = page.getByRole('navigation', { name: 'Primary' }).locator('[data-rail="governance"]');
  if (await rail.isVisible().catch(() => false)) await expect(rail).toContainText(/governance/i);
});

/*
 * A destination answers to one name, wherever a control points at it.
 *
 * The policy surface had three: "Governance" in the sidebar and on its tab,
 * and "Policy Digital Twin" in the phone menu -- so someone who learned it on
 * a desktop could not find it on a phone, and the other way round. Neural had
 * the same split. Descriptive titles belong to the content: the pane still
 * calls itself the Policy Digital Twin, which is what it is. The controls that
 * lead there say where they lead.
 *
 * And every destination is reachable by name, which Governance was not: it was
 * the one tab with no command-palette entry, so the surface hardest to see in
 * the strip was also the one that could not be jumped to.
 */
test.describe('destination names', () => {
  const DESTINATIONS = [
    { tab: 'neural', name: 'Neural', title: 'Pulsar Map' },
    { tab: 'governance', name: 'Governance', title: 'Kepler Twin' },
    { tab: 'exposure', name: 'Exposure', title: 'Quasar Scanner' }
  ];

  test('every control that leads to a destination calls it the same thing', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();

    for (const { tab, name, title } of DESTINATIONS) {
      const labels = await page.evaluate(selector => {
        const clean = node => node
          ? (node.textContent || '').replace(/[^\p{L}\p{N} ]/gu, ' ').replace(/\s+/g, ' ').trim()
          : null;
        return {
          tab: clean(document.querySelector(`[data-tab="${selector}"]`)),
          /* The first span in a menu row can be a decorative glyph; the name
             is the one that is not hidden from the accessibility tree. */
          menu: clean(document.querySelector(`.sheet-item[data-act="${selector}"] span:not([aria-hidden])`)),
          /* The rail names the system on top; the line beneath opens with the destination's own name. */
          rail: clean(document.querySelector(`[data-rail="${selector}"] .nv-rail-d`)).split(' ')[0],
          system: clean(document.querySelector(`[data-rail="${selector}"] .nv-rail-t`))
        };
      }, tab);

      expect(labels.system, 'the rail entry is titled by its system').toBe(title);
      delete labels.system;
      for (const [where, label] of Object.entries(labels)) {
        if (label === null) continue;
        expect(label, `the ${where} calls this destination "${label}"`).toBe(name);
      }
    }
  });

  /*
   * Each system is named for what it is. Uranus parses code and traces values
   * through it, so it alone is an engine; calling a map, a policy twin, a
   * scanner, a probe or a set of switches an engine would overstate them.
   */
  test('the rail names each system for what it is, and only Uranus an engine', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();
    await expect(page.locator('.nv-rail-nav-security .nv-rail-t')).toHaveText(
      ['Pulsar Map', 'Kepler Twin', 'Quasar Scanner', 'Uranus Engine', 'Parallax Probe', 'Corona Guard']);
    const kickers = await page.evaluate(() => [...document.querySelectorAll('.exposure-kicker, .neural-kicker, .gov-eyebrow, .audit-site-kicker')]
      .map(node => node.textContent));
    expect(kickers.filter(text => /engine/i.test(text) && !/Uranus Engine/.test(text)), 'no other system is called an engine').toEqual([]);
    /* Each name and each purpose on one line at a laptop's width: a wrapped line pushed the rail's foot out of the frame. */
    await page.setViewportSize({ width: 1280, height: 720 });
    const wrapped = await page.evaluate(() => [...document.querySelectorAll('.nv-rail-nav-security :is(.nv-rail-t, .nv-rail-d)')]
      .filter(node => node.getBoundingClientRect().height > parseFloat(getComputedStyle(node).lineHeight) * 1.5)
      .map(node => node.textContent));
    expect(wrapped, 'rail lines that wrap').toEqual([]);
  });

  test('every destination can be reached by name from the palette', async ({ page }) => {
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/files');
    await page.locator('#page-work.active').waitFor();

    for (const { tab, name } of DESTINATIONS) {
      await (await ui.action(page, 'Command palette')).click();
      await expect(page.locator('#paletteScrim:not([hidden])')).toBeVisible();
      await ui.palette(page).fill(name);
      /*
       * By its label, not its accessible name: each row appends a kind badge,
       * so the option announces itself as "Neuralview" and an exact match on
       * the destination's name finds nothing.
       */
      await page.locator('#paletteList .pal-item')
        .filter({ has: page.getByText(name, { exact: true }) })
        .first().click();
      await expect(page.locator(`#tab-${tab}.active`)).toBeVisible();
    }
  });
});

/*
 * The security surfaces are one set.
 *
 * They sit together, in one order, under one name, in the phone menu and the
 * desktop rail. Safeguards is among them and says it opens a dialog, and its
 * label carries no ellipsis -- a reader took the three dots for a glitch. The
 * guard is on adjacency and order, not on styling.
 */
test('the security entries sit together, in the same order, in the menu and the rail', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();

  const groups = await page.evaluate(() => {
    const sheet = [...document.querySelectorAll('#sheet > .sheet-label, #sheet > .sheet-item')];
    const group = name => {
      const at = sheet.findIndex(node => node.classList.contains('sheet-label') && node.textContent.trim() === name);
      const items = [];
      for (const node of sheet.slice(at + 1)) {
        if (!node.classList.contains('sheet-item')) break;
        items.push(node.dataset.act);
      }
      return items;
    };
    const list = document.querySelector('#navRail [aria-labelledby="railSecurityLabel"]');
    const safeguards = document.querySelector('.sheet-item[data-act="safeguards"]');
    return {
      menu: group('Magnetar Sec'),
      repository: group('Repository'),
      rail: list ? [...list.querySelectorAll('[data-rail]')].map(node => node.dataset.rail) : [],
      railLabel: ((document.querySelector('#railSecurityLabel .nv-rail-group-t') || {}).textContent || '').trim(),
      railSafeguards: document.querySelectorAll('#navRail [data-rail="safeguards"]').length,
      safeguardsPopup: safeguards && safeguards.getAttribute('aria-haspopup')
    };
  });

  /* Website checks any address and needs no repository, but it is a security surface like its neighbours. */
  const expected = ['neural', 'governance', 'exposure', 'audit', 'site', 'safeguards'];
  expect(groups.menu).toEqual(expected);
  expect(groups.rail).toEqual(expected);
  expect(groups.railLabel).toBe('Magnetar Sec');
  expect(groups.repository).not.toContain('safeguards');
  /* A section like the others, not a dialog over the page. */
  expect(groups.safeguardsPopup).toBeNull();
  expect(groups.railSafeguards).toBe(1);
  await expect(page.locator('.sheet-item[data-act="safeguards"]')).toHaveText('Safeguards');
});

test('the navigation drawer closes from its own button, by swipe, and by Escape', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  const opener = page.locator('#page-work .nav-menu-btn');
  if (!(await opener.isVisible())) {
    /* On a wide screen the rail is standing chrome, and nothing dismisses it. */
    await expect(page.locator('#navClose')).toBeHidden();
    return;
  }
  const rail = page.locator('#navRail');
  await opener.click();
  await expect(page.locator('body')).toHaveClass(/nav-open/);
  const close = page.locator('#navClose');
  await expect(close).toBeVisible();
  await expect(close).toHaveAccessibleName('Close navigation');
  await close.click();
  await expect(page.locator('body')).not.toHaveClass(/nav-open/);
  await expect(opener).toBeFocused();

  /* Escape closes it, and focus goes back to the bar that opened it. */
  await opener.click();
  await expect(page.locator('body')).toHaveClass(/nav-open/);
  await expect(rail.locator('.nv-rail-item').first()).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.locator('body')).not.toHaveClass(/nav-open/);
  await expect(opener).toBeFocused();

  /* A drag to the left carries the drawer away. */
  await opener.click();
  await expect(page.locator('body')).toHaveClass(/nav-open/);
  const box = await rail.boundingBox();
  const y = box.y + box.height / 2;
  await rail.dispatchEvent('touchstart', { touches: [{ identifier: 1, clientX: box.x + box.width - 40, clientY: y }] });
  await rail.dispatchEvent('touchmove', { touches: [{ identifier: 1, clientX: box.x + 20, clientY: y + 4 }] });
  await rail.dispatchEvent('touchend', { touches: [] });
  await expect(page.locator('body')).not.toHaveClass(/nav-open/);

  /* Safeguards opens from the drawer as its own section, and the drawer marks it. */
  await opener.click();
  await rail.locator('[data-rail="safeguards"]').click();
  await expect(page.locator('body')).not.toHaveClass(/nav-open/);
  await expect(page.locator('#tab-safeguards')).toBeVisible();
  await expect(rail.locator('[data-rail="safeguards"]')).toHaveAttribute('aria-current', 'page');
});

test('the audit is reachable from the phone menu and carries its own mark', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  const entry = page.locator('.sheet-item[data-act="audit"]');
  await expect(entry.locator('svg.nv-audit-mark')).toHaveCount(1);
  const phone = await page.locator('#bottomNav').isVisible();
  if (phone) {
    await page.locator('#bottomNav button[data-nav="more"]').click();
    await expect(entry).toBeVisible();
    await entry.click();
  } else {
    await page.locator('#navRail [data-rail="audit"]').click();
  }
  await expect(page.locator('#tab-audit.active')).toBeVisible();
  await expect(page.locator('#tab-audit .sec-mark-audit')).toBeVisible();
});

test('on a desktop the file list folds away and comes back, and remembers', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  const toggle = page.locator('#filesToggle');
  if (!(await toggle.isVisible())) {
    /* A phone has no side panel to fold: the files are their own screen there. */
    await expect(toggle).toBeHidden();
    return;
  }
  const side = page.locator('#side');
  const width = async () => (await side.boundingBox() || { width: 0 }).width;
  expect(await width()).toBeGreaterThan(150);
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');

  await page.locator('#filesCollapse').click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(side).toHaveAttribute('inert', '');
  await expect.poll(width).toBeLessThan(2);
  await expect(toggle).toBeFocused();
  expect(await page.evaluate(() => localStorage.getItem('nv_files_hidden'))).toBe('1');

  /* The editor takes the room. */
  const pane = await page.locator('#page-work .main-pane').boundingBox();
  expect(pane.x).toBeLessThan(400);

  await page.reload();
  await page.locator('#page-work.active').waitFor();
  await expect(page.locator('#filesToggle')).toHaveAttribute('aria-expanded', 'false');

  await page.keyboard.press('Control+b');
  await expect(page.locator('#filesToggle')).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator('#side')).not.toHaveAttribute('inert', '');
  await expect.poll(width).toBeGreaterThan(150);
});

test('safeguards open from the sidebar on a desktop, as their own section, and the top bar carries no second way in', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  await expect(page.locator('#page-work .topbar [data-feature="recovery"]')).toHaveCount(0);
  await page.locator('#navRail [data-rail="safeguards"]').click();
  await expect(page.locator('#tab-safeguards')).toBeVisible();
  await expect(page.locator('#tab-safeguards .sg-posture')).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page).toHaveURL(/\/safeguards$/);
});

/*
 * On a laptop screen the shell fills the window and what stands in it keeps
 * its distance: the rail's foot -- the boundary and who is signed in -- stays
 * inside the rail, the rail ends at the window's bottom edge, and the
 * workbench's two panes sit one gutter in from the bar above them, from the
 * rail, and from the window's right and bottom edges. A gutter and no more:
 * beyond it the window has nothing left unused. The section tabs never leave
 * one or two of their number alone on a line.
 */
for (const [width, height] of [[1280, 720], [1140, 720], [1440, 900]]) {
  test(`at ${width}x${height} the rail and the workbench fill the window, a gutter apart`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
    await page.goto('/#/sandbox/demo@main/pulls');
    await expect(page.locator('#tab-pulls')).toBeVisible();
    const box = selector => page.locator(selector).first().evaluate(node => {
      const rect = node.getBoundingClientRect();
      return { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom };
    });
    const bar = await box('#page-work .topbar');
    const foot = await box('#navRail .nv-rail-foot');
    const rail = await box('#navRail');
    expect(foot.bottom, 'the rail foot stays in the rail').toBeLessThanOrEqual(rail.bottom + 0.5);
    expect(Math.abs(rail.bottom - height), 'the rail ends at the bottom edge of the window').toBeLessThanOrEqual(0.5);
    expect(Math.abs(bar.right - width), 'the bar ends at the right edge of the window').toBeLessThanOrEqual(0.5);
    const gutter = (distance, what) => {
      expect(distance, `${what}: at least a gutter`).toBeGreaterThanOrEqual(10);
      expect(distance, `${what}: a gutter, not a margin`).toBeLessThanOrEqual(24);
    };
    for (const pane of ['#page-work .side', '#page-work .main-pane']) {
      const rect = await box(pane);
      gutter(rect.top - bar.bottom, `${pane} under the bar`);
      gutter(height - rect.bottom, `${pane} above the bottom edge of the window`);
    }
    gutter((await box('#page-work .side')).left - rail.right, 'the file tree beside the rail');
    gutter(width - (await box('#page-work .main-pane')).right, 'the pane beside the right edge of the window');
    const rows = await page.locator('#deskTabs .tab-group').first().evaluate(group => {
      const lines = new Map();
      for (const tab of group.querySelectorAll('.tab')) {
        if (!tab.offsetParent) continue;
        const top = Math.round(tab.getBoundingClientRect().top);
        lines.set(top, (lines.get(top) || 0) + 1);
      }
      return [...lines.values()];
    });
    expect(Math.min(...rows), `the repository's sections sit ${rows.join(' + ')}`).toBeGreaterThanOrEqual(3);
  });
}

/*
 * Magnetar Sec opens and closes like a menu: folded, its tools are out of
 * sight and out of the tab order and the heading says how many it holds;
 * the choice survives a reload; and the screen in front of the reader opens
 * it again when that screen is one of its tools.
 */
test('Magnetar Sec folds and opens like a menu, and keeps the current tool in view', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  const head = page.locator('#railSecurityLabel');
  const fold = page.locator('#railSecurityFold');
  await expect(head).toHaveAttribute('aria-expanded', 'true');
  await expect(head).toHaveAccessibleName(/^Magnetar Sec, \d security tools$/);
  await expect(page.locator('#navRail [data-rail="neural"]')).toBeVisible();

  await head.click();
  await expect(head).toHaveAttribute('aria-expanded', 'false');
  await expect(fold).toHaveAttribute('data-open', 'false');
  await expect.poll(() => fold.evaluate(node => Math.round(node.getBoundingClientRect().height ? node.querySelector('ul').getBoundingClientRect().height : 0))).toBe(0);
  expect(await fold.evaluate(node => node.inert)).toBe(true);
  await expect(head.locator('.nv-rail-group-n')).toBeVisible();
  await expect(head.locator('.nv-rail-group-n')).toHaveText(/^\d$/);

  await page.reload();
  await page.locator('#page-work.active').waitFor();
  await expect(head).toHaveAttribute('aria-expanded', 'false');

  /* Opened by the keyboard as well as the pointer. */
  await head.focus();
  await page.keyboard.press('Enter');
  await expect(head).toHaveAttribute('aria-expanded', 'true');
  await page.keyboard.press('Enter');
  await expect(head).toHaveAttribute('aria-expanded', 'false');

  /* The current tool is never hidden inside a folded heading. */
  await page.locator('#deskTabs .tab[data-tab="audit"]').click();
  await expect(head).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator('#navRail [data-rail="audit"]')).toHaveAttribute('aria-current', 'page');
  await expect(page.locator('#navRail [data-rail="audit"]')).toBeVisible();

  /*
   * Open and at rest, nothing between the current entry and the rail clips
   * it: the list used to, and cut the entry's glow into a hard-edged box the
   * entries above the heading never had.
   */
  await expect(fold).not.toHaveAttribute('data-moving', /.*/);
  const clipped = await page.locator('#navRail [data-rail="audit"]').evaluate(item => {
    const rail = item.closest('#navRail');
    const out = [];
    for (let node = item.parentElement; node && node !== rail; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (style.overflowX !== 'visible' || style.overflowY !== 'visible') out.push(node.className || node.tagName);
    }
    return out;
  });
  expect(clipped, 'no container inside the rail clips the current entry').toEqual([]);
});

/* A window shorter than the rail scrolls the rail as one; its foot is still reachable inside the frame. */
test('a short window scrolls the rail as one and keeps its foot reachable', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 560 });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/files');
  await page.locator('#page-work.active').waitFor();
  const rail = page.locator('#navRail');
  const reading = await rail.evaluate(node => {
    const overflows = node.scrollHeight > node.clientHeight + 1;
    const usable = /^(auto|scroll)$/.test(getComputedStyle(node).overflowY);
    node.scrollTop = node.scrollHeight;
    const box = node.getBoundingClientRect();
    const foot = node.querySelector('.nv-rail-foot').getBoundingClientRect();
    const list = node.querySelector('#railSecurityFold > ul').getBoundingClientRect();
    return { overflows, usable, footBelow: box.bottom - foot.bottom, overlap: list.bottom - foot.top };
  });
  expect(reading.overflows, 'at 560px the rail is taller than the window').toBe(true);
  expect(reading.usable, 'and it scrolls').toBe(true);
  expect(reading.footBelow, 'its foot scrolls into the frame').toBeGreaterThanOrEqual(-1);
  expect(reading.overlap, 'the security list never runs under the foot').toBeLessThanOrEqual(1);
});

test('the rail controls move: the collapse chevrons turn, and the menu button crosses into a close mark', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  const chevrons = page.locator('#railCollapse svg');
  expect(await chevrons.evaluate(node => getComputedStyle(node).transitionDuration)).not.toBe('0s');
  await page.locator('#railCollapse').click();
  await expect.poll(() => chevrons.evaluate(node => getComputedStyle(node).transform)).toMatch(/^matrix\(-1, [-0-9.e]+, [-0-9.e]+, -1, 0, 0\)$/);
  await page.locator('#railCollapse').click();
  await expect.poll(() => chevrons.evaluate(node => getComputedStyle(node).transform)).toBe('none');

  await page.setViewportSize({ width: 390, height: 844 });
  const menu = page.locator('#page-overview .nav-menu-btn');
  await menu.click();
  await expect(menu).toHaveAttribute('aria-expanded', 'true');
  await expect.poll(() => menu.locator('.nmb-l2').evaluate(node => getComputedStyle(node).opacity)).toBe('0');
});

/* Every block of the drawer arrives in turn, top to bottom, in one sequence. */
test('the navigation drawer brings every block in, one after another, top to bottom', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  await page.locator('#page-overview .nav-menu-btn').click();
  const timings = await page.evaluate(() => [...document.querySelectorAll('#navRail :is(.nv-rail-head, .nv-rail-section, .nv-rail-nav > li, .nv-rail-group, .nv-rail-foot)')]
    .filter(node => !node.closest('[hidden]'))
    .map(node => ({ name: node.className || node.textContent.trim().slice(0, 20), animation: getComputedStyle(node).animationName, delay: parseFloat(getComputedStyle(node).animationDelay) })));
  expect(timings.length).toBeGreaterThanOrEqual(12);
  for (const block of timings) expect(block.animation, `${block.name} arrives with the others`).toBe('navItemIn');
  const delays = timings.map(block => block.delay);
  expect(delays, 'one order, top to bottom').toEqual([...delays].sort((a, b) => a - b));
  expect(new Set(delays).size, 'no two blocks arrive at once').toBe(delays.length);
});

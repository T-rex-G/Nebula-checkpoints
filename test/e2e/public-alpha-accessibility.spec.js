'use strict';

const { test, expect } = require('@playwright/test');
const AxeBuilder = require('@axe-core/playwright').default;
const { mockPublicAlphaApi, openConnectedRepository } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

async function expectNoHighImpactViolations(page, screen) {
  // Measure the presented screen, not a random opacity part-way through its
  // entrance. Keep all axe rules enabled; motion has separate browser coverage.
  await page.evaluate(async () => {
    await document.fonts.ready;
    const entrances = document.getAnimations().filter(animation => animation.timeline === document.timeline &&
      animation.effect && Number.isFinite(animation.effect.getComputedTiming().endTime));
    await Promise.all(entrances.map(animation => animation.finished.catch(() => {})));
  });
  const result = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  const violations = result.violations
    .filter(violation => violation.impact === 'critical' || violation.impact === 'serious')
    .map(violation => ({
      screen,
      id: violation.id,
      impact: violation.impact,
      targets: violation.nodes.map(node => node.target.join(' '))
    }));
  expect(violations).toEqual([]);
}

async function redeemInvitation(page) {
  await ui.secretField(page, 'One-time invitation').fill('fixture-invitation');
  await ui.checkbox(page, /I accept/).check();
  await ui.button(ui.screen(page, 'access'), 'Continue').click();
  await expect(ui.screen(page, 'login')).toBeVisible();
}

/* Open the palette and run one entry by the name a reader reads. */
async function runFromPalette(page, name) {
  await (await ui.action(page, 'Command palette')).click();
  await ui.palette(page).fill(name);
  await ui.paletteOption(page, new RegExp(name, 'i')).first().click();
}

test('required alpha screens have no critical or serious axe violations', async ({ page }) => {
  test.setTimeout(90000);
  await mockPublicAlphaApi(page, { access: 'required', mutation: 'blocked' });
  await page.goto('/');
  await expectNoHighImpactViolations(page, 'invitation access');

  await redeemInvitation(page);
  await expect(ui.screen(page, 'login')).toContainText('GitHub App');
  await expectNoHighImpactViolations(page, 'provider connection');

  await ui.secretField(page, 'GitHub Personal Access Token').fill('fixture-provider-credential');
  await ui.button(ui.screen(page, 'login'), 'Enter orbit').click();
  await expect(await ui.enterRepositories(page)).toBeVisible();
  await expectNoHighImpactViolations(page, 'repository list');

  await ui.button(await ui.enterRepositories(page), /^Open repository /).first().click();
  await expect(ui.screen(page, 'work').getByRole('region', { name: 'Repository trust summary' })).toBeVisible();
  await expectNoHighImpactViolations(page, 'repository trust summary');

  await runFromPalette(page, 'New file');
  await expect(ui.dialog(page, 'New file')).toBeVisible();
  await expectNoHighImpactViolations(page, 'controlled action dialog');
  await ui.button(ui.dialog(page, 'New file'), 'Cancel').click();

  await runFromPalette(page, 'Safeguards');
  await page.locator('#sgEvidence').click();
  await expect(ui.dialog(page, 'Evidence package exported')).toBeVisible();
  await expectNoHighImpactViolations(page, 'evidence detail');
  await ui.button(ui.dialog(page, 'Evidence package exported'), 'Done').click();

  await (await ui.action(page, 'Command palette')).focus();
  await (await ui.action(page, 'Settings')).click();
  /* Every section of Settings is held to the same floor, as a reader passes through them. */
  for (const section of ['Appearance', 'Editor', 'Connections', 'Data', 'About']) {
    await expect(await ui.settingsSection(page, section)).toBeVisible();
    await expectNoHighImpactViolations(page, `settings: ${section}`);
  }
  const privacy = await ui.settingsSection(page, 'Privacy');
  await expect(privacy.locator('[data-alpha-privacy-action="disconnect"]')).toBeVisible();
  await expect(privacy.locator('[data-alpha-privacy-action="delete"]')).toBeVisible();
  await expectNoHighImpactViolations(page, 'disconnect and delete controls');
  await privacy.locator('[data-alpha-privacy-action="delete"]').click();
  await expect(ui.dialog(page, 'Delete alpha data')).toBeVisible();
  await expectNoHighImpactViolations(page, 'delete confirmation');
});

test('keyboard-only tester path exposes visible focus and status announcements', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'required', mutation: 'verified', cleanup: 'verified' });
  await page.goto('/');

  await ui.focusAndConfirm(expect, ui.secretField(page, 'One-time invitation'));
  await page.keyboard.type('fixture-invitation');
  await ui.checkbox(page, /I accept/).focus();
  await page.keyboard.press('Space');
  const redeem = ui.button(ui.screen(page, 'access'), 'Continue');
  await redeem.focus();
  await expect(redeem).toHaveCSS('outline-style', 'solid');
  await page.keyboard.press('Enter');
  await expect(ui.screen(page, 'login')).toBeVisible();

  /*
   * The permission guidance follows the field on screen, so a screen reader
   * moving forward would reach the field before it. As the field's description
   * it is read on arrival, before anything is typed.
   */
  await expect(ui.secretField(page, 'GitHub Personal Access Token'))
    .toHaveAccessibleDescription(/fine-grained token limited to selected repositories/);
  await ui.focusAndConfirm(expect, ui.secretField(page, 'GitHub Personal Access Token'));
  await page.keyboard.type('fixture-provider-credential');
  await page.keyboard.press('Tab');
  await expect(ui.button(ui.screen(page, 'login'), 'Enter orbit')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(await ui.enterRepositories(page)).toBeVisible();

  const repo = ui.button(await ui.enterRepositories(page), /^Open repository /).first();
  await repo.focus();
  await expect(repo).toHaveCSS('outline-style', 'solid');
  await page.keyboard.press('Enter');
  await expect(ui.screen(page, 'work')).toBeVisible();
  await page.waitForTimeout(350);

  await (await ui.action(page, 'Command palette')).focus();
  await page.keyboard.press('Enter');
  await ui.palette(page).fill('New file');
  /*
   * The palette is a combobox, so the row the arrow keys select is named by
   * aria-activedescendant. Asserting it before committing proves the keyboard
   * selection is the one a screen reader would announce.
   */
  await expect(ui.palette(page)).toHaveAttribute('aria-activedescendant', /pal-option-\d+/);
  await page.keyboard.press('Enter');
  await expect(ui.dialog(page, 'New file')).toBeVisible();
  await page.waitForTimeout(100);
  await page.locator('#nfPath').focus();
  await page.keyboard.type('keyboard-proof.txt');
  /*
   * The dialog now opens with a close control before its first field, so
   * shift-tabbing back from that field reaches the control rather than wrapping
   * straight to the confirm. Both steps are asserted: the first proves the new
   * control is in the tab order and inside the dialog, the second proves the
   * trap still wraps rather than letting focus escape to the page behind.
   */
  await page.keyboard.press('Shift+Tab');
  await expect(ui.dialog(page, 'New file').getByRole('button', { name: 'Close dialog' })).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(ui.button(ui.dialog(page, 'New file'), 'Stage file')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(ui.status(page, 'Notifications')).toContainText('New file keyboard-proof.txt staged for review');
  /*
   * Staging opens the panel with its commit control focused. The New file
   * dialog's own focus return runs a frame after it closes; two frames later
   * the panel must still hold focus, or Enter would land behind it.
   */
  const stageCommit = page.locator('#stageCommitBtn');
  await expect(stageCommit).toBeFocused();
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(stageCommit).toBeFocused();
  await page.keyboard.press('Enter');
  const review = ui.dialog(page, 'Review staged changes');
  await expect(review).toContainText('Create empty file');
  await review.getByRole('button', { name: 'Commit 1 change', exact: true }).focus();
  await page.keyboard.press('Enter');
  await expect(ui.status(page, 'Notifications')).toContainText('Created keyboard-proof.txt');
  await expect(ui.status(page, 'Notifications')).toHaveAttribute('aria-live', 'polite');

  await (await ui.action(page, 'Command palette')).focus();
  await page.keyboard.press('Enter');
  await page.locator('#paletteInput').fill('Settings');
  await page.keyboard.press('Enter');
  /*
   * Wait for the dialog itself, then for focus to rest on the control, before
   * pressing anything. Reaching straight for the button raced two things at
   * once: the dialog still opening, and the dialog placing its own initial
   * focus. About one run in four the keypress landed on nothing and the
   * journey simply stopped, which read as a slow transition rather than as a
   * key that never arrived.
   */
  await expect(ui.dialog(page, 'Settings')).toBeVisible();
  /* By keyboard alone: from the dialog's first focus to the list of sections, along it to Privacy, and into its pane. */
  const sections = ui.dialog(page, 'Settings').getByRole('tablist', { name: 'Settings sections' });
  await ui.focusAndConfirm(expect, sections.getByRole('tab', { selected: true }));
  for (let step = 0; step < 6 && !(await sections.getByRole('tab', { name: 'Privacy', exact: true }).getAttribute('aria-selected') === 'true'); step += 1) await page.keyboard.press('ArrowDown');
  await expect(sections.getByRole('tab', { name: 'Privacy', exact: true })).toBeFocused();
  const disconnect = await ui.focusAndConfirm(
    expect,
    ui.dialog(page, 'Settings').getByRole('tabpanel', { name: 'Privacy', exact: true }).locator('[data-alpha-privacy-action="disconnect"]')
  );
  await disconnect.press('Enter');
  /*
   * Disconnecting purges local state, which makes the access gate re-evaluate
   * before the app settles on the login screen. That intermediate frame is the
   * designed flow, not a fault, so this waits for the destination rather than
   * for the first repaint after the keypress -- measured at about half a second
   * in isolation, but the purge is I/O and the budget has to survive a loaded
   * machine.
   */
  await expect(ui.screen(page, 'login')).toBeVisible({ timeout: 20000 });
  await expect(ui.status(page, 'Notifications')).toContainText('Disconnected from NebulaVisory');
});

test('dialogs contain focus, restore it, and trust states do not depend on color', async ({ page }) => {
  await openConnectedRepository(page, { mutation: 'blocked' });
  /*
   * Focus goes back to what opened the dialog: Settings itself, or on a phone
   * the dock it was chosen from, which takes focus back as its menu closes.
   */
  const trigger = await ui.actionAnchor(page, 'Settings');
  await (await ui.action(page, 'Settings')).click();
  await expect(ui.dialog(page, 'Settings')).toBeVisible();
  await page.locator('#modalOk').focus();
  await page.keyboard.press('Tab');
  await expect.poll(() => page.evaluate(() => document.querySelector('#modal').contains(document.activeElement))).toBe(true);
  await page.keyboard.press('Escape');
  await expect(trigger).toBeFocused();

  /*
   * The badge carries its meaning in the label; the mark beside it is drawn
   * and aria-hidden. This asserted the mark was non-empty *text*, which was
   * only true while it was a Unicode glyph -- so it is asserted as what it is
   * now: a drawn mark that is actually present.
   */
  for (const evidence of await page.locator('#trustSummary .trust-evidence').all()) {
    await expect(evidence).not.toHaveText('');
    await expect(evidence.locator('.trust-evidence-icon svg')).toHaveCount(1);
  }
});

/*
 * A request the server refuses is answered with the error dialog. It holds
 * focus while it is open -- Tab stays inside it -- and gives focus back to the
 * control the reader pressed when it is dismissed.
 */
test('the error dialog holds focus and gives it back to the control that was pressed', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'error' });
  await page.goto('/');
  const repos = await ui.enterRepositories(page);
  const open = ui.button(repos, /^Open repository /).first();
  await open.focus();
  await page.keyboard.press('Enter');
  const dialog = page.locator('.trust-error-dialog');
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText('Safe state now');
  /* It takes focus as it opens: a keyboard reader is in the dialog, not behind it. */
  await expect(page.locator('.trust-error-close')).toBeFocused();
  await page.locator('.trust-error-close').focus();
  await page.keyboard.press('Tab');
  await expect.poll(() => page.evaluate(() => document.querySelector('.trust-error-dialog').contains(document.activeElement))).toBe(true);
  /* And the other way round: Shift+Tab from its first control comes round to its last, not out to the page behind. */
  await page.getByRole('dialog', { name: 'The action was not completed' }).getByRole('button', { name: 'Copy', exact: true }).focus();
  await page.keyboard.press('Shift+Tab');
  await expect(page.locator('.trust-error-close')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(open).toBeFocused();
});

/*
 * A second failure while the first is still on screen replaces its dialog.
 * Focus was on the first dialog's Close button, which goes with it, so the
 * second recorded nothing to return to and dismissing it left a keyboard
 * reader at the top of the page. It returns where the first would have: to
 * the control the reader was on when the first failure arrived.
 */
test('a dialog that replaces another gives focus back where the first would have', async ({ page }) => {
  await openConnectedRepository(page);
  const held = [];
  await page.route('**/api/repo/sandbox/demo/star', async route => {
    if (route.request().method() === 'GET') return route.fallback();
    const call = held.length + 1;
    await new Promise(resolve => { held.push(resolve); });
    return route.fulfill({
      status: 503,
      json: { error: `Star request ${call} was refused.`, code: 'PROVIDER_UNAVAILABLE', correlationId: `fixture-star-${call}` }
    });
  });
  await runFromPalette(page, 'Star / unstar');
  await runFromPalette(page, 'Star / unstar');
  await expect.poll(() => held.length).toBe(2);
  /* Where the reader is now: the control the palette gave focus back to. */
  expect(await page.evaluate(() => {
    const active = document.activeElement;
    if (!active || active === document.body) return false;
    active.setAttribute('data-focus-origin', '');
    return true;
  })).toBe(true);
  const dialog = page.getByRole('dialog', { name: 'The action was not completed' });
  held[1]();
  await expect(dialog).toContainText('Star request 2 was refused.');
  await expect(page.locator('.trust-error-close')).toBeFocused();
  held[0]();
  await expect(dialog).toContainText('Star request 1 was refused.');
  await expect(page.locator('.trust-error-dialog')).toHaveCount(1);
  await page.keyboard.press('Escape');
  await expect(page.locator('.trust-error-dialog')).toHaveCount(0);
  await expect(page.locator('[data-focus-origin]')).toBeFocused();
});

test('reduced motion, 320 CSS-pixel reflow, and mobile navigation remain usable', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openConnectedRepository(page);
  /*
   * Asserted on the floating action, which is decoration-adjacent motion that
   * exists on this screen. It used to be asserted on a drifting background orb
   * -- that orb is gone with the rest of the previous interface's sky, and a
   * test pinned to deleted decoration proves nothing about the rule, which is
   * global and applies to whatever is actually on screen.
   */
  const motion = await page.locator('.nv-fab').evaluate(element => ({
    animationDuration: getComputedStyle(element).animationDuration,
    iterations: getComputedStyle(element).animationIterationCount,
    transitionDuration: getComputedStyle(element).transitionDuration
  }));
  expect(motion.animationDuration).toBe('1e-05s');
  expect(motion.iterations).toBe('1');
  expect(motion.transitionDuration).toBe('1e-05s');

  await page.setViewportSize({ width: 320, height: 800 });
  await expect(page.locator('#bottomNav')).toBeVisible();
  await page.locator('#bottomNav [data-nav="more"]').click();
  await expect(page.locator('#sheetScrim')).toBeVisible();
  const reflow = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    page: document.documentElement.scrollWidth,
    body: document.body.scrollWidth
  }));
  expect(Math.max(reflow.page, reflow.body)).toBeLessThanOrEqual(reflow.viewport + 1);
  expect(reflow.viewport).toBe(320);
});

test('identity changes purge private state and reload a sibling tab', async ({ context }) => {
  const activeTab = await context.newPage();
  const siblingTab = await context.newPage();
  await openConnectedRepository(activeTab);
  await openConnectedRepository(siblingTab);

  await siblingTab.evaluate(async () => {
    sessionStorage.setItem('nv-sensitive-session-probe', 'present');
    localStorage.setItem('nv_snap_identity-probe', '{"private":true}');
    const cache = await caches.open('nv-api-v1-alphaFixtureScope_0123456789abcdef');
    await cache.put('/api/repos?page=1', new Response('[]', {
      headers: { 'content-type': 'application/json' }
    }));
  });

  await activeTab.locator('#backBtn').click();
  await expect(activeTab.locator('#page-repos')).toHaveClass(/active/);
  const logout = await activeTab.locator('#logoutBtn').isVisible()
    ? activeTab.locator('#logoutBtn')
    : activeTab.locator('#logoutBtnM');

  await Promise.all([
    siblingTab.waitForEvent('domcontentloaded'),
    logout.click()
  ]);

  await expect.poll(() => siblingTab.evaluate(async () => ({
    sessionProbe: sessionStorage.getItem('nv-sensitive-session-probe'),
    snapshotProbe: localStorage.getItem('nv_snap_identity-probe'),
    privateCaches: (await caches.keys()).filter(key => key.startsWith('nv-api-'))
  }))).toEqual({
    sessionProbe: null,
    snapshotProbe: null,
    privateCaches: []
  });

  await activeTab.close();
  await siblingTab.close();
});

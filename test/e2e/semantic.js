'use strict';

/*
 * How this suite addresses the interface.
 *
 * Every locator here resolves through the accessibility tree -- landmark
 * roles, accessible names, labelled controls -- and never through an element
 * id or a CSS class. That is not a style preference. A suite addressed by id
 * asserts the spelling of the markup, so it fails on a redesign that changed
 * nothing a user can perceive, and it passes on a redesign that removed the
 * label a screen-reader user depends on. Addressing through roles inverts
 * both: layout is free to move, and a control that loses its accessible name
 * fails the journey that uses it.
 *
 * The page helper relies on the same inversion. Each screen is a <main> with
 * an accessible name, and only the active screen is visible; role queries skip
 * hidden elements, so `page(...)` means "the screen the user is looking at"
 * rather than "the element carrying the active class".
 */

const PRODUCT_NAME = 'NebulaVisory';

const SCREENS = Object.freeze({
  access: 'Enter the NebulaVisory test orbit',
  login: PRODUCT_NAME,
  /*
   * The overview greets the reader by name, so its heading is not a stable
   * label. The landmark carries its own.
   */
  overview: 'Workspace overview',
  repos: 'Your galaxies',
  work: 'Repository workspace'
});

/*
 * Exact, for the reason secretField below is: a role query matches names by
 * substring unless told otherwise, and the sign-in screen is named for the
 * product while the gate is named "Enter the NebulaVisory test orbit". So
 * "the sign-in screen is visible" was already true at the gate, before the
 * invitation had been redeemed -- and a check that was meant to run behind
 * the gate ran in front of it, against a scene that was still moving.
 */
function screen(target, name) {
  const accessibleName = SCREENS[name];
  if (!accessibleName) throw new Error(`unknown screen ${name}`);
  return target.getByRole('main', { name: accessibleName, exact: true });
}

function field(target, name) {
  return target.getByRole('textbox', { name });
}

function secretField(target, name) {
  /*
   * A password input exposes no implicit role, so it cannot be reached by
   * role. Its label still can, and `getByLabel` resolves through the same
   * accessible-name computation -- an input that loses its label is
   * unreachable here exactly as it is for a screen reader.
   *
   * Exact, because getByLabel matches by substring by default and that is
   * looser than the thing it claims to model. A reader hearing "Owner GitHub
   * Personal Access Token" is not hearing "GitHub Personal Access Token"; when
   * the owner card added the first, twenty cases across six unrelated files
   * began resolving to both fields at once and reported a strict-mode
   * violation rather than anything about themselves.
   */
  return target.getByLabel(name, { exact: true });
}

function button(target, name) {
  return target.getByRole('button', { name });
}

function checkbox(target, name) {
  return target.getByRole('checkbox', { name });
}

/* A setting that is on or off and takes effect as it is thrown. */
function toggle(target, name) {
  return target.getByRole('switch', { name });
}

function heading(target, name) {
  return target.getByRole('heading', { name });
}

/*
 * Wait for the control, focus it, then confirm the focus took.
 *
 * The sign-in field is display:none for roughly the first third of a second
 * after its screen appears, and locator.focus() does not wait for visibility,
 * so a focus issued inside that window silently does nothing. The keys then go
 * to the document and the following Tab starts from the top of the page, which
 * presented as an intermittent failure about tab order rather than as a focus
 * that never happened. The journey had been waiting a fixed 350ms, which sat
 * right on the boundary -- hence a failure that came and went.
 */
async function focusAndConfirm(expect, locator) {
  await expect(locator).toBeVisible();
  await locator.focus();
  await expect(locator).toBeFocused();
  return locator;
}

/*
 * Reach an action however the screen in front of you offers it.
 *
 * The same action lives in two places by design: the top bar carries it where
 * there is room, and below the breakpoint it moves into the floating menu,
 * which is closed until pressed. A journey that asked for the control by name
 * therefore found it on a desktop and found nothing on a phone -- not because
 * the action was missing, but because reaching it takes one press first. This
 * opens the menu only when the named control is not already on screen, so the
 * step still fails if the action is genuinely gone.
 */
/*
 * The control that holds focus after an action has been activated and whatever
 * it opened has closed.
 *
 * Where the action lives in the top bar, that is the action's own button.
 * Where it lives in the floating dock, activating an entry closes the dock --
 * so the entry is gone by the time focus comes back, and the control the
 * reader returns to is the dock itself. A journey that asserted focus on the
 * entry was asking about an element the interface had correctly removed.
 */
async function actionEntryPoints(page, name) {
  const direct = page.getByRole('button', { name, exact: true });
  /* The dock is named for the screen it serves ("Workspace actions"); the workbench's own "Actions" tab is not it. */
  const dock = page.getByRole('button', { name: /^\S+ actions$/i });
  /* showPage activates the screen before painting the dock two frames later.
   * An immediate isVisible() check during that gap mistakes "not ready yet"
   * for "desktop layout" and returns an action that stays hidden on mobile.
   * Wait for either accessible entry point before deciding how to reach it.
   * A genuinely absent action still times out; no retry or sleep masks it. */
  await direct.or(dock).first().waitFor({ state: 'visible' });
  return { direct, dock };
}

async function actionAnchor(page, name) {
  const { direct, dock } = await actionEntryPoints(page, name);
  if (await dock.isVisible().catch(() => false)) return dock;
  return direct;
}

async function action(page, name) {
  const { direct, dock } = await actionEntryPoints(page, name);
  if (await direct.isVisible().catch(() => false)) return direct;

  if (await dock.isVisible().catch(() => false)) {
    if ((await dock.getAttribute('aria-expanded')) !== 'true') await dock.click();
    return page.getByRole('group').getByRole('button', { name, exact: true });
  }
  return direct;
}

function alert(target) {
  return target.getByRole('alert');
}

/*
 * The command palette is a combobox over a listbox. Reaching its rows by role
 * asserts the thing that matters: that the row a reader sees highlighted is an
 * option a screen reader can find and hear as selected.
 */
function palette(target) {
  return target.getByRole('combobox', { name: 'Jump to file or run a command' });
}

function paletteOption(target, name) {
  return target.getByRole('option', { name });
}

/*
 * The modal takes its accessible name from its heading, so asking for the
 * dialog by name asserts what a screen reader announces on open -- which the
 * heading's text content alone does not.
 */
function dialog(target, name) {
  return target.getByRole('dialog', { name });
}

/*
 * Settings is its sections: a list of them, and one section's pane showing.
 * A control is reached where a reader reaches it -- through its section's tab
 * -- and it is looked for in that section's pane, so a control that has moved
 * to another section fails the journey that uses it rather than being found
 * wherever it went.
 */
async function settingsSection(page, name) {
  const settings = dialog(page, 'Settings');
  const tab = settings.getByRole('tab', { name, exact: true });
  if ((await tab.getAttribute('aria-selected')) !== 'true') await tab.click();
  return settings.getByRole('tabpanel', { name, exact: true });
}

/*
 * The trust panel is addressed from the page rather than through the screen
 * that contains it. Accessible names are unique here, so the extra hop buys no
 * precision, and it costs resolution time -- enough to miss the loading state,
 * which is visible for about a tenth of a second before the verdict replaces
 * it.
 */
function trust(target) {
  return target.getByRole('region', { name: 'Repository trust summary' });
}

/*
 * On a phone the five fields sit behind a disclosure -- drawn open they took
 * 393px of an 820px screen and pushed the work surface under the bottom
 * navigation. The rollup keeps every evidence state on screen; it is the prose
 * that costs a tap.
 *
 * So a lookup for one field opens the disclosure if it is closed. What these
 * journeys are about is what the trust summary *says* -- that it is explicit
 * and does not overclaim -- and that requirement is unchanged by the prose
 * being one tap away. The rollup control does not exist above the breakpoint,
 * where all five are drawn at once.
 */
async function openTrustDetail(page) {
  /*
   * Wait for the summary to be on screen before asking about the rollup.
   *
   * #trustSummary starts hidden and renderSummary clears it, so "the rollup is
   * not visible" means two different things depending on when you ask: above
   * the breakpoint it will never exist, and below it, it may simply not have
   * been drawn yet. Asking too early read the second as the first, returned
   * without opening anything, and failed about one run in five. Once the
   * summary is visible the answer is decided by the media query alone.
   */
  await page.locator('#trustSummary').waitFor({ state: 'visible' });
  const rollup = page.locator('#trustRollup');
  if (!(await rollup.isVisible().catch(() => false))) return;
  if ((await rollup.getAttribute('aria-expanded')) === 'true') return;
  await rollup.click();
  await page.locator('#trustDetail').waitFor({ state: 'visible' });
}

function trustArticle(target, name) {
  return target.getByRole('article', { name });
}

/*
 * There are several live regions, so a status lookup names one. Unnamed they
 * were indistinguishable both to this suite and to anyone navigating by
 * region, which is how the ambiguity surfaced.
 */
function status(target, name) {
  return name === undefined ? target.getByRole('status') : target.getByRole('status', { name });
}

/*
 * An authenticated session opens on the overview, so a journey that begins at
 * the repository inventory has to walk there the way a reader does. Asking for
 * the destination and clicking the control that names it keeps the step
 * truthful: if the overview ever stops offering a way through to repositories,
 * this fails rather than quietly reaching past the interface.
 */
async function enterRepositories(page) {
  const repos = screen(page, 'repos');
  if (await repos.isVisible().catch(() => false)) return repos;
  const through = page.getByRole('button', { name: 'Galaxies, your repositories', exact: true });
  /*
   * Activated from the keyboard rather than clicked. A pointer click sets the
   * browser's last input modality to mouse, and :focus-visible then withholds
   * the focus ring from whatever the test focuses next -- so a navigation step
   * would silently disarm the focus assertions further down the journey.
   */
  await through.waitFor({ state: 'visible' });
  await through.focus();
  await page.keyboard.press('Enter');
  await repos.waitFor({ state: 'visible' });
  return repos;
}

/*
 * A repository section, opened the way a reader opens it: from the tab bar
 * where the screen has one, and on a phone from the bottom navigation, or
 * from its More sheet for the sections the navigation has no room for. A
 * section the deployment does not offer is not reached by any of them, so a
 * journey that asks for one fails rather than reaching past the interface.
 */
async function openTab(page, name) {
  const tab = page.locator(`#deskTabs .tab[data-tab="${name}"]`);
  if (await tab.isVisible()) return tab.click();
  const nav = page.locator(`#bottomNav [data-nav="${name}"]`);
  if (await nav.isVisible()) return nav.click();
  await page.locator('#bottomNav [data-nav="more"]').click();
  await page.locator(`#sheet .sheet-item[data-act="${name}"]`).click();
}

/*
 * A screen reached from the rail: standing chrome on a desk, a drawer on a
 * phone opened from the bar of the screen that is showing.
 */
async function rail(page, name) {
  const item = page.locator(`#navRail [data-rail="${name}"]`);
  if (!(await item.isVisible())) await page.locator('.page.active .nav-menu-btn').click();
  await item.click();
}

/* A file of the open repository, opened the way a reader opens one by name: from the command palette. */
async function openFileByName(page, file) {
  await (await action(page, 'Command palette')).click();
  await page.locator('#paletteInput').fill(file);
  await page.locator('#paletteList .pal-item')
    .filter({ has: page.locator('span.mono').getByText(file, { exact: true }) })
    .first().click();
}

/*
 * What the read-only probe shows of one source of the interface's state
 * (ADR-092): a frozen copy, or null before that source exists. The probe is
 * there only when the page was opened under the harness marker, which
 * `underHarness` sets before the page's first script.
 */
async function underHarness(page) {
  await page.addInitScript(() => { window.__NV_HARNESS__ = true; });
}
function probe(page, source) {
  return page.evaluate(name => window.__NV_PROBE__.read(name), source);
}

/*
 * On a phone the overview's sections arrive on a scroll-driven timeline
 * (style.css, nv-arrive): a section entering the screen is drawn lower and
 * rises as the page scrolls. The browser moves it on its next frame, not as
 * the scroll happens, so a pointer aimed at a section the moment an action has
 * scrolled it into view is aimed where the section is about to leave -- a
 * press on the trust card's "Show the numbers" came down on the card's own
 * padding, 18px below it. The target is scrolled into view and the frame let
 * pass before it is aimed at; anywhere else this costs two frames.
 */
async function settle(target) {
  await target.scrollIntoViewIfNeeded();
  await target.page().evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));
  return target;
}

module.exports = Object.freeze({
  PRODUCT_NAME,
  SCREENS,
  action,
  actionAnchor,
  alert,
  button,
  enterRepositories,
  checkbox,
  dialog,
  field,
  heading,
  palette,
  paletteOption,
  screen,
  focusAndConfirm,
  secretField,
  settingsSection,
  status,
  toggle,
  trust,
  trustArticle,
  openTrustDetail,
  openTab,
  openFileByName,
  rail,
  underHarness,
  probe,
  settle
});

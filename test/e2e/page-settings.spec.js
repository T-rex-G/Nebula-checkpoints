'use strict';

/*
 * Settings, used by the page. It is its sections -- a list of them, and one
 * section's pane showing -- moved through by press and by key and reopened
 * where it was left. In Connections, the GitHub App's part of it as the
 * invite-only alpha sends it -- a connection named by its stable key and
 * nothing that names a person -- drawn from what was sent, refreshed and let
 * go by that key; a disconnect the server has not finished, said as one, with
 * the reader still signed in; and GitHub's answer read once and taken out of
 * the address. In Editor, the editor following each of its controls as it is
 * changed and kept for the next visit. In Appearance, the theme: the
 * device's until one is chosen, and held once it is. The modules are asked
 * directly by test/page-settings.test.js and test/page-appearance.test.js.
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

const KEY = 'c'.repeat(64);
const connection = status => ({ connectionKey: KEY, accountType: 'User', repositorySelection: 'selected', status, lastVerifiedAt: '2026-11-01T10:00:00.000Z', active: true });

test('the alpha\'s installation is drawn from what was sent, refreshed and disconnected by its key', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  let status = 'suspended';
  const sent = [];
  await page.route('**/api/github-app/status', route => route.fulfill({ json: { enabled: true, webhookConfigured: true, connections: [connection(status)] } }));
  await page.route('**/api/github-app/refresh', route => {
    sent.push(['refresh', route.request().postDataJSON()]);
    status = 'connected';
    return route.fulfill({ json: { connection: connection(status) } });
  });
  await page.route('**/api/github-app/disconnect', route => {
    sent.push(['disconnect', route.request().postDataJSON()]);
    return route.fulfill({ status: 202, json: { ok: false, status: 'pending', results: [] } });
  });
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  await (await ui.action(page, 'Settings')).click();
  const settings = ui.dialog(page, 'Settings');
  const connections = await ui.settingsSection(page, 'Connections');
  const card = connections.locator('.github-app-connection');
  await expect(card).toContainText('Suspended');
  await expect(card.locator('.github-app-identity')).toHaveText(/GitHub installation\s*User/);
  await expect(card).not.toContainText(/NaN|Unknown|Authorized by/);
  await expect(card.locator('dd').first()).toHaveText('Selected repositories only');

  await ui.button(card, 'Refresh health').click();
  await expect(page.locator('.toast.ok').filter({ hasText: 'GitHub App installation health refreshed' })).toBeVisible();
  await expect(settings.locator('.github-app-health')).toHaveText('Healthy');
  expect(sent).toEqual([['refresh', { connectionKey: KEY }]]);

  page.once('dialog', dialog => dialog.accept());
  await ui.button(settings.locator('.github-app-connection'), 'Disconnect').click();
  await expect(page.locator('.toast').filter({ hasText: 'Provider cleanup is pending. Keep this session open and retry shortly.' })).toBeVisible();
  expect(sent).toEqual([['refresh', { connectionKey: KEY }], ['disconnect', { connectionKey: KEY }]]);
  /* Nothing was let go: the installation is still listed, its control is back, and the reader is still signed in. */
  await expect(page.locator('.toast').filter({ hasText: 'disconnected' })).toHaveCount(0);
  await expect(ui.button(settings.locator('.github-app-connection'), 'Disconnect')).toBeEnabled();
  await expect(settings.locator('.github-app-health')).toHaveText('Healthy');
  await settings.getByRole('button', { name: 'Done', exact: true }).click();
  await expect(ui.screen(page, 'overview')).toBeVisible();
});

/*
 * An installation let go while the session holds another account: the page
 * is told, and names the account now in use -- the rail's foot and the
 * avatar -- rather than the one that left.
 */
test('an installation let go with another account left, the page names the account now in use', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  let left = false;
  const avatar = 'https://avatars.githubusercontent.com/u/2?v=4';
  await page.route('**/api/github-app/status', route => route.fulfill({ json: { enabled: true, webhookConfigured: true, connections: left ? [] : [connection('connected')] } }));
  await page.route('**/api/github-app/disconnect', route => { left = true; return route.fulfill({ json: { ok: true, empty: false } }); });
  await page.route('**/api/me', route => (left
    ? route.fulfill({
      json: {
        login: 'second-reader', name: 'Second Reader', avatar, provider: 'github', authMethod: 'token', offlineCacheScope: 'alphaFixtureScope_fedcba9876543210',
        caps: { prs: true, issues: true, releases: true, actions: true, lfs: true, tm: true, batch: true, search: true, notif: true, compare: true }
      }
    })
    : route.fallback()));
  await page.route('https://avatars.githubusercontent.com/**', route => route.fulfill({ contentType: 'image/png', body: Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYPj/HwADAgH/eL9GtQAAAABJRU5ErkJggg==', 'base64') }));
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  await expect(page.locator('#navUserName')).toHaveText('Alpha Tester');

  await (await ui.action(page, 'Settings')).click();
  const settings = await ui.settingsSection(page, 'Connections');
  page.once('dialog', dialog => dialog.accept());
  await ui.button(settings.locator('.github-app-connection'), 'Disconnect').click();
  await expect(page.locator('.toast.ok').filter({ hasText: 'GitHub App installation disconnected' })).toBeVisible();
  /* Read again: the installation is gone from the list, which now says there is none. */
  await expect(settings.locator('.github-app-empty')).toContainText('No installation connected');
  await expect(settings.locator('.github-app-connection:not(.github-app-empty)')).toHaveCount(0);
  await expect(page.locator('#navUserName')).toHaveText('Second Reader');
  await expect(page.locator('#navUserInitial')).toHaveText('S');
  await expect(page.locator('#navUserSub')).toHaveText('@second-reader');
  await expect(page.locator('#meAvatarOv')).toHaveAttribute('src', avatar);
  await expect(page.locator('#meAvatarOv')).toHaveJSProperty('hidden', false);
});

/*
 * The alpha's data deleted from Settings: typed other than exactly, nothing
 * is asked of the server and the reader is told why; typed exactly, the
 * deletion is asked for with that phrase and the reader is signed out.
 */
test('the alpha\'s data is deleted only once its phrase is typed exactly', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const asked = [];
  await page.route('**/api/alpha/delete', route => { asked.push(route.request().postDataJSON()); return route.fulfill({ json: { ok: true } }); });
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  const remove = async typed => {
    await (await ui.action(page, 'Settings')).click();
    await ui.button(await ui.settingsSection(page, 'Privacy'), 'Delete alpha data').click();
    const dialog = ui.dialog(page, 'Delete alpha data');
    await dialog.getByRole('textbox', { name: 'Deletion confirmation' }).fill(typed);
    await ui.button(dialog, 'Delete alpha data').click();
    await expect(dialog).toBeHidden();
  };

  await remove('delete alpha data');
  await expect(page.locator('.toast.err').filter({ hasText: 'Type DELETE ALPHA DATA exactly to confirm deletion.' })).toBeVisible();
  expect(asked).toEqual([]);

  await remove('DELETE ALPHA DATA');
  await expect(page.locator('.toast.ok').filter({ hasText: 'Alpha data deletion completed' })).toBeVisible();
  expect(asked).toEqual([{ confirm: 'DELETE ALPHA DATA' }]);
  await expect(ui.screen(page, 'login')).toBeVisible();
});

test('GitHub\'s answer is said once and taken out of the address', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/?githubApp=error&code=INSTALLATION_DENIED');
  await expect(page.locator('.toast.err').filter({ hasText: 'GitHub App connection was not completed (installation denied)' })).toBeVisible();
  await expect.poll(() => new URL(page.url()).search).toBe('');
});

test('in light, a link drawn as a button reads as one, and the rows of an installation are ruled', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('nv_theme', 'light'));
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route('**/api/github-app/status', route => route.fulfill({ json: { enabled: true, webhookConfigured: true, connections: [{
    installationId: 42, accountLogin: 'acme', accountType: 'Organization', avatar: '', repositorySelection: 'all', permissions: {}, authorizedByLogin: 'octo',
    status: 'connected', lastVerifiedAt: '2026-11-01T10:00:00.000Z', installationUrl: 'https://github.com/settings/installations/42', active: true
  }] } }));
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  await (await ui.action(page, 'Settings')).click();
  const support = (await ui.settingsSection(page, 'About')).getByRole('link', { name: 'Telegram' });
  await expect(support).toHaveAttribute('href', 'https://t.me/MonteCristo_X');
  await expect(support).toHaveCSS('text-decoration-line', 'none');
  const settings = await ui.settingsSection(page, 'Connections');
  const manage = settings.getByRole('link', { name: 'Manage on GitHub' });
  await expect(manage).toHaveAttribute('href', 'https://github.com/settings/installations/42');
  await expect(manage).toHaveCSS('text-decoration-line', 'none');
  /* Each row is ruled off by a line the light page can show: ink, not white on white. */
  const rules = await settings.locator('.github-app-meta > div').evaluateAll(rows => rows.map(row => getComputedStyle(row).borderTopColor));
  expect(rules).toHaveLength(3);
  for (const rule of rules) {
    const [r, g, b] = rule.match(/[\d.]+/g).map(Number);
    expect((0.2126 * r + 0.7152 * g + 0.0722 * b) / 255, `${rule} is ink`).toBeLessThan(0.5);
  }
});

/*
 * The editor follows Settings as each control is changed: its size as the
 * slider moves, said beside the slider; wrapping; its theme and its font,
 * each the choice of a list; and, in Appearance, the interface's motion. The
 * next visit opens the editor as it was left.
 */
test('the editor follows each control of Settings as it is changed, and keeps it for the next visit', async ({ page }) => {
  const text = 'const a = 1;\n';
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/file', route => route.fulfill({
    json: { path: 'src/a.js', sha: 'a'.repeat(40), size: text.length, content: Buffer.from(text).toString('base64') }
  }));
  const option = name => page.evaluate(key => {
    const editor = document.querySelector('#tab-editor .CodeMirror');
    return editor && editor.CodeMirror ? editor.CodeMirror.getOption(key) : null;
  }, name);
  const root = name => page.evaluate(key => document.documentElement.style.getPropertyValue(key), name);
  const motion = () => page.evaluate(() => document.documentElement.dataset.motion);
  await page.goto('/#/sandbox/demo@main/editor/src/a.js');
  await expect.poll(() => option('theme')).toBe('material-ocean');
  expect(await option('lineWrapping')).toBe(true);

  await (await ui.action(page, 'Settings')).click();
  const settings = ui.dialog(page, 'Settings');
  const editor = await ui.settingsSection(page, 'Editor');
  await editor.getByLabel('Font size', { exact: true }).fill('18');
  await expect(editor.getByRole('status')).toHaveText('18px');
  expect(await root('--ed-font')).toBe('1.125rem');
  await ui.toggle(editor, 'Wrap long lines in editor').uncheck();
  await expect.poll(() => option('lineWrapping')).toBe(false);
  await editor.getByLabel('Syntax theme', { exact: true }).selectOption('dracula');
  await expect.poll(() => option('theme')).toBe('dracula');
  await editor.getByLabel('Font', { exact: true }).selectOption('Fira Code');
  await expect.poll(() => root('--ed-family')).toContain('Fira Code');
  await ui.toggle(await ui.settingsSection(page, 'Appearance'), 'Interface animations').uncheck();
  await expect.poll(motion).toBe('off');
  await settings.getByRole('button', { name: 'Done', exact: true }).click();

  await page.reload();
  await expect.poll(() => option('theme')).toBe('dracula');
  expect(await option('lineWrapping')).toBe(false);
  expect(await root('--ed-font')).toBe('1.125rem');
  expect(await root('--ed-family')).toContain('Fira Code');
  expect(await motion()).toBe('off');
});

/*
 * A press lands on whatever is under the pointer, and on the theme switch
 * that is as often one of its drawings, the sun or the moon, as the switch
 * itself. Either way the theme turns.
 */
test('the interface theme turns from a press on its switch\'s drawing as from one on the switch', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/');
  const overview = ui.screen(page, 'overview');
  await expect(overview).toBeVisible();
  const toggle = overview.getByRole('switch', { name: 'Toggle dark or light theme' });
  const theme = () => page.evaluate(() => document.documentElement.dataset.theme);
  const first = await theme();
  await toggle.locator('svg.tt-sun circle').dispatchEvent('click');
  await expect.poll(theme).not.toBe(first);
  await expect(toggle).toHaveAttribute('aria-checked', String((await theme()) === 'dark'));
  await toggle.locator('svg.tt-moon').dispatchEvent('click');
  await expect.poll(theme).toBe(first);
  await toggle.click();
  await expect.poll(theme).not.toBe(first);
});

/*
 * The appearance is the device's until a reader chooses one. With System the
 * theme is whatever the device asks for and turns when the device does; with
 * Light or Dark it holds whatever the device does. The choice is a radio
 * group -- one tab stop, the arrows moving the choice -- and it is kept.
 */
test('the appearance follows the device until one is chosen, and is held once it is', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  const look = () => page.evaluate(() => [document.documentElement.dataset.appearance, document.documentElement.dataset.theme, localStorage.getItem('nv_theme'), document.querySelector('meta[name=theme-color]').content]);
  expect(await look()).toEqual(['system', 'dark', null, '#0A0A0A']);

  await (await ui.action(page, 'Settings')).click();
  const group = (await ui.settingsSection(page, 'Appearance')).getByRole('radiogroup', { name: 'Theme' });
  const radio = name => group.getByRole('radio', { name, exact: true });
  await expect(group.getByRole('radio')).toHaveText(['System', 'Light', 'Dark']);
  await expect(radio('System')).toBeChecked();
  expect(await group.getByRole('radio').evaluateAll(all => all.map(one => one.tabIndex))).toEqual([0, -1, -1]);

  /* The device turns light, and the page with it: nothing was chosen, so nothing is kept. */
  await page.emulateMedia({ colorScheme: 'light' });
  await expect.poll(look).toEqual(['system', 'light', null, '#F3F3F3']);
  await expect(radio('System')).toBeChecked();

  /* Dark is chosen: it is kept, and the device is no longer followed. */
  await radio('Dark').click();
  await expect.poll(look).toEqual(['dark', 'dark', 'dark', '#0A0A0A']);
  await expect(radio('Dark')).toBeChecked();
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.emulateMedia({ colorScheme: 'light' });
  expect(await look()).toEqual(['dark', 'dark', 'dark', '#0A0A0A']);

  /* The arrows move the choice and take focus with it; the group stays one tab stop. */
  await radio('Dark').focus();
  await page.keyboard.press('ArrowLeft');
  await expect(radio('Light')).toBeFocused();
  await expect(radio('Light')).toBeChecked();
  await expect.poll(look).toEqual(['light', 'light', 'light', '#F3F3F3']);
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowRight');
  await expect(radio('System')).toBeFocused();
  await expect.poll(look).toEqual(['system', 'light', 'system', '#F3F3F3']);
  expect(await group.getByRole('radio').evaluateAll(all => all.map(one => one.tabIndex))).toEqual([0, -1, -1]);

  /* A choice is the reader's on the next visit, before the page has run. */
  await radio('Dark').click();
  await page.reload();
  await expect(ui.screen(page, 'overview')).toBeVisible();
  expect(await look()).toEqual(['dark', 'dark', 'dark', '#0A0A0A']);
});

/*
 * Settings is its sections. The list names each; one pane shows; a press or
 * a key shows another, and a key takes focus with it. Closed and opened
 * again while the page is open, it is where the reader left it.
 */
test('Settings is a list of sections with one shown, moved through by press and key, and reopened where it was left', async ({ page }, info) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/');
  await expect(ui.screen(page, 'overview')).toBeVisible();
  await (await ui.action(page, 'Settings')).click();
  const settings = ui.dialog(page, 'Settings');
  const list = settings.getByRole('tablist', { name: 'Settings sections' });
  await expect(list).toHaveAttribute('aria-orientation', 'vertical');
  const NAMES = ['Appearance', 'Editor', 'Connections', 'Data', 'Privacy', 'About'];
  /* Each tab is named by its word, on a phone too, where only its mark is drawn. */
  for (const name of NAMES) await expect(list.getByRole('tab', { name, exact: true })).toBeVisible();
  await expect(list.getByRole('tab')).toHaveCount(NAMES.length);
  const shown = async () => ({
    selected: await list.getByRole('tab', { selected: true }).evaluateAll(tabs => tabs.map(tab => tab.textContent.trim())),
    stops: await list.getByRole('tab').evaluateAll(tabs => tabs.filter(tab => tab.tabIndex === 0).map(tab => tab.textContent.trim())),
    panes: await settings.getByRole('tabpanel').evaluateAll(panes => panes.map(pane => pane.querySelector('h4').textContent))
  });
  expect(await shown()).toEqual({ selected: ['Appearance'], stops: ['Appearance'], panes: ['Appearance'] });
  /* A tab points at its pane and the pane back at its tab. */
  const pairs = await list.getByRole('tab').evaluateAll(tabs => tabs.map(tab => { const pane = document.getElementById(tab.getAttribute('aria-controls')); return [tab.id, pane && pane.getAttribute('aria-labelledby'), pane && pane.getAttribute('role')]; }));
  for (const [id, back, role] of pairs) expect([back, role]).toEqual([id, 'tabpanel']);

  await list.getByRole('tab', { name: 'Data', exact: true }).click();
  expect(await shown()).toEqual({ selected: ['Data'], stops: ['Data'], panes: ['Data'] });
  await list.getByRole('tab', { name: 'Data', exact: true }).focus();
  await page.keyboard.press('ArrowDown');
  await expect(list.getByRole('tab', { name: 'Privacy', exact: true })).toBeFocused();
  expect(await shown()).toEqual({ selected: ['Privacy'], stops: ['Privacy'], panes: ['Privacy'] });
  await page.keyboard.press('End');
  await expect(list.getByRole('tab', { name: 'About', exact: true })).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(list.getByRole('tab', { name: 'Appearance', exact: true })).toBeFocused();
  await page.keyboard.press('ArrowUp');
  await expect(list.getByRole('tab', { name: 'About', exact: true })).toBeFocused();
  await page.keyboard.press('Home');
  expect(await shown()).toEqual({ selected: ['Appearance'], stops: ['Appearance'], panes: ['Appearance'] });
  /* Tab leaves the list for the pane's first control: the list is one stop. */
  await page.keyboard.press('Tab');
  await expect(settings.getByRole('radio', { name: 'System', exact: true }).or(settings.getByRole('radio', { checked: true }))).toBeFocused();

  /* The dialog keeps its size from section to section: the list does not move under the pointer. */
  const box = async () => { const b = await settings.boundingBox(); return [Math.round(b.width), Math.round(b.height)]; };
  const size = await box();
  for (const name of ['Editor', 'Connections', 'About']) {
    await list.getByRole('tab', { name, exact: true }).click();
    expect(await box(), `the dialog changed size at ${name}`).toEqual(size);
  }
  /* Nothing of it reaches past the dialog or the screen. */
  const viewport = page.viewportSize();
  const frame = await settings.boundingBox();
  expect(frame.x).toBeGreaterThanOrEqual(0);
  expect(frame.x + frame.width).toBeLessThanOrEqual(viewport.width);
  expect(await settings.evaluate(dialog => [...dialog.querySelectorAll('.settings-row, .settings-tab, .settings-pane-title')].filter(el => el.offsetParent !== null).every(el => { const r = el.getBoundingClientRect(); const d = dialog.getBoundingClientRect(); return r.left >= d.left - 0.5 && r.right <= d.right + 0.5; }))).toBe(true);

  await list.getByRole('tab', { name: 'Editor', exact: true }).click();
  await ui.button(settings, 'Done').click();
  await expect(settings).toBeHidden();
  await (await ui.action(page, 'Settings')).click();
  expect(await shown()).toEqual({ selected: ['Editor'], stops: ['Editor'], panes: ['Editor'] });
  await page.screenshot({ path: info.outputPath('settings-editor.png') });
});

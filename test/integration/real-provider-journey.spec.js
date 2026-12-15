'use strict';

const { test, expect } = require('./app-fixture');
const ui = require('../e2e/semantic');

test('browser login, a refused repository edit and sign-out cross the real server and PostgreSQL', async ({ page, context, application }, testInfo) => {
  const { origin, provider, query } = application;
  const pageErrors = [];
  page.on('pageerror', error => pageErrors.push(error.message));
  await page.goto(origin);
  await page.getByLabel('Request entry').getByRole('button', { name: 'Get started', exact: true }).click();
  const login = ui.screen(page, 'login');
  await expect(login).toBeVisible();

  // Negative control: a credential the upstream service rejects must never
  // produce a session, even though the same browser can reach the application.
  await ui.secretField(page, 'GitHub Personal Access Token').fill('integration-invalid-credential');
  const rejected = page.waitForResponse(response => response.url() === `${origin}/api/login` && response.request().method() === 'POST');
  await ui.button(login, 'Enter orbit').click();
  expect((await rejected).status()).toBe(401);
  expect((await query('SELECT count(*)::int AS count FROM nv_sessions')).rows[0].count).toBe(0);
  await expect(login).toBeVisible();
  await page.locator('#trustErrorBackdrop').getByRole('button', { name: 'Close', exact: true }).click();

  await ui.secretField(page, 'GitHub Personal Access Token').fill(provider.token);
  await ui.button(login, 'Enter orbit').click();
  const repos = await ui.enterRepositories(page);
  await ui.button(repos, `Open repository ${provider.repository}`).click();
  await expect(ui.screen(page, 'work')).toBeVisible();
  await page.locator('#tree .tree-item', { hasText: 'README.md' }).click();
  await expect(page.locator('#filePath')).toHaveText('README.md');
  await expect(page.locator('.CodeMirror-code')).toContainText('Read through the real server.');
  const sessionRows = await query('SELECT data, cardinality(identity_keys) AS identities FROM nv_sessions');
  expect(sessionRows.rows).toHaveLength(1);
  expect(sessionRows.rows[0].identities).toBe(1);
  expect(sessionRows.rows[0].data).not.toContain(provider.token);

  /*
   * The edit is the old page's: its file write is retired in every profile (NX-2, ADR-110). The page no longer offers
   * it (NX-3 C2), so the journey checks that, then sends the write the old page sent, from the signed-in page with its
   * security token, and the server refuses it before GitHub is asked.
   */
  const changedText = `# Verified ${testInfo.project.name}\n\nWritten through the browser, server, and provider boundary.\nUnicode survives: orbit Ω.\n`;
  await page.locator('.CodeMirror').click();
  await page.keyboard.press('ControlOrMeta+A');
  await page.keyboard.insertText(changedText);
  await expect(ui.screen(page, 'work').getByRole('button', { name: 'Commit', exact: true })).toBeDisabled();
  const commitResponse = await page.evaluate(async ({ repository, content }) => {
    const app = { 'x-nv': '1' };
    const token = (await (await fetch('/api/security/csrf', { credentials: 'same-origin', cache: 'no-store', headers: app })).json()).token;
    const response = await fetch(`/api/repo/${repository}/file`, {
      method: 'PUT', credentials: 'same-origin', cache: 'no-store',
      headers: { ...app, 'x-nv-csrf': token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: 'README.md', content, message: 'Verify real browser integration' })
    });
    return { status: response.status, body: await response.text() };
  }, { repository: provider.repository, content: changedText });
  expect(commitResponse.status, commitResponse.body).toBe(410);
  expect(JSON.parse(commitResponse.body).code).toBe('ROUTE_RETIRED');
  expect((await provider.readFile('README.md')).text).toContain('Read through the real server.');
  expect(provider.requests.filter(request => request.method !== 'GET').map(request => `${request.method} ${request.path}`)).toEqual([]);

  // A fresh page must read the provider's data and its server-side session:
  // the file is as it was, whatever bytes the editor held.
  await page.reload();
  await page.getByLabel('Request entry').getByRole('button', { name: 'Get started', exact: true }).click();
  await expect(ui.screen(page, 'work')).toBeVisible();
  await expect(page.locator('#filePath')).toHaveText('README.md');
  await expect(page.locator('.CodeMirror-code')).toContainText('Read through the real server.');
  const savedCookie = (await context.cookies(origin)).find(cookie => cookie.name === 'nv_session');
  expect(savedCookie).toBeTruthy();
  expect(savedCookie.httpOnly).toBe(true);
  await page.locator('#navRail [data-rail="repos"]').click();
  await ui.button(ui.screen(page, 'repos'), 'Sign out').click();
  await expect(login).toBeVisible();
  expect((await query('SELECT count(*)::int AS count FROM nv_sessions')).rows[0].count).toBe(0);
  const replay = await fetch(`${origin}/api/accounts`, { headers: { Cookie: `nv_session=${savedCookie.value}` } });
  expect(replay.status).toBe(401);
  await replay.body.cancel();
  await page.reload();
  await page.getByLabel('Request entry').getByRole('button', { name: 'Get started', exact: true }).click();
  await expect(login).toBeVisible();
  expect(pageErrors).toEqual([]);
  await testInfo.attach('integration-evidence', {
    body: JSON.stringify({
      browser: testInfo.project.name, realApplicationRoutes: true, database: 'PostgreSQL scratch database',
      provider: 'disposable synthetic GitHub HTTP boundary', browserApiInterception: false,
      invalidCredentialRejected: true, sessionPersistedEncrypted: true, providerReadback: true, retiredEditRefused: true,
      logoutRevokedSavedCookie: true, manualAssistiveTechnology: 'not assessed'
    }, null, 2),
    contentType: 'application/json'
  });
});

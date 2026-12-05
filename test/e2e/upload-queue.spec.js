'use strict';

const { test, expect } = require('@playwright/test');
const { HEAD_SHA, mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

/* Without this the page can run a cached app.js and measure yesterday's code. */
test.use({ serviceWorkers: 'block' });

/*
 * The upload queue must send one file at a time.
 *
 * Reported as a zip of many files where one lands and the rest fail with
 * "Operation could not be completed", each offering its own Retry -- unusable
 * at four hundred files. Two things combine to cause it:
 *
 *   1. uploadOne ends at xhr.send() and returns. It is an async function and
 *      the queue awaits it, but that await resolves when the request is SENT,
 *      not when it completes, so the loop is sequential in appearance only.
 *   2. Every one of those simultaneous uploads carries the expectedHeadSha it
 *      read before any of them landed. The first commit moves the head and the
 *      provider refuses the rest as stale.
 *
 * Measured at the source rather than through mocked responses: the page counts
 * how many uploads are in flight at once. Sequential means the peak is one.
 * Against the reported code the peak is the size of the queue, because every
 * file is sent before the first reply arrives.
 */
const QUEUED = ['one.txt', 'two.txt', 'three.txt', 'four.txt', 'five.txt'];

test('the upload queue sends one file at a time', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const heads = [];
  const tokens = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    heads.push(new URL(route.request().url()).searchParams.get('expectedHeadSha'));
    tokens.push(route.request().headers()['x-nv-csrf']);
    return route.fulfill({ json: { ok: true, commit: String(heads.length).repeat(40), strategy: 'git-data-api' } });
  });

  await page.addInitScript(() => {
    /* Watches the transport itself, so nothing about it depends on routing. */
    window.__uploadFlight = { open: 0, peak: 0, sent: 0 };
    const send = XMLHttpRequest.prototype.send;
    const open = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function trackedOpen(method, url, ...rest) {
      this.__isUpload = /\/upload(\?|$)/.test(String(url));
      /*
       * Attached here, at open, rather than at send -- so this listener runs
       * BEFORE the queue's own. Registered after it, the count read 2 on a
       * queue that was already sequential: the queue's listener resolved
       * first, the next file was sent, and only then did this one decrement.
       * That would have been the measurement's own overlap, not the app's.
       */
      this.addEventListener('loadend', () => {
        if (this.__isUpload) window.__uploadFlight.open -= 1;
      });
      return open.call(this, method, url, ...rest);
    };
    XMLHttpRequest.prototype.send = function trackedSend(body) {
      if (this.__isUpload) {
        const flight = window.__uploadFlight;
        flight.open += 1;
        flight.sent += 1;
        flight.peak = Math.max(flight.peak, flight.open);
      }
      return send.call(this, body);
    };
    /*
     * The security context, stubbed before the app loads. An upload is the
     * first unsafe method this flow issues; without a token none is ever sent
     * and the guard would pass for a reason unrelated to the queue.
     */
    const fetchImpl = window.fetch;
    window.fetch = function guardedFetch(input, init) {
      const url = String(typeof input === 'string' ? input : (input && input.url) || '');
      if (url.includes('/api/security/csrf')) {
        return Promise.resolve(new Response(
          JSON.stringify({ token: 'upload-guard-csrf', expiresAt: new Date(Date.now() + 600000).toISOString() }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        ));
      }
      return fetchImpl.call(this, input, init);
    };
  });

  await page.goto('/');
  await ui.enterRepositories(page);
  await page.locator('.repo-card').first().click();
  await page.locator('#page-work.active').waitFor();

  await ui.openTab(page, 'upload');
  await page.locator('#filePicker').waitFor({ state: 'attached' });
  await page.locator('#filePicker').setInputFiles(QUEUED.map(name => ({
    name,
    mimeType: 'text/plain',
    buffer: Buffer.from(`contents of ${name}\n`, 'utf8')
  })));

  await expect
    .poll(() => page.evaluate(() => window.__uploadFlight.sent), { timeout: 25000 })
    .toBe(QUEUED.length);
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(QUEUED.length);
  await expect.poll(() => page.evaluate(() => window.__uploadFlight.open)).toBe(0);
  expect(heads).toEqual(['a', '1', '2', '3', '4'].map(value => value.repeat(40)));
  /* Each raw upload carries the session's request-security token, as a JSON write does. */
  expect(tokens).toEqual(QUEUED.map(() => 'upload-guard-csrf'));

  const flight = await page.evaluate(() => window.__uploadFlight);
  expect(
    flight.peak,
    `${flight.peak} uploads were in flight at once out of ${flight.sent} sent; `
    + 'a queue that does not wait for each reply sends every file against the same head sha, '
    + 'so the first commit lands and the provider refuses the rest as stale'
  ).toBe(1);
});

const { createHash } = require('crypto');
const CONTENT = 'upload regression fixture\n';
const GOOD = { ok: true, commit: 'b'.repeat(40), strategy: 'git-data-api' };

/* The transport choice is a segmented control, so choosing is clicking. */
async function chooseTransport(page, value) {
  await page.locator(`#uploadTransport [data-v="${value}"]`).click();
}

/* `prepare` adds routes after the fixture's, so they answer first, before the page loads. */
async function openUploads(page, prepare = null) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  if (prepare) await prepare();
  await page.goto('/');
  await ui.enterRepositories(page);
  await page.locator('.repo-card').first().click();
  await page.locator('#page-work.active').waitFor();
  await ui.openTab(page, 'upload');
}

async function selectFiles(page, paths = ['one.txt', 'two.txt'], bytes = 0) {
  // A directory selection supplies webkitRelativePath; preserve it at the DOM seam.
  await page.evaluate(({ paths, content, bytes }) => {
    const transfer = new DataTransfer();
    for (const path of paths) {
      const file = new File([bytes ? new Uint8Array(bytes).fill(65) : content], path.split('/').pop(), { type: 'text/plain' });
      Object.defineProperty(file, 'webkitRelativePath', { value: path });
      transfer.items.add(file);
    }
    const picker = document.querySelector('#folderPicker');
    picker.files = transfer.files;
    picker.dispatchEvent(new Event('change', { bubbles: true }));
  }, { paths, content: CONTENT, bytes });
}

test('failed files are reported and group retry keeps nested paths without stripping again', async ({ page }) => {
  await openUploads(page);
  const paths = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    const path = new URL(route.request().url()).searchParams.get('path');
    paths.push(path);
    return route.fulfill(paths.length === 1
      ? { status: 503, json: { error: 'Provider unavailable' } }
      : { json: GOOD });
  });
  await selectFiles(page, ['alpha/nested/one.txt', 'beta/two.txt']);
  await expect(page.locator('#modalTitle')).toHaveText("1 of 2 didn't upload");
  await expect(page.locator('.toast.ok')).not.toContainText(['2 files uploaded']);
  await page.locator('#uploadDir').evaluate(el => { el.value = 'different'; });
  await page.locator('#modalOk').click();
  await expect(page.locator('#scrim')).toBeHidden();
  await expect.poll(() => paths.length).toBe(3);
  expect(paths).toEqual(['alpha/nested/one.txt', 'beta/two.txt', 'alpha/nested/one.txt']);
  await expect(page.locator('#uploadQueue .uq-item.error')).toHaveCount(0);
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(2);
});

test('individual Retry preserves folder, message, LFS choice and commit mode', async ({ page }) => {
  await openUploads(page);
  await page.locator('#uploadDir').fill('original');
  await page.locator('#uploadMsg').fill('Original upload');
  await chooseTransport(page, 'lfs');
  const requests = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    requests.push(Object.fromEntries(new URL(route.request().url()).searchParams));
    return route.fulfill(requests.length === 1
      ? { status: 409, json: { error: 'Retry fixture' } }
      : { json: GOOD });
  });
  await selectFiles(page, ['alpha/nested/one.txt', 'beta/two.txt']);
  await expect(page.locator('#uploadQueue .uq-item.error')).toHaveCount(1);
  /*
   * The queue has finished when it says what failed. Asked once, straight
   * after the second upload was sent, the summary was not open yet whenever
   * that upload was answered a little late, and it then opened over the form
   * the test went on to change -- or the retry went out before the second
   * upload had landed.
   */
  await expect.poll(() => requests.length).toBe(2);
  await expect(page.locator('#modalTitle')).toHaveText("1 of 2 didn't upload");
  await page.locator('#modalCancel').click();
  await expect(page.locator('#scrim')).toBeHidden();
  await page.locator('#uploadDir').fill('different');
  await page.locator('#uploadMsg').fill('Different message');
  await chooseTransport(page, 'auto');
  await page.locator('#uploadMode [data-v="batch"]').click();
  await page.getByRole('button', { name: 'Retry original/alpha/nested/one.txt', exact: true }).click();
  await expect.poll(() => requests.length).toBe(3);
  expect(requests[2]).toMatchObject({
    path: 'original/alpha/nested/one.txt', branch: 'main', message: 'Original upload', lfs: 'lfs'
  });
  expect(requests[2].expectedHeadSha).toBe('b'.repeat(40));
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(2);
});

test('batch selection says queued until the commit actually lands', async ({ page }) => {
  await openUploads(page);
  const writes = [];
  const tokens = [];
  await page.route('**/api/repo/sandbox/demo/*', route => {
    if (route.request().method() === 'GET') return route.fallback();
    writes.push(new URL(route.request().url()).pathname);
    tokens.push(route.request().headers()['x-nv-csrf']);
    return route.fulfill({ json: { ...GOOD, sha: 'c'.repeat(40) } });
  });
  await page.locator('#uploadMode [data-v="batch"]').click();
  await selectFiles(page);
  await expect(page.locator('#batchInfo')).toContainText('2 files ready');
  await expect(page.locator('.toast')).toContainText(['2 files queued']);
  expect(writes).toEqual([]);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(0);
  await page.locator('#batchCommitBtn').click();
  await expect(page.locator('#uploadQueue .done')).toHaveCount(2);
  await expect(page.locator('.toast.ok')).toContainText(['2 files landed as one commit']);
  expect(writes).toEqual(['/api/repo/sandbox/demo/blob', '/api/repo/sandbox/demo/blob', '/api/repo/sandbox/demo/batch']);
  /* The blobs, sent raw, and the commit, sent as JSON, each carry the token. */
  expect(tokens).toEqual(['fixture-csrf-value', 'fixture-csrf-value', 'fixture-csrf-value']);
});

test('unchanged files are reported as skipped, never uploaded', async ({ page }) => {
  await openUploads(page);
  const sha = createHash('sha1').update(`blob ${Buffer.byteLength(CONTENT)}\0${CONTENT}`).digest('hex');
  await page.route('**/api/repo/sandbox/demo/tree?**', route => route.fulfill({ json: [
    { type: 'file', name: 'one.txt', sha }, { type: 'file', name: 'two.txt', sha }
  ] }));
  await selectFiles(page);
  await expect(page.locator('#uploadQueue .v-skip')).toHaveCount(2);
  await expect(page.locator('#uploadQueue .v-skip').first()).toBeVisible();
  await expect(page.locator('#uploadQueue .v-skip').first()).toHaveText('unchanged');
  await expect(page.locator('.toast')).toContainText(['2 files unchanged']);
  await expect(page.locator('.toast.ok')).not.toContainText(['2 files uploaded']);
});

/* A file sent into a folder is compared with that folder's copy, not with what is at the top. */
test('a file sent into a folder is compared with the copy in that folder', async ({ page }) => {
  await openUploads(page);
  const sha = createHash('sha1').update(`blob ${Buffer.byteLength(CONTENT)}\0${CONTENT}`).digest('hex');
  const read = [];
  await page.route('**/api/repo/sandbox/demo/tree?**', route => {
    const path = new URL(route.request().url()).searchParams.get('path');
    read.push(path);
    return route.fulfill({ json: path === 'docs/notes' ? [{ type: 'file', name: 'one.txt', sha }] : [{ type: 'file', name: 'one.txt', sha: 'f'.repeat(40) }] });
  });
  await page.locator('#uploadDir').fill('docs/notes');
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#uploadQueue .v-skip')).toHaveCount(1);
  expect(read).toContain('docs/notes');
});

for (const failure of ['network', 'malformed', 'abort']) {
  test(`${failure} failures release the queue and appear in its failure summary`, async ({ page }) => {
    await openUploads(page);
    let sent = 0;
    await page.route('**/api/repo/sandbox/demo/upload?**', route => {
      sent += 1;
      if (failure === 'network') return route.abort('failed');
      return route.fulfill({ status: 200, body: '{invalid' });
    });
    if (failure === 'abort') {
      await page.evaluate(() => {
        const open = XMLHttpRequest.prototype.open;
        const send = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.open = function(method, url, ...rest) {
          this.__abortUpload = /\/upload\?/.test(String(url));
          return open.call(this, method, url, ...rest);
        };
        XMLHttpRequest.prototype.send = function(body) {
          send.call(this, body);
          if (this.__abortUpload) this.abort();
        };
      });
    }
    await selectFiles(page);
    await expect(page.locator('#modalTitle')).toHaveText("2 of 2 didn't upload");
    await expect(page.locator('#uploadQueue .uq-item.error')).toHaveCount(2);
    if (failure !== 'abort') expect(sent).toBe(2);
    await expect(page.locator('.toast.ok')).not.toContainText(['2 files uploaded']);
  });
}

/* A deployment whose per-file limit is one megabyte, and two files over it. */
test('files exceeding the limit are failures in the summary', async ({ page }) => {
  await openUploads(page, () => page.route('**/api/config', route => route.fulfill({ json: {
    oauth: false, uploadMaxMb: 1, gitDataMaxMb: 16, nativePushMaxMb: 16, contentsMaxMb: 40,
    githubApp: { enabled: true, webhookConfigured: true }
  } })));
  const writes = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => { writes.push(route.request().url()); return route.fulfill({ json: GOOD }); });
  await selectFiles(page, ['one.txt', 'two.txt'], 2 * 1048576);
  await expect(page.locator('#modalTitle')).toHaveText("2 of 2 didn't upload");
  await expect(page.locator('#modalBody')).toContainText('exceeds the 1 MB per-file limit');
  await expect(page.locator('.toast.ok')).not.toContainText(['2 files uploaded']);
  expect(writes).toEqual([]);
});

test('form changes during a queue do not retarget the remaining files', async ({ page }) => {
  await openUploads(page);
  await page.locator('#uploadDir').fill('original');
  const paths = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', async route => {
    paths.push(new URL(route.request().url()).searchParams.get('path'));
    await page.locator('#uploadDir').evaluate(el => { el.value = 'different'; });
    return route.fulfill({ json: GOOD });
  });
  await selectFiles(page);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(2);
  expect(paths).toEqual(['original/one.txt', 'original/two.txt']);
});

test('security-context failure is retryable and is never counted as uploaded', async ({ page }) => {
  await openUploads(page);
  await page.route('**/api/security/csrf', route => route.fulfill({
    status: 503, json: { error: 'Security context unavailable' }
  }));
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#modalTitle')).toHaveText("1 of 1 didn't upload");
  await expect(page.locator('#uploadQueue .error')).toContainText('Security context unavailable');
  await page.locator('#modalCancel').click();
  await page.route('**/api/security/csrf', route => route.fulfill({ json: {
    token: 'upload-retry-fixture', expiresAt: new Date(Date.now() + 600000).toISOString()
  } }));
  await page.route('**/api/repo/sandbox/demo/upload?**', route => route.fulfill({ json: GOOD }));
  await page.getByRole('button', { name: 'Retry one.txt', exact: true }).click();
  await expect(page.locator('#uploadQueue .done')).toHaveCount(1);
});

/*
 * The reader switches account while a file is still being prepared -- its
 * folder is being read to see whether it is new. Accounts are changed from
 * the overview, so the reader goes there and switches, and then opens the
 * same repository on the same branch as the second account before the file
 * is ready: everything about the upload's place matches except whose it is.
 * The file was queued for the first account, so it is not sent under the
 * second: the queue says to return to the account it was chosen under, and
 * nothing is written.
 */
test('an account change during preparation prevents an upload under the new account', async ({ page }) => {
  await openUploads(page);
  let switched = false;
  /* After the switch the session is the second account's, with its own scope. */
  await page.route('**/api/me', route => (switched ? route.fulfill({ json: {
    login: 'second-github', name: 'Second Account', avatar: '', provider: 'github', authMethod: 'token',
    offlineCacheScope: 'second-account-scope-0123456789',
    caps: { prs: true, issues: true, releases: true, actions: true, lfs: true, tm: true, batch: true, search: true, notif: true, compare: true }
  } }) : route.fallback()));
  await page.route('**/api/accounts', route => route.fulfill({ json: { active: 0, accounts: [
    { login: 'alpha-tester', provider: 'github' }, { login: 'second-github', provider: 'github' }
  ] } }));
  await page.route('**/api/accounts/switch-idx', route => { switched = true; return route.fulfill({ json: { ok: true, login: 'second-github' } }); });
  const writes = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    writes.push(route.request().url());
    return route.fulfill({ json: GOOD });
  });
  /* The folder read that prepares the file is held until the switch is over. */
  let release;
  const held = new Promise(resolve => { release = resolve; });
  let preparing = 0;
  await page.route('**/api/repo/sandbox/demo/tree?**', async route => {
    preparing += 1;
    await held;
    return route.fallback();
  });

  await selectFiles(page, ['one.txt']);
  await expect.poll(() => preparing).toBeGreaterThan(0);
  await ui.rail(page, 'overview');
  await ui.button(page, 'Accounts').click();
  const accounts = ui.dialog(page, 'Accounts');
  await accounts.getByRole('button', { name: 'Switch' }).click();
  await expect(page.locator('.toast').filter({ hasText: 'Switched to second-github' })).toBeVisible();
  const repos = await ui.enterRepositories(page);
  await repos.locator('.repo-card').first().click();
  await expect(page.locator('#page-work')).toHaveClass(/active/);
  await expect(page.locator('#workRepoName')).toHaveText('sandbox/demo');
  await expect(page.locator('#branchSelect')).toHaveValue('main');
  release();

  await expect(page.locator('#modalTitle')).toHaveText("1 of 1 didn't upload");
  await expect(page.locator('#modalBody')).toContainText('Return to the original account');
  expect(writes).toEqual([]);
});

/*
 * The choice the reader makes is the choice that travels, and a transport they
 * did not choose is named on the file that got it.
 *
 * Before this the wire carried auto|force: LFS could be insisted on and
 * ordinary Git could not, because the size rule settled that on the server. A
 * large file went to LFS whatever was asked for, and said nothing about why.
 */
test('each transport choice travels as itself', async ({ page }) => {
  await openUploads(page);
  const sent = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    sent.push(new URL(route.request().url()).searchParams.get('lfs'));
    return route.fulfill({ json: GOOD });
  });

  await chooseTransport(page, 'git');
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(1);

  await chooseTransport(page, 'auto');
  await selectFiles(page, ['two.txt']);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(2);

  expect(sent).toEqual(['git', 'auto']);
});

/*
 * A file that lands is in the branch: the tree is read again to show it, the
 * palette reads the list of files again rather than offering the one it held,
 * and the rate the landing spent is read again.
 */
test('a file that lands is in the tree and offered by the command palette, and the rate read again', async ({ page }) => {
  let rates = 0;
  page.on('request', request => { if (new URL(request.url()).pathname === '/api/rate') rates += 1; });
  await openUploads(page);
  let landed = false;
  await page.route('**/api/repo/sandbox/demo/tree?**', route => route.fulfill({ json: landed ? [{ name: 'one.txt', path: 'one.txt', type: 'file', size: 26, sha: 'a'.repeat(40) }] : [] }));
  await page.route('**/api/repo/sandbox/demo/files?**', route => route.fulfill({ json: { files: landed ? ['README.md', 'one.txt'] : ['README.md'] } }));
  await page.route('**/api/repo/sandbox/demo/upload?**', route => { landed = true; return route.fulfill({ json: GOOD }); });
  const offered = name => page.locator('#paletteList .pal-item').filter({ hasText: name });
  await (await ui.action(page, 'Command palette')).click();
  await expect(offered('README.md').first()).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('#paletteScrim')).toBeHidden();
  const ratesBefore = rates;
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(1);
  await expect(page.locator('#tree')).toContainText('one.txt');
  await expect.poll(() => rates).toBeGreaterThan(ratesBefore);
  await (await ui.action(page, 'Command palette')).click();
  await ui.palette(page).fill('one.txt');
  await expect(offered('one.txt').first()).toBeVisible();
});

/* A file is labelled, as it is queued, with the route its own transport takes, not the automatic one's. */
test('a file is labelled with the route the transport chosen for it takes', async ({ page }) => {
  await openUploads(page);
  await page.route('**/api/repo/sandbox/demo/upload?**', route => route.fulfill({ json: GOOD }));
  const label = name => page.locator('#uploadQueue .uq-item').filter({ has: page.locator('.uq-name', { hasText: name }) }).locator('.uq-strategy');
  await chooseTransport(page, 'lfs');
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(1);
  await chooseTransport(page, 'auto');
  await selectFiles(page, ['two.txt']);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(2);
  await expect(label('one.txt')).toHaveText('Git LFS \u2726');
  await expect(label('two.txt')).toHaveText('Git Data API');
});

test('a transport the reader did not choose is named on the file that got it', async ({ page }) => {
  await openUploads(page);
  await page.route('**/api/repo/sandbox/demo/upload?**', route => route.fulfill({
    json: {
      ...GOOD,
      strategy: 'lfs',
      transport: {
        requested: 'git',
        fallback: { from: 'git', to: 'lfs', reason: 'the file is over the 64 MB native Git push ceiling on this deployment' }
      }
    }
  }));
  await chooseTransport(page, 'git');
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(1);
  const status = page.locator('#uploadQueue .uq-status').first();
  await expect(status).toContainText('via Git LFS');
  await expect(status).toContainText('asked for Git');
  await expect(status).toContainText('over the 64 MB native Git push ceiling');
  await expect(page.locator('#uploadQueue .uq-item.fell-back')).toHaveCount(1);
});

test('an ordinary landing says nothing about a swap that did not happen', async ({ page }) => {
  await openUploads(page);
  await page.route('**/api/repo/sandbox/demo/upload?**', route => route.fulfill({
    json: { ...GOOD, transport: { requested: 'git', fallback: null } }
  }));
  await chooseTransport(page, 'git');
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(1);
  await expect(page.locator('#uploadQueue .uq-status').first()).not.toContainText('asked for');
  await expect(page.locator('#uploadQueue .uq-item.fell-back')).toHaveCount(0);
});

test('forced LFS in batch mode asks before sending and cancellation leaves the queue empty', async ({ page }) => {
  await openUploads(page);
  const writes = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    writes.push(route.request().url());
    return route.fulfill({ json: GOOD });
  });
  await page.locator('#uploadMode [data-v="batch"]').click();
  await chooseTransport(page, 'lfs');
  await selectFiles(page);
  await expect(page.locator('#modalTitle')).toHaveText('Git LFS uses separate commits');
  await expect(page.locator('#modalBody')).toContainText('up to 2 separate commits');
  expect(writes).toEqual([]);
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  await page.locator('#modalCancel').click();
  await expect(page.locator('#scrim')).toBeHidden();
  await expect(page.locator('#batchBar')).toBeHidden();
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  expect(writes).toEqual([]);
});

test('approved forced LFS uses the captured settings and advances the head between files', async ({ page }) => {
  await openUploads(page);
  const requests = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    requests.push(Object.fromEntries(new URL(route.request().url()).searchParams));
    return route.fulfill({ json: { ...GOOD, strategy: 'lfs', commit: String(requests.length).repeat(40) } });
  });
  await page.locator('#uploadDir').fill('original');
  await page.locator('#uploadMsg').fill('Forced LFS selection');
  await page.locator('#uploadMode [data-v="batch"]').click();
  await chooseTransport(page, 'lfs');
  await selectFiles(page);
  await expect(page.locator('#modalTitle')).toHaveText('Git LFS uses separate commits');
  await page.locator('#uploadDir').evaluate(el => { el.value = 'different'; });
  await page.locator('#uploadTransport [data-v="auto"]').dispatchEvent('click');
  await page.locator('#modalOk').click();
  await expect(page.locator('#uploadQueue .done')).toHaveCount(2);
  expect(requests.map(r => r.path)).toEqual(['original/one.txt', 'original/two.txt']);
  expect(requests.map(r => r.lfs)).toEqual(['lfs', 'lfs']);
  expect(requests.map(r => r.message)).toEqual(['Forced LFS selection', 'Forced LFS selection']);
  expect(requests.map(r => r.expectedHeadSha)).toEqual(['a'.repeat(40), '1'.repeat(40)]);
  await expect(page.locator('#uploadQueue .uq-status')).toContainText(['via Git LFS', 'via Git LFS']);
  await expect(page.locator('#batchBar')).toBeHidden();
});

test('forced LFS does not skip an identical ordinary Git blob', async ({ page }) => {
  await openUploads(page);
  const sha = createHash('sha1').update(`blob ${Buffer.byteLength(CONTENT)}\0${CONTENT}`).digest('hex');
  await page.route('**/api/repo/sandbox/demo/tree?**', route => route.fulfill({ json: [
    { type: 'file', name: 'one.txt', sha }
  ] }));
  const requests = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    requests.push(new URL(route.request().url()).searchParams.get('lfs'));
    return route.fulfill({ json: { ...GOOD, strategy: 'lfs' } });
  });
  await chooseTransport(page, 'lfs');
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#uploadQueue .done')).toHaveCount(1);
  expect(requests).toEqual(['lfs']);
  await expect(page.locator('#uploadQueue .v-skip')).toHaveCount(0);
  await expect(page.locator('#uploadQueue .uq-status')).toContainText('via Git LFS');
});

test('approving a forced LFS selection leaves an existing ordinary batch unchanged', async ({ page }) => {
  await openUploads(page);
  await page.locator('#uploadMode [data-v="batch"]').click();
  await selectFiles(page);
  await expect(page.locator('#batchInfo')).toContainText('2 files ready');
  const forced = [];
  const blobs = [];
  const batches = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    forced.push(new URL(route.request().url()).searchParams.get('lfs'));
    return route.fulfill({ json: { ...GOOD, strategy: 'lfs' } });
  });
  await page.route('**/api/repo/sandbox/demo/blob?**', route => {
    blobs.push(new URL(route.request().url()).searchParams.get('path'));
    return route.fulfill({ json: { ok: true, sha: 'c'.repeat(40) } });
  });
  await page.route('**/api/repo/sandbox/demo/batch', route => {
    batches.push(route.request().postDataJSON());
    return route.fulfill({ json: GOOD });
  });
  await chooseTransport(page, 'lfs');
  await selectFiles(page, ['forced.txt']);
  await expect(page.locator('#modalTitle')).toHaveText('Git LFS uses separate commits');
  await page.locator('#modalOk').click();
  await expect(page.locator('#uploadQueue .done')).toHaveCount(1);
  await expect(page.locator('#batchInfo')).toContainText('2 files ready');
  expect(forced).toEqual(['lfs']);
  expect(blobs).toEqual([]);
  await page.locator('#batchCommitBtn').click();
  await expect(page.locator('#uploadQueue .done')).toHaveCount(3);
  expect(blobs).toEqual(['one.txt', 'two.txt']);
  expect(batches).toHaveLength(1);
  expect(batches[0].ops.map(op => op.path)).toEqual(['one.txt', 'two.txt']);
  expect(batches[0].expectedHeadSha).toBe('b'.repeat(40));
});

test('a failed approved LFS upload retries without another mode conversion or prompt', async ({ page }) => {
  await openUploads(page);
  const requests = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    requests.push(Object.fromEntries(new URL(route.request().url()).searchParams));
    return route.fulfill(requests.length === 1
      ? { status: 503, json: { error: 'LFS temporarily unavailable' } }
      : { json: { ...GOOD, strategy: 'lfs' } });
  });
  await page.locator('#uploadMode [data-v="batch"]').click();
  await chooseTransport(page, 'lfs');
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#modalTitle')).toHaveText('Git LFS uses separate commits');
  await page.locator('#modalOk').click();
  await expect(page.locator('#modalTitle')).toHaveText("1 of 1 didn't upload");
  await page.locator('#modalOk').click();
  await expect(page.locator('#uploadQueue .done')).toHaveCount(1);
  expect(requests.map(r => r.lfs)).toEqual(['lfs', 'lfs']);
  expect(requests.map(r => r.path)).toEqual(['one.txt', 'one.txt']);
  await expect(page.locator('#scrim')).toBeHidden();
  await expect(page.locator('#batchBar')).toBeHidden();
});

test('ZIP extraction also requires approval before forced LFS uses separate commits', async ({ page }) => {
  const { ZipArchive } = require('archiver');
  const archive = new ZipArchive({ zlib: { level: 1 } });
  const buffer = await new Promise((resolve, reject) => {
    const chunks = [];
    archive.on('data', chunk => chunks.push(chunk));
    archive.on('error', reject);
    archive.on('end', () => resolve(Buffer.concat(chunks)));
    archive.append(CONTENT, { name: 'alpha/one.txt' });
    archive.append(CONTENT, { name: 'beta/two.txt' });
    archive.finalize().catch(reject);
  });
  await openUploads(page);
  const requests = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    requests.push(Object.fromEntries(new URL(route.request().url()).searchParams));
    return route.fulfill({ json: { ...GOOD, strategy: 'lfs' } });
  });
  await chooseTransport(page, 'lfs');
  await page.locator('#filePicker').setInputFiles({ name: 'files.zip', mimeType: 'application/zip', buffer });
  await expect(page.locator('#modalTitle')).toHaveText('Zip archive');
  await page.locator('#modalOk').click();
  await expect(page.locator('#modalTitle')).toHaveText('Git LFS uses separate commits');
  expect(requests).toEqual([]);
  await page.locator('#modalOk').click();
  await expect(page.locator('#uploadQueue .done')).toHaveCount(2);
  // Each file extracted is pushed under its own name, the last part of its path.
  await expect(page.locator('.toast.ok').filter({ hasText: /^Success: (one|two)\.txt pushed/ })).toHaveCount(2);
  expect(requests.map(r => r.path)).toEqual(['alpha/one.txt', 'beta/two.txt']);
  expect(requests.map(r => r.lfs)).toEqual(['lfs', 'lfs']);
  await expect(page.locator('#batchBar')).toBeHidden();
});

/*
 * Git LFS cannot ride the ordinary batch commit, so choosing both asks first.
 * Declined, nothing from the selection is queued, raw or otherwise, and
 * nothing is sent.
 */
test('an unapproved forced-batch entry is refused before any raw blob is queued', async ({ page }) => {
  await openUploads(page);
  const writes = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => { writes.push(route.request().url()); return route.fulfill({ json: GOOD }); });
  await page.locator('#uploadMode [data-v="batch"]').click();
  await chooseTransport(page, 'lfs');
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#modalTitle')).toHaveText('Git LFS uses separate commits');
  await page.locator('#modalCancel').click();
  await expect(page.locator('#modal')).toBeHidden();
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  await expect(page.locator('#batchBar')).toBeHidden();
  expect(writes).toEqual([]);
});

/*
 * One file at a time, across selections too. A second selection made while
 * the first was uploading went out alongside it, both carrying the head the
 * first had read: the provider refuses one of the two as stale, and the
 * selections landed interleaved. It waits for the one before it, and says so.
 */
test('a selection made while another uploads waits for it, and no two files carry the same head', async ({ page }) => {
  await openUploads(page);
  const sent = [];
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route('**/api/repo/sandbox/demo/upload?**', async route => {
    const query = new URL(route.request().url()).searchParams;
    sent.push([query.get('path'), query.get('expectedHeadSha')]);
    if (sent.length === 1) await held;
    return route.fulfill({ json: { ...GOOD, commit: String(sent.length).repeat(40) } });
  });
  await selectFiles(page, ['a1.txt', 'a2.txt']);
  await expect.poll(() => sent.length).toBe(1);
  await selectFiles(page, ['b1.txt', 'b2.txt']);
  await expect(page.locator('.toast').filter({ hasText: '2 files will upload once the files ahead of them have.' })).toHaveCount(1);
  await page.waitForTimeout(300);
  expect(sent).toHaveLength(1);
  release();
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(4);
  expect(sent).toEqual([['a1.txt', 'a'], ['a2.txt', '1'], ['b1.txt', '2'], ['b2.txt', '3']].map(([path, head]) => [path, head.repeat(40)]));
});

test('a selection of nothing but what a system leaves behind is said to hold nothing', async ({ page }) => {
  await openUploads(page);
  const writes = [];
  page.on('request', request => { if (request.method() !== 'GET' && /\/api\/repo\//.test(request.url())) writes.push(request.url()); });
  await selectFiles(page, ['.DS_Store']);
  await expect(page.locator('.toast.err')).toContainText('Nothing to upload: the file chosen is what a system leaves behind (__MACOSX, .DS_Store, Thumbs.db).');
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  expect(writes).toEqual([]);
});

test('a folder chosen whole asks first, named as text: its contents sent directly when ticked, the folder kept when not', async ({ page }) => {
  await openUploads(page);
  const paths = [];
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    paths.push(new URL(route.request().url()).searchParams.get('path'));
    return route.fulfill({ json: GOOD });
  });
  await selectFiles(page, ['site<b>x/one.txt', 'site<b>x/sub/two.txt']);
  const ask = ui.dialog(page, 'Wrapper folder detected');
  await expect(ask.locator('#modalBody b.mono')).toHaveText('site<b>x/');
  await expect(ask.locator('#modalBody b.mono b')).toHaveCount(0);
  await expect(page.locator('#stripTop')).toBeChecked();
  await page.locator('#modalOk').click();
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(2);
  await selectFiles(page, ['site/three.txt', 'site/sub/four.txt']);
  await expect(ui.dialog(page, 'Wrapper folder detected')).toBeVisible();
  await page.locator('#stripTop').uncheck();
  await page.locator('#modalOk').click();
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(4);
  expect(paths).toEqual(['one.txt', 'sub/two.txt', 'site/three.txt', 'site/sub/four.txt']);
});

test('each selection reads the repository\u2019s folders afresh: a file the last selection landed is found unchanged', async ({ page }) => {
  await openUploads(page);
  const sha = createHash('sha1').update(`blob ${Buffer.byteLength(CONTENT)}\0${CONTENT}`).digest('hex');
  let landed = false;
  const uploads = [];
  await page.route('**/api/repo/sandbox/demo/tree?**', route => route.fulfill({ json: landed ? [{ type: 'file', name: 'one.txt', sha }] : [] }));
  await page.route('**/api/repo/sandbox/demo/upload?**', route => {
    uploads.push(new URL(route.request().url()).searchParams.get('path'));
    landed = true;
    return route.fulfill({ json: GOOD });
  });
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(1);
  await selectFiles(page, ['one.txt']);
  await expect(page.locator('#uploadQueue .v-skip')).toHaveCount(1);
  expect(uploads).toEqual(['one.txt']);
});

/*
 * A Retry is a turn in the queue like any selection. Pressed while a
 * selection was uploading, the failed file went out alongside it, both
 * carrying the head the selection had read.
 */
test('a Retry pressed while a selection uploads waits its turn, and no two files carry the same head', async ({ page }) => {
  await openUploads(page);
  const sent = [];
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route('**/api/repo/sandbox/demo/upload?**', async route => {
    const query = new URL(route.request().url()).searchParams;
    sent.push([query.get('path'), query.get('expectedHeadSha')]);
    if (sent.length === 1) return route.fulfill({ status: 409, json: { error: 'The branch moved' } });
    if (sent.length === 2) await held;
    return route.fulfill({ json: { ...GOOD, commit: String(sent.length).repeat(40) } });
  });
  await selectFiles(page, ['bad.txt']);
  await expect(page.locator('#modalTitle')).toHaveText("1 of 1 didn't upload");
  await page.locator('#modalCancel').click();
  await selectFiles(page, ['a1.txt', 'a2.txt']);
  await expect.poll(() => sent.length).toBe(2);
  await page.getByRole('button', { name: 'Retry bad.txt', exact: true }).click();
  await expect(page.locator('.toast').filter({ hasText: '1 file will upload once the files ahead of it have.' })).toHaveCount(1);
  await page.waitForTimeout(300);
  expect(sent).toHaveLength(2);
  release();
  await expect(page.locator('#uploadQueue .uq-item.done')).toHaveCount(3);
  expect(sent).toEqual([['bad.txt', 'a'], ['a1.txt', 'a'], ['a2.txt', '2'], ['bad.txt', '3']].map(([path, head]) => [path, head.repeat(40)]));
});

/*
 * A selection is placed as it is queued. One that waited its turn while
 * another file was sent took the form and the page as they stood when its
 * turn came: queued on main with ordinary Git, it was sent to the branch
 * opened meanwhile, by the transport chosen meanwhile.
 */
test('a selection waiting its turn is sent as it was queued and where, not to the branch opened meanwhile', async ({ page }) => {
  await openUploads(page, () => page.route('**/api/repo/sandbox/demo', route => (route.request().method() === 'GET'
    ? route.fulfill({ json: { full_name: 'sandbox/demo', private: true, default_branch: 'main', homepage: null,
      branches: [{ name: 'main', protected: false, sha: HEAD_SHA }, { name: 'topic', protected: false, sha: 'a'.repeat(40) }] } })
    : route.fallback())));
  const sent = [];
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route('**/api/repo/sandbox/demo/upload?**', async route => {
    const query = new URL(route.request().url()).searchParams;
    sent.push([query.get('path'), query.get('branch'), query.get('lfs')]);
    if (sent.length === 1) await held;
    return route.fulfill({ json: GOOD });
  });
  await chooseTransport(page, 'git');
  await selectFiles(page, ['one.txt']);
  await expect.poll(() => sent.length).toBe(1);
  await selectFiles(page, ['two.txt']);
  await expect(page.locator('.toast').filter({ hasText: '1 file will upload once the files ahead of it have.' })).toBeVisible();
  await chooseTransport(page, 'lfs');
  await page.getByRole('combobox', { name: 'Repository branch' }).selectOption('topic');
  await expect(page.getByRole('combobox', { name: 'Repository branch' })).toHaveValue('topic');
  release();
  const refused = ui.dialog(page, '1 of 1 didn\'t upload');
  await expect(refused).toContainText('Return to the original account and sandbox/demo on main before retrying this upload.');
  expect(sent).toEqual([['one.txt', 'main', 'git']]);
});

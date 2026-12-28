'use strict';

/*
 * NV_MAINTENANCE_MODE has to actually take the service out of use. For a while
 * no code read it: an operator flipping it to 1 during an incident would have
 * watched a passing test, a documented switch and a fully serving application.
 *
 * What maintenance has to mean:
 *   - the application answers 503 and says so, in a form both a person and a
 *     script can read;
 *   - the platform's health check keeps passing, or the host recycles the
 *     instance and the operator loses the very control they just reached for;
 *   - static assets still load, so the maintenance response is not a bare
 *     error page;
 *   - readiness reports not-ready, because the service is deliberately not;
 *   - which build is answering stays readable, so a release deployed behind
 *     the switch is held to its candidate before the switch is lifted
 *     (scripts/check-deployment-readiness.js, purpose `maintenance`).
 *
 * GitHub's deliveries for the native control plane go on: the plane checks each
 * one's signature and decides it, and it has no switch of its own.
 */

const { accountSettings } = require('./helpers/account-settings');
const { disposableDatabase } = require('./helpers/disposable-database');
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { checkDeployment } = require('../scripts/check-deployment-readiness');
const { computeReleaseFingerprint } = require('../apps/api/src/platform/release/release-fingerprint.ts');
const assert = require('assert');
const path = require('path');
const { spawn } = require('child_process');

const root = path.resolve(__dirname, '..');
const port = freePort();
let child;
let logs = '';

const get = (pathname, options) => fetch(`http://127.0.0.1:${port}${pathname}`, options);

async function waitForBoot() {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      const response = await get('/healthz');
      if (response.ok) return;
    } catch { /* not listening yet */ }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`server did not start in maintenance mode:\n${logs}`);
}

(async () => {
  const database = await disposableDatabase('maintenance');
  try {
    child = spawn(process.execPath, [serverEntry()], {
      cwd: root, env: { ...process.env, ...accountSettings({ port, databaseUrl: database.url }), NV_MAINTENANCE_MODE: '1' }, stdio: ['ignore', 'pipe', 'pipe']
    });
    child.stdout.on('data', chunk => { logs += chunk.toString(); });
    child.stderr.on('data', chunk => { logs += chunk.toString(); });
    await waitForBoot();
    /* The store is made ready behind the switch, as it is without it: what counts a request is there before one is let in. */
    for (let attempt = 0; attempt < 200 && !logs.includes('store ready'); attempt += 1) await new Promise(resolve => setTimeout(resolve, 100));

    /* The health check stays green: the host must not recycle the instance. */
    const health = await get('/healthz');
    assert.strictEqual(health.status, 200, 'health must stay up during maintenance');
    const healthBody = await health.json();
    assert.strictEqual(healthBody.maintenance, true, 'health must disclose maintenance');

    /* Readiness says no, because the service is deliberately not serving. */
    const ready = await get('/readyz');
    assert.strictEqual(ready.status, 503, 'readiness must report not-ready during maintenance');

    /* The API is closed, and says why in a form a script can act on. */
    const api = await get('/api/account');
    assert.strictEqual(api.status, 503, 'API must be closed during maintenance');
    assert.strictEqual(api.headers.get('retry-after'), '120', 'a closed API must say when to retry');
    const apiBody = await api.json();
    assert.strictEqual(apiBody.error, 'SERVICE_IN_MAINTENANCE');
    assert(typeof apiBody.message === 'string' && apiBody.message.length > 10,
      'the maintenance response needs a message a person can read');

    /*
     * The whole API surface, not one lucky route.
     *
     * A bare POST never reaches maintenance at all: the cross-site origin guard
     * refuses it first with 403, which is the correct order -- the security
     * boundary belongs ahead of an operational switch, and a maintenance window
     * is no reason to start accepting cross-site writes. Nor does what is gone,
     * or never was: its answer is the same whatever the switch says.
     */
    const signIn = { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' };
    for (const [route, options, status] of [
      ['/api/account/keys', undefined, 503], ['/api/workspaces/current', undefined, 503], ['/api/workspaces/current/contract', undefined, 503],
      ['/api/account/session', { ...signIn, headers: { ...signIn.headers, 'x-nv': '1' } }, 503], ['/api/account/session', signIn, 403],
      ['/api/repos', undefined, 410], ['/api/never/registered', undefined, 404]
    ]) {
      const response = await get(route, options);
      assert.strictEqual(response.status, status, `${route} answers ${status} during maintenance`);
    }

    /*
     * Which build is answering is the one read the closed API keeps. It is
     * this tree's, and the deployment check made behind the switch passes on
     * it, where the check that admits a cohort does not.
     */
    const version = await get('/api/version');
    assert.strictEqual(version.status, 200, 'the build identity must be readable during maintenance');
    assert.strictEqual(version.headers.get('cache-control'), 'no-store');
    const identity = await version.json();
    assert.deepStrictEqual(Object.keys(identity).filter(key => key !== 'serverBuildSha256').sort(),
      ['product', 'releaseTreeSha256', 'servedAssetsSha256', 'serverRuntime'], 'it names the build and nothing else');
    assert.strictEqual(identity.releaseTreeSha256, computeReleaseFingerprint(root));
    const expected = { releaseTreeSha256: identity.releaseTreeSha256, servedAssetsSha256: identity.servedAssetsSha256,
      serverBuildSha256: identity.serverBuildSha256 || null };
    const baseUrl = `http://127.0.0.1:${port}`;
    const held = await checkDeployment({ baseUrl, expected, purpose: 'maintenance' });
    assert.deepStrictEqual([held.ok, held.checks.filter(check => !check.ok)], [true, []], 'the check made behind the switch');
    assert.strictEqual((await checkDeployment({ baseUrl, expected, purpose: 'open' })).ok, false, 'an open deployment\'s check must not pass on a closed one');
    const another = await checkDeployment({ baseUrl, expected: { ...expected, releaseTreeSha256: 'e'.repeat(64) }, purpose: 'maintenance' });
    assert.strictEqual(another.ok, false, 'another build behind the switch is refused');
    /* Only that read: another method on it, or a path beneath it, is closed like the rest. */
    assert.strictEqual((await get('/api/version/x')).status, 404);
    assert.strictEqual((await get('/api/version', { method: 'HEAD' })).status, 503);

    /* Static assets still load, so the page can say why nothing answers. */
    const shell = await (await get('/account')).text();
    const stylesheet = (/<link rel="stylesheet" crossorigin href="([^"]+)">/.exec(shell) || [])[1];
    assert(stylesheet, 'the page must name its built stylesheet');
    const asset = await get(stylesheet);
    assert.strictEqual(asset.status, 200, 'static assets must survive maintenance');

    /* And the document itself is served, carrying the notice rather than an error. */
    const page = await get('/account');
    assert.strictEqual(page.status, 200, 'the account page must still be served');

    console.log('maintenance mode tests passed');
  } catch (error) {
    process.stderr.write(`${error.stack || error}\n${logs}\n`);
    process.exitCode = 1;
  } finally {
    if (child && child.exitCode === null) { child.kill('SIGTERM'); await new Promise(resolve => child.once('exit', resolve)); }
    await database.drop();
  }
})();

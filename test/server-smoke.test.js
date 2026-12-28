'use strict';

/*
 * The server as production runs it: the runtime role, migrations verified and
 * not applied, the staging boundary on, the built page. What it says of itself
 * and serves to anyone past the boundary is asked route by route.
 */
const { serverEntry, serverIdentity } = require('./helpers/server-entry');
const { accountSettings } = require('./helpers/account-settings');
const { freePort } = require('./helpers/free-port');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { Client } = require('pg');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { issueStagingCredential } = require('../apps/api/src/platform/config/staging-access.ts');
const { APP_VERSION } = require('../apps/api/src/platform/release/version.ts');
const { servedAssetsDigest } = require('../apps/api/src/platform/release/web-build.ts');
const { computeReleaseFingerprint } = require('../apps/api/src/platform/release/release-fingerprint.ts');
const grantsTool = require('../scripts/db-role-grants.js');

const root = path.resolve(__dirname, '..');
const port = freePort();
const ADMIN = process.env.NV_TEST_DATABASE_URL;
assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
const tag = crypto.randomBytes(5).toString('hex');
const [DATABASE, OWNER, RUNTIME] = [`nv_smoke_${tag}`, `nv_smoke_owner_${tag}`, `nv_smoke_runtime_${tag}`];
const [ownerPassword, runtimePassword] = [crypto.randomBytes(18).toString('hex'), crypto.randomBytes(18).toString('hex')];
const urlAs = (role, password) => { const url = new URL(ADMIN); url.pathname = `/${DATABASE}`; url.username = role; url.password = password; url.searchParams.set('sslmode', 'disable'); return url.toString(); };
const credential = issueStagingCredential({ keyId: 'smoke1', scope: 'full', expiresAt: Date.now() + 86400000 });
async function onClient(connectionString, work) { const client = new Client({ connectionString }); await client.connect(); try { return await work(client); } finally { await client.end(); } }

let child;
let logs = '';
const request = (pathname, { headers, ...options } = {}) => fetch(`http://127.0.0.1:${port}${pathname}`,
  { redirect: 'manual', ...options, headers: { 'x-nv-staging-token': credential.token, ...headers } });

process.exitCode = 1;
(async () => {
  await onClient(ADMIN, async admin => {
    await admin.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${ownerPassword}' NOSUPERUSER CREATEROLE`);
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${OWNER}`);
  });
  try {
    await onClient(urlAs(OWNER, ownerPassword), async owner => {
      await runMigrations(owner, { directory: path.join(root, 'db', 'migrations'), logger: null });
      await owner.query(`CREATE ROLE ${RUNTIME} LOGIN PASSWORD '${runtimePassword}'`);
      for (const statement of (await grantsTool.main(['statements', RUNTIME, OWNER, DATABASE])).statements) await owner.query(statement);
    });
    const env = {
      PATH: process.env.PATH, ...accountSettings({ port, databaseUrl: urlAs(RUNTIME, runtimePassword) }), NODE_ENV: 'production', NV_DATABASE_MIGRATION_MODE: 'verify',
      NV_STAGING_ACCESS: credential.entry, NV_IMAGE_TAG: 'smoke-image',
      /* The earlier product's settings, left where they were, neither stop the start nor bring any of it back. */
      GITHUB_CLIENT_ID: 'left-behind', GITHUB_CLIENT_SECRET: 'left-behind', NV_SNAPSHOT_SIGNING_KEY_ID: 'left-behind', NV_WORKSPACE_FOUNDATION_ENABLED: '1'
    };
    child = spawn(process.execPath, [serverEntry()], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.on('data', chunk => { logs += chunk.toString(); });
    child.stderr.on('data', chunk => { logs += chunk.toString(); });
    const deadline = Date.now() + 20000;
    for (;;) {
      if (child.exitCode !== null) throw new Error(`Server exited early (${child.exitCode})\n${logs}`);
      if ((await request('/readyz').catch(() => null))?.status === 200) break;
      if (Date.now() > deadline) throw new Error(`Server did not become ready\n${logs}`);
      await new Promise(resolve => setTimeout(resolve, 100));
    }

    /* maintenance is always reported, not only when it is on, so a monitor can read one field rather than infer the state from its absence. */
    const health = await fetch(`http://127.0.0.1:${port}/healthz`);
    assert.equal(health.status, 200, 'liveness is asked with no credential');
    const healthBody = await health.json();
    assert.match(String(healthBody.bootId), /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, 'each process names its start, so a restart can be observed');
    assert.deepEqual(healthBody, { ok: true, service: 'alive', maintenance: false, bootId: healthBody.bootId });
    assert.equal((await (await request('/healthz')).json()).bootId, healthBody.bootId, 'and keeps it for the life of the process');
    assert.match(health.headers.get('strict-transport-security') || '', /max-age=/);
    const csp = health.headers.get('content-security-policy') || '';
    for (const directive of [/object-src 'none'/, /base-uri 'none'/, /frame-ancestors 'none'/, /frame-src 'none'/]) assert.match(csp, directive);
    /* The same refusals for the browsers that predate CSP, and the isolation modern ones offer. */
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.equal(health.headers.get('cross-origin-opener-policy'), 'same-origin');
    assert.equal(health.headers.get('cross-origin-resource-policy'), 'same-origin');
    assert.equal(health.headers.get('x-permitted-cross-domain-policies'), 'none');
    for (const feature of ['camera=()', 'microphone=()', 'geolocation=()', 'payment=()', 'usb=()', 'browsing-topics=()']) {
      assert((health.headers.get('permissions-policy') || '').includes(feature), `${feature} is switched off`);
    }

    /* Where to report a vulnerability, and what crawlers may index. */
    const securityTxt = await request('/.well-known/security.txt');
    assert.equal(securityTxt.status, 200);
    assert.match(securityTxt.headers.get('content-type') || '', /^text\/plain/);
    const securityBody = await securityTxt.text();
    assert.match(securityBody, /^Contact: https:\/\//m);
    const expires = /^Expires: (.+)$/m.exec(securityBody);
    assert(expires && Date.parse(expires[1]) > Date.now() + 90 * 86400000, 'security.txt never lapses');
    assert.match(securityBody, /^Canonical: .+\/\.well-known\/security\.txt$/m);
    assert.match(await (await request('/robots.txt')).text(), /^Disallow: \/api\/$/m);

    /* The maintainers' commentary stays in the source: the page, its script and its stylesheet are served without it. */
    const home = await request('/');
    assert.deepEqual([home.status, home.headers.get('location')], [302, '/account']);
    const page = await (await request('/account')).text();
    assert(!page.includes('<!--'), 'the page is served without comments');
    /* Built, so named by content: the page links its entry and stylesheet by those names. */
    const entryPath = (/<script type="module" crossorigin src="(\/build\/[^"]+\.js)"><\/script>/.exec(page) || [])[1];
    const sheetPath = (/<link rel="stylesheet" crossorigin href="(\/build\/[^"]+\.css)">/.exec(page) || [])[1];
    assert(entryPath && sheetPath, 'the page must link its built entry and stylesheet');
    const script = await request(entryPath);
    assert.equal(script.status, 200);
    assert.match(script.headers.get('content-type'), /^application\/javascript/);
    assert.equal(script.headers.get('cache-control'), 'public, max-age=31536000, immutable', 'a file named by its content never changes under that name');
    /* A bundled library's licence notice is the one comment that ships. */
    const acorn = require(require.resolve('acorn', { paths: [path.dirname(require.resolve('eslint'))] }));
    const scriptComments = [];
    acorn.parse(await script.text(), { ecmaVersion: 'latest', sourceType: 'module', onComment: scriptComments });
    assert.deepEqual(scriptComments.filter(comment => !/^!|@license|@preserve/.test(comment.value.trim())), [], 'no comment in the served script');
    const etag = script.headers.get('etag');
    assert(etag, 'the served script has a validator');
    /*
     * As a browser revalidates. fetch() adds Cache-Control: no-cache to a request that carries a validator unless one is
     * given, and no-cache rightly forbids answering from the validator alone. A proxy that compresses weakens the tag;
     * If-None-Match compares weakly either way.
     */
    const strong = etag.replace(/^W\//, '');
    for (const validator of [etag, `W/${strong}`, strong]) {
      assert.equal((await request(entryPath, { headers: { 'If-None-Match': validator, 'Cache-Control': 'max-age=0' } })).status, 304);
    }
    assert(!(await (await request(sheetPath)).text()).includes('/*'), 'the stylesheet is served without comments');
    const boot = await request('/theme-boot.js');
    assert.equal(boot.headers.get('cache-control'), 'no-cache', 'a file whose name does not change is revalidated');
    assert(!/\/\*|^\s*\/\//m.test(await boot.text()), 'the classic script is served without comments');
    /* The typefaces are the build's own: no origin but this one is asked for them. */
    const face = fs.readdirSync(path.join(root, 'dist', 'web', 'build')).find(file => /^geist-latin-wght-normal-.+\.woff2$/.test(file));
    assert(face, 'the build carries the interface\'s body face');
    const servedFont = await request(`/build/${face}`);
    assert.deepEqual([servedFont.status, servedFont.headers.get('content-type')], [200, 'font/woff2']);

    /* A file that is not there is not there: no page at 200, and no way in, for a dotfile or a file name. */
    for (const missing of ['/.env', '/.git/HEAD', '/.git/config', '/package.json', '/server.js', '/apps/api/src/main.ts', '/backup.zip', '/build/app-gone.js', '/vendor/fonts/public-sans-variable-latin.woff2']) {
      const response = await request(missing);
      assert.equal(response.status, 404, `${missing} must be a 404`);
      assert(!/html/i.test(response.headers.get('content-type') || ''), `${missing} must not answer with a page`);
    }

    const ready = await (await request('/readyz')).json();
    assert.deepEqual([ready.ok, ready.database], [true, 'connected']);
    const version = await request('/api/version');
    assert.equal(version.status, 200);
    const served = await version.json();
    assert.deepEqual(served, {
      product: 'Nebulavisory', releaseTreeSha256: computeReleaseFingerprint(root), servedAssetsSha256: servedAssetsDigest(path.join(root, 'dist', 'web')), ...serverIdentity(root)
    });
    /* The log says the same, once and before any request's line: read later, it has no route to ask. */
    const lines = logs.split('\n').filter(line => line.startsWith('{')).map(line => JSON.parse(line));
    const named = lines.filter(line => line.event === 'release');
    assert.equal(named.length, 1, 'the log names the release once');
    assert.deepEqual([named[0].image, named[0].releaseTreeSha256, named[0].servedAssetsSha256, named[0].serverRuntime, named[0].node],
      ['smoke-image', served.releaseTreeSha256, served.servedAssetsSha256, served.serverRuntime, process.version]);
    const first = lines.findIndex(line => typeof line.p === 'string');
    assert(first === -1 || first > lines.indexOf(named[0]), 'and before the first request it answers');
    /* The role the server runs as holds what it needs and no more, and is refused otherwise. */
    assert.deepEqual(lines.filter(line => line.event === 'database-role-privileges').map(line => [line.ok, line.enforced, line.excess, line.missing]), [[true, true, [], []]]);

    /*
     * The rule, rather than one route's shape: nothing a caller can reach without a session names the release. Any one of
     * these carrying the version puts it back within reach of a single curl, so the guard sweeps all of them.
     *
     * Decoded, not only matched. A plain search for the version string missed the way it once escaped: an asset stamp
     * rendered each byte of "5.3.0-alpha.17.0" as three decimal digits, so the build travelled on every asset URL as
     * 053046051046048... and no assertion looking for the literal saw it. Any run of three-digit groups long enough to be a
     * stamp is read back as bytes here, which is exactly what an attacker would do.
     */
    const decodedLeak = body => (body.match(/\d{18,}/g) || []).some(run => {
      const groups = run.slice(0, run.length - (run.length % 3)).match(/.{3}/g) || [];
      return !groups.some(group => Number(group) > 255) && Buffer.from(groups.map(Number)).toString('latin1').includes(APP_VERSION);
    });
    const leaking = [];
    for (const pathname of ['/', '/account', '/readyz', '/api/version', '/api/account/keys', '/sw.js', entryPath]) {
      const body = await (await request(pathname)).text();
      if (body.includes(APP_VERSION) || decodedLeak(body)) leaking.push(pathname);
    }
    assert.deepEqual(leaking, [], `these routes name the release to callers with no session: ${leaking.join(', ')}`);

    /* A write must come from this page: the app header first, then where the browser says it came from. */
    const write = headers => request('/api/account/session', { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ token: 'not-used' }) });
    for (const [headers, code] of [[{}, 'APP_HEADER_REQUIRED'], [{ 'x-nv': '1', 'sec-fetch-site': 'cross-site' }, 'CROSS_SITE_REQUEST'], [{ 'x-nv': '1', origin: 'https://attacker.example' }, 'CROSS_SITE_REQUEST']]) {
      const refused = await write(headers);
      assert.deepEqual([refused.status, (await refused.json()).code], [403, code]);
    }
    assert.equal((await request('/api/account')).status, 401);
    /* None of the earlier product came back with its settings; a cookie of its workspace is told to go, Secure here. */
    const retired = await request('/api/workspace/session', { headers: { cookie: 'nv_workspace_session=obsolete; nv_session=obsolete' } });
    assert.equal(retired.status, 410);
    const expired = retired.headers.getSetCookie();
    assert.equal(expired.length, 2);
    assert(expired.every(value => /^nv_(?:workspace_)?session=;.*Expires=Thu, 01 Jan 1970.*Secure/.test(value)), expired.join('\n'));

    /* A second server finds the port taken. It ends and says why, and never says that it listens. */
    const second = spawnSync(process.execPath, [serverEntry()], { cwd: root, env, encoding: 'utf8', timeout: 20000 });
    assert.deepEqual([second.status, /EADDRINUSE/.test(second.stderr), second.stdout.includes('orbiting on')], [1, true, false], `${second.stdout}${second.stderr}`);

    console.log('server smoke tests passed');
    process.exitCode = 0;
  } finally {
    if (child && child.exitCode === null) { child.kill('SIGTERM'); await new Promise(resolve => child.once('exit', resolve)); }
    await onClient(ADMIN, async admin => {
      await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
      for (const role of [RUNTIME, OWNER]) await admin.query(`DROP ROLE IF EXISTS ${role}`);
    });
  }
})().catch(error => { console.error(error.stack || error); process.exitCode = 1; });

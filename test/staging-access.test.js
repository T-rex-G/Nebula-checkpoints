'use strict';

/*
 * The staging access boundary's configuration and step, in process
 * (ADR-103). What the running server does on every route is held by
 * test/staging-access-server.test.js; here, the parts a clock and a fake
 * request reach more exactly:
 *   - the configuration is read strictly: required where accounts run
 *     hosted, refused when malformed, repeated, too many or too long-lived,
 *     and an expired entry kept but admitting nothing;
 *   - a credential matches only its own entry, by digest, and only while
 *     the entry lives;
 *   - the cookie is HTTP-only, Lax, the whole site, __Host- and Secure where
 *     the session cookie is, never longer than eight hours or the
 *     credential, and ends when either does;
 *   - refusals are counted and logged once a minute by reason, with no
 *     credential, digest or cookie value in any line.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const express = require('express');
const {
  STAGING_SCOPE_CEILING_MS, describeStagingAccess, issueStagingCredential, loadStagingAccessConfig, matchStagingToken, stagingAccessRequired
} = require('../apps/api/src/platform/config/staging-access.ts');
const { stagingAccess } = require('../apps/api/src/http/pipeline/staging-access.ts');
const { KEY_PURPOSES, deriveKey } = require('../apps/api/src/platform/crypto/key-derivation.ts');

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-10T12:00:00Z');
const iso = ms => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
const config = (value, options = {}) => loadStagingAccessConfig({ NV_STAGING_ACCESS: value }, { required: false, now: NOW, ...options });

/* A failed check closes every server it opened, so the process ends with the failure instead of waiting on them. */
const openServers = new Set();
function closeAll() { for (const server of openServers) { server.closeAllConnections(); server.close(); } openServers.clear(); }

process.exitCode = 1;
(async () => {
  /* Required exactly where accounts run on a hosted deployment, by any of the three signs of one. */
  assert.equal(stagingAccessRequired({}, { hostingProfile: 'local', accountsEnabled: true }), false);
  assert.equal(stagingAccessRequired({}, { hostingProfile: 'hosted-alpha', accountsEnabled: true }), true);
  assert.equal(stagingAccessRequired({ NODE_ENV: 'production' }, { hostingProfile: 'local', accountsEnabled: true }), true);
  assert.equal(stagingAccessRequired({ RENDER: 'true' }, { hostingProfile: 'local', accountsEnabled: true }), true);
  assert.equal(stagingAccessRequired({ RENDER: 'true', NODE_ENV: 'production' }, { hostingProfile: 'hosted-alpha', accountsEnabled: false }), false,
    'without accounts the boundary is not this control\'s to require (production authentication is separate)');
  assert.throws(() => loadStagingAccessConfig({}, { required: true }), /NV_STAGING_ACCESS is required/);
  assert.throws(() => loadStagingAccessConfig({ NV_STAGING_ACCESS: '   ' }, { required: true }), /NV_STAGING_ACCESS is required/);
  assert.deepStrictEqual(loadStagingAccessConfig({}, { required: false }), { mode: 'off' });
  assert.deepStrictEqual(loadStagingAccessConfig({ NV_STAGING_ACCESS: 'closed' }, { required: true }), { mode: 'closed' });
  console.log('  ok  required where accounts run hosted; off only where not required and empty; closed admits no one');

  const full = issueStagingCredential({ keyId: 'k7a1', scope: 'full', expiresAt: NOW + 7 * DAY });
  const monitor = issueStagingCredential({ keyId: 'm2b4', scope: 'monitor', expiresAt: NOW + 30 * DAY });
  assert.match(full.token, /^nvst\.k7a1\.[A-Za-z0-9_-]{43}$/);
  assert.match(full.entry, /^k7a1\/full\/[0-9a-f]{64}\/2026-12-17T12:00:00Z$/);
  assert(!full.entry.includes(full.token.split('.')[2]), 'the entry holds no part of the credential');
  const both = config(`${full.entry},${monitor.entry}`);
  assert.equal(both.mode, 'on');
  assert.equal(both.credentials.length, 2);

  const refusals = [
    ['nonsense', /entry 1 must be key id\/scope\/sha-256 digest\/expiry/],
    [full.entry.replace('k7a1', 'K7A1'), /key id/],
    [full.entry.replace('k7a1', 'k7'), /key id/],
    [full.entry.replace('/full/', '/admin/'), /scope/],
    [full.entry.replace(/\/[0-9a-f]{64}\//, '/abc/'), /digest/],
    [full.entry.replace(/\/[0-9a-f]{64}\//, m => m.toUpperCase()), /digest/],
    [full.entry.replace('2026-12-17T12:00:00Z', '2026-12-17'), /expiry/],
    [full.entry.replace('2026-12-17T12:00:00Z', '2026-12-17T12:00:00+01:00'), /expiry/],
    [full.entry.replace('2026-12-17T12:00:00Z', '2026-02-30T12:00:00Z'), /expiry|real instant|days ahead/],
    [full.entry.replace('2026-12-17T12:00:00Z', iso(NOW + STAGING_SCOPE_CEILING_MS.full + 1000)), /more than 14 days ahead/],
    [monitor.entry.replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z/, iso(NOW + STAGING_SCOPE_CEILING_MS.monitor + 1000)), /more than 35 days ahead/],
    [`${full.entry},${full.entry}`, /repeats a key id/],
    [`${full.entry},${full.entry.replace('k7a1', 'k7a2')}`, /repeats a digest/],
    [[1, 2, 3, 4, 5].map(n => issueStagingCredential({ keyId: `key${n}`, scope: 'full', expiresAt: NOW + DAY }).entry).join(','), /at most 4 entries/],
    [`${full.entry},`, /entry 2/],
    ['off', /entry 1/],
    ['open', /entry 1/]
  ];
  for (const [value, pattern] of refusals) assert.throws(() => config(value), pattern, `refused: ${value.slice(0, 40)}`);
  console.log(`  ok  ${refusals.length} malformed, repeated, excessive or too long-lived configurations refuse startup`);

  /* An expired entry is kept, admits nothing, and is reported as expired. */
  const expiredEntry = issueStagingCredential({ keyId: 'old1', scope: 'full', expiresAt: NOW - HOUR });
  const withExpired = config(`${full.entry},${expiredEntry.entry}`);
  const described = describeStagingAccess(withExpired, NOW);
  assert.deepStrictEqual(described.credentials.map(each => [each.keyId, each.scope, each.expired]), [['k7a1', 'full', false], ['old1', 'full', true]]);
  assert(!JSON.stringify(described).match(/[0-9a-f]{64}/), 'the description never holds a digest');

  /* Matching: only the right value, of the right shape, for its own key id. */
  assert.equal(matchStagingToken(both, full.token).keyId, 'k7a1');
  assert.equal(matchStagingToken(both, monitor.token).scope, 'monitor');
  for (const wrong of [
    undefined, '', full.token.toUpperCase(), `${full.token} `, `${full.token},${full.token}`, ['x'], 42,
    full.token.replace(/.$/, c => (c === 'A' ? 'B' : 'A')), full.token.replace('k7a1', 'm2b4'), full.token.replace('nvst.', 'nvsx.'),
    issueStagingCredential({ keyId: 'k7a1', scope: 'full', expiresAt: NOW + DAY }).token, `${full.token}${'x'.repeat(80)}`
  ]) assert.equal(matchStagingToken(both, wrong), null, `no match: ${String(wrong).slice(0, 24)}`);
  assert.equal(matchStagingToken({ mode: 'closed' }, full.token), null);
  assert.equal(matchStagingToken({ mode: 'off' }, full.token), null);
  console.log('  ok  a credential matches only its own entry by digest; another value of its key id, shape or case does not');

  /* The step, with a clock. */
  let now = NOW;
  const lines = [];
  const cookieKey = deriveKey('a-session-secret-long-enough-for-derivation', KEY_PURPOSES.STAGING_ACCESS_COOKIE);
  async function serve(stepConfig, secureCookies, key = cookieKey, signedDeliveries = undefined) {
    const app = express();
    app.use(stagingAccess({ config: stepConfig, cookieKey: key, secureCookies, now: () => now, log: line => lines.push(line), signedDeliveries }));
    app.all('*', (req, res) => res.json({ reached: true, sawHeader: req.get('x-nv-staging-token') !== undefined }));
    const server = http.createServer(app);
    openServers.add(server);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const ask = async (route, { method = 'GET', headers = {}, body } = {}) => {
      const response = await fetch(`http://127.0.0.1:${server.address().port}${route}`, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(10000) });
      const text = await response.text();
      let parsed = text;
      try { parsed = JSON.parse(text); } catch {}
      return { status: response.status, body: parsed, setCookie: response.headers.get('set-cookie') || '', headers: response.headers };
    };
    return { ask, close: () => new Promise(resolve => server.close(resolve)) };
  }
  const form = token => ({ method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `token=${encodeURIComponent(token)}` });

  const secure = await serve(both, true);
  const unlocked = await secure.ask('/__staging/unlock', form(full.token));
  assert.equal(unlocked.status, 303);
  assert.equal(unlocked.headers.get('location'), '/');
  const cookie = /^__Host-nv_staging=(v1\.k7a1\.(\d{10})\.[A-Za-z0-9_-]{43}); HttpOnly; SameSite=Lax; Path=\/; Max-Age=(\d+); Secure$/.exec(unlocked.setCookie);
  assert(cookie, `the cookie is __Host-, HTTP-only, Lax, site-wide and Secure: ${unlocked.setCookie.replace(/=v1\.[^;]+/, '=…')}`);
  assert.equal(Number(cookie[3]), 8 * 60 * 60, 'eight hours at most');
  assert.equal(Number(cookie[2]) * 1000, NOW + 8 * HOUR);
  const jar = `__Host-nv_staging=${cookie[1]}`;
  assert.deepStrictEqual((await secure.ask('/anything', { headers: { cookie: jar } })).body, { reached: true, sawHeader: false });
  assert.equal((await secure.ask('/anything', { headers: { cookie: `nv_staging=${cookie[1]}` } })).status, 401, 'the local name is not read where cookies are Secure');
  const header = await secure.ask('/anything', { headers: { 'x-nv-staging-token': full.token } });
  assert.deepStrictEqual(header.body, { reached: true, sawHeader: false }, 'the header is removed before anything after the boundary runs');
  now = NOW + 8 * HOUR;
  assert.equal((await secure.ask('/anything', { headers: { cookie: jar } })).status, 401, 'the cookie ends at its own expiry');
  assert.equal((await secure.ask('/anything', { headers: { 'x-nv-staging-token': full.token } })).status, 200, 'the credential outlives the cookie');
  console.log('  ok  unlock sets a __Host-, HTTP-only, Lax, Secure cookie of eight hours; the header never reaches the routes');

  /* Near the credential's own expiry the cookie is shorter, and both end with it. */
  now = NOW + 7 * DAY - HOUR;
  const late = await secure.ask('/__staging/unlock', form(full.token));
  const lateCookie = /^__Host-nv_staging=([^;]+);.*Max-Age=(\d+)/.exec(late.setCookie);
  assert.equal(Number(lateCookie[2]), 60 * 60, 'never longer than the credential');
  now = NOW + 7 * DAY;
  assert.equal((await secure.ask('/anything', { headers: { cookie: `__Host-nv_staging=${lateCookie[1]}` } })).status, 401);
  assert.equal((await secure.ask('/anything', { headers: { 'x-nv-staging-token': full.token } })).status, 401, 'an expired credential admits nothing');
  assert.equal((await secure.ask('/__staging/unlock', form(full.token))).status, 401);
  now = NOW;

  /* Forged cookies: another key id, a later expiry, a cookie for the monitor credential, another key's MAC. */
  const [, keyId, expiry, mac] = /^v1\.([a-z0-9]+)\.(\d+)\.(.+)$/.exec(cookie[1]);
  for (const forged of [
    `v1.m2b4.${expiry}.${mac}`, `v1.${keyId}.${Number(expiry) + 3600}.${mac}`, `v1.${keyId}.${expiry}.${mac.replace(/^./, c => (c === 'A' ? 'B' : 'A'))}`,
    `v2.${keyId}.${expiry}.${mac}`, `v1.${keyId}.${expiry}.${mac}x`, `v1.${keyId}.${expiry}`, '', full.token
  ]) assert.equal((await secure.ask('/anything', { headers: { cookie: `__Host-nv_staging=${forged}` } })).status, 401, `forged: ${forged.slice(0, 30)}`);
  /* A cookie signed under another server secret, or for an entry since removed, is refused. */
  const otherSecret = await serve(both, true, deriveKey('another-session-secret-long-enough-for-it', KEY_PURPOSES.STAGING_ACCESS_COOKIE));
  assert.equal((await otherSecret.ask('/anything', { headers: { cookie: jar } })).status, 401);
  await otherSecret.close();
  const removed = await serve(config(monitor.entry), true);
  assert.equal((await removed.ask('/anything', { headers: { cookie: jar } })).status, 401);
  assert.equal((await removed.ask('/anything', { headers: { 'x-nv-staging-token': full.token } })).status, 401);
  await removed.close();
  /* An entry shortened to end before a cookie it unlocked ends that cookie at once, while the credential itself still admits. */
  const shortened = await serve(config(`${full.entry.replace(/\/[^/]+$/, `/${iso(NOW + 4 * HOUR)}`)},${monitor.entry}`), true);
  assert.equal((await shortened.ask('/anything', { headers: { cookie: jar } })).status, 401, 'a cookie never outlives its credential');
  assert.equal((await shortened.ask('/anything', { headers: { 'x-nv-staging-token': full.token } })).status, 200);
  await shortened.close();
  /* A credential re-issued under the same key id ends the cookies the old one unlocked: the MAC covers the digest. */
  const reissued = issueStagingCredential({ keyId: 'k7a1', scope: 'full', expiresAt: NOW + 7 * DAY });
  const rotated = await serve(config(`${reissued.entry},${monitor.entry}`), true);
  assert.equal((await rotated.ask('/anything', { headers: { cookie: jar } })).status, 401);
  await rotated.close();
  /* A cookie the server's own key signed for a monitor credential still admits nothing: only full credentials unlock. */
  const monitorCredential = both.credentials.find(each => each.scope === 'monitor');
  const monitorExpiry = Math.floor((NOW + HOUR) / 1000);
  const monitorMac = require('node:crypto').createHmac('sha256', cookieKey)
    .update(`v1|m2b4|${monitorExpiry}|${monitorCredential.digest.toString('hex')}`).digest('base64url');
  const scopedServer = await serve(both, true);
  assert.equal((await scopedServer.ask('/anything', { headers: { cookie: `__Host-nv_staging=v1.m2b4.${monitorExpiry}.${monitorMac}` } })).status, 401);
  await scopedServer.close();
  console.log('  ok  a cookie with another key id, expiry, MAC or server secret, or for a removed, re-issued or monitor entry, is refused');

  /* The monitor credential reads the trust set and nothing else, and cannot unlock. */
  assert.equal((await secure.ask('/api/account/keys', { headers: { 'x-nv-staging-token': monitor.token } })).status, 200);
  assert.equal((await secure.ask('/api/account/keys', { method: 'HEAD', headers: { 'x-nv-staging-token': monitor.token } })).status, 200);
  for (const [method, route] of [['POST', '/api/account/keys'], ['GET', '/api/account/keys/'], ['GET', '/API/ACCOUNT/KEYS'], ['GET', '/api/account'], ['GET', '/'], ['GET', '/readyz']]) {
    const answer = await secure.ask(route, { method, headers: { 'x-nv-staging-token': monitor.token } });
    assert.equal(answer.status, 403, `${method} ${route} with the monitor credential`);
    assert.equal(answer.body.code, 'STAGING_ACCESS_SCOPE');
  }
  const monitorUnlock = await secure.ask('/__staging/unlock', form(monitor.token));
  assert.equal(monitorUnlock.status, 403);
  assert.equal(monitorUnlock.setCookie, '', 'a monitor credential never becomes a cookie');
  console.log('  ok  the monitor credential reaches GET/HEAD /api/account/keys only, and cannot unlock');

  /* Unlock's own refusals: another origin, a body too large, a JSON body, a query string, no credential. */
  const fromElsewhere = await secure.ask('/__staging/unlock', { ...form(full.token), headers: { ...form(full.token).headers, origin: 'https://attacker.example' } });
  assert.equal(fromElsewhere.status, 403);
  assert.equal(fromElsewhere.body.code, 'STAGING_ACCESS_ORIGIN');
  assert.equal(fromElsewhere.setCookie, '');
  /* A browser's own word decides: Sec-Fetch-Site, sent whatever the referrer policy; under no-referrer its Origin is "null". */
  const formHeaders = form(full.token).headers;
  for (const [headers, status] of [
    [{ 'sec-fetch-site': 'same-origin', origin: 'null' }, 303], [{ 'sec-fetch-site': 'cross-site', origin: 'null' }, 403],
    [{ 'sec-fetch-site': 'same-site' }, 403], [{ 'sec-fetch-site': 'none' }, 403], [{ origin: 'null' }, 403]
  ]) {
    const answer = await secure.ask('/__staging/unlock', { ...form(full.token), headers: { ...formHeaders, ...headers } });
    assert.equal(answer.status, status, `unlock with ${JSON.stringify(headers)}`);
    assert.equal(Boolean(answer.setCookie), status === 303);
  }
  assert.equal((await secure.ask('/__staging/unlock', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `token=${full.token}&pad=${'x'.repeat(600)}` })).status, 401);
  assert.equal((await secure.ask('/__staging/unlock', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: full.token }) })).status, 401);
  assert.equal((await secure.ask(`/__staging/unlock?token=${full.token}`, { method: 'POST' })).status, 401);
  assert.equal((await secure.ask(`/anything?x-nv-staging-token=${full.token}&token=${full.token}`)).status, 401, 'a credential in a URL is never read');
  assert.equal((await secure.ask('/anything', { headers: { authorization: `Bearer ${full.token}` } })).status, 401);
  assert.equal((await secure.ask('/__staging/unlock', { method: 'PUT' })).status, 405);
  assert.equal((await secure.ask('/__staging/lock')).status, 405);
  const locked = await secure.ask('/__staging/lock', { method: 'POST', headers: { cookie: jar } });
  assert.equal(locked.status, 303);
  assert.match(locked.setCookie, /^__Host-nv_staging=; HttpOnly; SameSite=Lax; Path=\/; Max-Age=0; Secure$/);
  console.log('  ok  unlock refuses another origin, an oversized, JSON or URL-borne credential; lock clears the cookie');

  /* Liveness alone is open; the refusal says nothing about which keys exist. */
  assert.equal((await secure.ask('/healthz')).status, 200);
  assert.equal((await secure.ask('/healthz', { method: 'HEAD' })).status, 200);
  for (const [method, route] of [['POST', '/healthz'], ['GET', '/healthz/'], ['GET', '/HEALTHZ'], ['GET', '/readyz'], ['GET', '//healthz'], ['GET', '/healthz%2F']]) {
    assert.equal((await secure.ask(route, { method })).status, 401, `${method} ${route} is not liveness`);
  }
  const unknown = await secure.ask('/x', { headers: { 'x-nv-staging-token': 'nvst.zzzz.' + 'A'.repeat(43) } });
  const missing = await secure.ask('/x');
  assert.deepStrictEqual([unknown.status, unknown.body], [missing.status, missing.body], 'an unknown key id is refused exactly like no credential');
  assert.equal(missing.headers.get('www-authenticate'), null);
  assert.equal(missing.headers.get('cache-control'), 'no-store');
  const pageRefusal = await secure.ask('/', { headers: { accept: 'text/html' } });
  assert.equal(pageRefusal.status, 401);
  assert.match(pageRefusal.body, /Restricted deployment/);
  await secure.close();
  console.log('  ok  only GET/HEAD /healthz is open; every refusal is the same 401 with no challenge and no-store');

  /* A signed delivery path the deployment names: its POST alone passes, and the route checks the signature. */
  const unnamed = await serve(both, true);
  assert.equal((await unnamed.ask('/integrations/github/webhook', { method: 'POST' })).status, 401, 'not named, not open');
  await unnamed.close();
  const deliveries = await serve(both, true, cookieKey, ['/integrations/github/webhook']);
  assert.deepStrictEqual((await deliveries.ask('/integrations/github/webhook', { method: 'POST', headers: { 'x-nv-staging-token': 'anything' } })).body,
    { reached: true, sawHeader: false }, 'a delivery passes, and no staging header goes on with it');
  for (const [method, route] of [['GET', '/integrations/github/webhook'], ['PUT', '/integrations/github/webhook'], ['POST', '/integrations/github/webhook/'],
    ['POST', '/integrations/github/webhook/x'], ['POST', '/integrations/github'], ['POST', '/hooks/github'], ['POST', '/api/assets/v1/webhooks/github']]) {
    assert.equal((await deliveries.ask(route, { method })).status, 401, `${method} ${route} is not the named delivery`);
  }
  assert.equal((await deliveries.ask('/healthz')).status, 200);
  await deliveries.close();
  console.log('  ok  a named signed-delivery path admits its POST alone, exactly; nothing else opens with it');

  /* Locally the cookie has its plain name and no Secure attribute; closed admits nothing. */
  const local = await serve(both, false);
  assert.match((await local.ask('/__staging/unlock', form(full.token))).setCookie, /^nv_staging=v1\.k7a1\.\d{10}\.[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Lax; Path=\/; Max-Age=28800$/);
  await local.close();
  const closed = await serve({ mode: 'closed' }, true);
  assert.equal((await closed.ask('/anything', { headers: { 'x-nv-staging-token': full.token } })).status, 401);
  assert.equal((await closed.ask('/__staging/unlock', form(full.token))).status, 401);
  assert.equal((await closed.ask('/healthz')).status, 200);
  await closed.close();
  const off = await serve({ mode: 'off' }, true);
  assert.deepStrictEqual((await off.ask('/anything')).body, { reached: true, sawHeader: false });
  await off.close();
  console.log('  ok  locally the cookie is nv_staging without Secure; closed admits only liveness; off is open');

  /* The log: refusals counted by reason once a minute, unlocks by key id, and never a secret. */
  const all = lines.join('\n');
  assert.match(all, /"event":"staging-access-unlocked","keyId":"k7a1"/);
  assert.match(all, /"event":"staging-access-refusals","windowSeconds":60/);
  for (const secret of [full.token, monitor.token, full.token.split('.')[2], monitor.token.split('.')[2], mac, full.entry.split('/')[2], monitor.entry.split('/')[2]]) {
    assert(!all.includes(secret), 'no credential, digest or cookie MAC is logged');
  }
  console.log(`  ok  ${lines.length} log lines name key ids and counts, never a credential, digest or cookie`);

  /* The issuing script: the credential goes to a new 0600 file only; the entry, and nothing else, to the output. */
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-staging-'));
  try {
    const script = path.join(__dirname, '..', 'scripts', 'staging-access.js');
    const run = args => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' });
    const file = path.join(directory, 'k9x1.credential');
    const issued = run(['issue', '--key-id', 'k9x1', '--scope', 'full', '--days', '7', '--out', file]);
    assert.equal(issued.status, 0, issued.stderr);
    const token = fs.readFileSync(file, 'utf8').trim();
    assert.match(token, /^nvst\.k9x1\.[A-Za-z0-9_-]{43}$/);
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600, 'only the operator can read it');
    const entry = issued.stdout.trim();
    assert.match(entry, /^k9x1\/full\/[0-9a-f]{64}\/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    assert(!issued.stdout.includes(token.split('.')[2]) && !issued.stderr.includes(token.split('.')[2]), 'the credential is never printed');
    const loaded = loadStagingAccessConfig({ NV_STAGING_ACCESS: entry }, { required: true });
    assert.equal(matchStagingToken(loaded, token).keyId, 'k9x1', 'the printed entry admits the written credential');
    const again = run(['issue', '--key-id', 'k9x1', '--scope', 'full', '--days', '7', '--out', file]);
    assert.equal(again.status, 2);
    assert.match(again.stderr, /already exists; nothing was written/);
    assert.equal(fs.readFileSync(file, 'utf8').trim(), token, 'an existing credential is never overwritten');
    for (const [args, pattern] of [
      [['issue', '--key-id', 'k9x2', '--scope', 'full', '--days', '15', '--out', path.join(directory, 'a')], /from 1 to 14/],
      [['issue', '--key-id', 'k9x2', '--scope', 'monitor', '--days', '36', '--out', path.join(directory, 'b')], /from 1 to 35/],
      [['issue', '--key-id', 'K9', '--scope', 'full', '--days', '1', '--out', path.join(directory, 'c')], /key id/],
      [['issue', '--key-id', 'k9x2', '--scope', 'admin', '--days', '1', '--out', path.join(directory, 'd')], /scope/],
      [['issue', '--key-id', 'k9x2', '--scope', 'full', '--days', '1'], /--out/],
      [['print'], /usage/]
    ]) {
      const refused = run(args);
      assert.equal(refused.status, 2, args.join(' '));
      assert.match(refused.stderr, pattern);
    }
    assert.deepStrictEqual(fs.readdirSync(directory), ['k9x1.credential'], 'a refused issue writes nothing');
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
  console.log('  ok  the issuing script writes the credential to a new 0600 file only, prints only the entry, and refuses out-of-bounds requests');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exitCode = 1; closeAll(); });

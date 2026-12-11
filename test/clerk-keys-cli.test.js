'use strict';

/*
 * The operator's key-set tool (ADR-102): what it prints, and the trust drift it catches before sign-ins fail
 * or a retired key goes on being trusted. Keys are compared by their RFC 7638
 * thumbprints, not their names. Nothing is fetched from the network.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { main, thumbprint, EXIT } = require('../scripts/clerk-keys.js');
const { createClerkTokenVerifier } = require('../apps/api/src/modules/identity-access/domain/clerk-session-token.ts');

const ISSUER = 'https://fixture-instance-12.clerk.accounts.dev';
const pairOf = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwkOf = (pair, kid) => ({ ...pair.publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' });
const pairs = { current: pairOf(), next: pairOf(), impostor: pairOf() };
const [current, next] = [jwkOf(pairs.current, 'ins_current'), jwkOf(pairs.next, 'ins_next')];
const impostor = jwkOf(pairs.impostor, 'ins_current');
const serving = keys => async (url, options) => {
  assert.equal(url, `${ISSUER}/.well-known/jwks.json`);
  assert.equal(options.redirect, 'error', 'a redirect is not followed to another host');
  return { ok: true, status: 200, text: async () => JSON.stringify({ keys }) };
};
const env = (keys, extra = {}) => ({ NV_CLERK_ISSUER: ISSUER, NV_CLERK_JWKS: JSON.stringify({ keys }), ...extra });
const DAY = 24 * 60 * 60 * 1000;
const NOW = Date.parse('2026-12-09T12:00:00Z');
const clock = { now: () => NOW };

process.exitCode = 1;
(async () => {
  /* RFC 7638: the thumbprint is of the canonical members only, so another spelling of the same key is the same key. */
  const canonical = crypto.createHash('sha256').update(JSON.stringify({ e: current.e, kty: 'RSA', n: current.n })).digest('base64url');
  assert.equal(thumbprint(current), canonical);
  assert.equal(thumbprint({ n: current.n, kty: 'RSA', e: current.e, kid: 'renamed', alg: 'RS256', use: 'sig' }), canonical, 'order, name and metadata do not change it');
  const paddedN = Buffer.concat([Buffer.from([0]), Buffer.from(current.n, 'base64url')]).toString('base64url');
  assert.equal(thumbprint({ ...current, n: paddedN }), canonical, 'nor does a leading zero byte in the modulus');
  assert.notEqual(thumbprint(impostor), canonical);

  const printed = await main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: serving([current]) });
  assert.deepEqual([printed.ok, printed.issuer, printed.kids], [true, ISSUER, ['ins_current']]);
  assert.deepEqual(printed.thumbprints, { ins_current: canonical });
  assert.deepEqual(JSON.parse(printed.value), { keys: [current] });

  /* Current: what is served is what is configured, key for key. */
  const healthy = await main(['check'], env([current]), { fetch: serving([current]), ...clock });
  assert.deepEqual([healthy.ok, healthy.status, healthy.exit], [true, 'current', EXIT.ok]);
  assert.deepEqual(healthy.served, [{ kid: 'ins_current', thumbprint: canonical }]);
  assert.deepEqual([healthy.missing, healthy.retired, healthy.mismatched], [[], [], []]);
  assert(!JSON.stringify(healthy).includes(current.n), 'the report names keys by kid and thumbprint, never their material');
  const respelled = { use: 'sig', n: paddedN, kid: 'ins_current', e: current.e, alg: 'RS256', kty: 'RSA' };
  const same = await main(['check'], env([next, respelled]), { fetch: serving([current, next]), ...clock });
  assert.deepEqual([same.ok, same.status], [true, 'current'], 'another order or spelling of the same keys is no alarm');

  /* Missing: the provider signs with a key the configuration does not hold, and every sign-in would be refused. */
  const rotated = await main(['check'], env([current]), { fetch: serving([current, next]), ...clock });
  assert.deepEqual([rotated.ok, rotated.status, rotated.exit, rotated.missing], [false, 'missing', EXIT.unhealthy, ['ins_next']]);

  /* The same kid with other key material is a mismatch, not a match. */
  const swapped = await main(['check'], env([current]), { fetch: serving([impostor]), ...clock });
  assert.deepEqual([swapped.ok, swapped.status, swapped.exit, swapped.mismatched], [false, 'mismatch', EXIT.unhealthy, ['ins_current']]);

  /* A configured key the provider no longer serves is unhealthy unless the owner approved an overlap, and only until it ends. */
  const retired = await main(['check'], env([current, next]), { fetch: serving([next]), ...clock });
  assert.deepEqual([retired.ok, retired.status, retired.exit, retired.retired], [false, 'retired', EXIT.unhealthy, ['ins_current']]);
  const until = new Date(NOW + 3 * DAY).toISOString();
  const overlap = await main(['check', '--overlap-until', until], env([current, next]), { fetch: serving([next]), ...clock });
  assert.deepEqual([overlap.ok, overlap.status, overlap.exit, overlap.overlapUntil], [true, 'overlap', EXIT.ok, until]);
  const lapsed = await main(['check', '--overlap-until', until], env([current, next]), { fetch: serving([next]), now: () => NOW + 4 * DAY });
  assert.deepEqual([lapsed.ok, lapsed.status, lapsed.exit], [false, 'overlap-expired', EXIT.unhealthy]);
  await assert.rejects(main(['check', '--overlap-until', new Date(NOW + 31 * DAY).toISOString()], env([current, next]), { fetch: serving([next]), ...clock }), /at most 30 days/);
  await assert.rejects(main(['check', '--overlap-until', 'next week'], env([current, next]), { fetch: serving([next]), ...clock }), /ISO 8601/);
  /* An approved overlap excuses a retired key and nothing else. */
  const both = await main(['check', '--overlap-until', until], env([current, next]), { fetch: serving([impostor, next]), ...clock });
  assert.deepEqual([both.ok, both.status], [false, 'mismatch']);

  /* Unreachable or malformed: the state is unknown, which is not healthy, and is told apart from unhealthy. */
  const down = await main(['check'], env([current]), { fetch: async () => ({ ok: false, status: 503, text: async () => '' }), ...clock });
  assert.deepEqual([down.ok, down.status, down.exit], [false, 'unreachable', EXIT.unknown]);
  assert.match(down.reason, /503/);
  const refused = await main(['check'], env([current]), { fetch: async () => { throw new TypeError('fetch failed'); }, ...clock });
  assert.deepEqual([refused.status, refused.exit], ['unreachable', EXIT.unknown]);
  const twice = await main(['check'], env([current]), { fetch: serving([current, current]), ...clock });
  assert.deepEqual([twice.status, twice.exit], ['invalid', EXIT.unknown]);
  assert.match(twice.reason, /twice/);
  const garbage = await main(['check'], env([current]), { fetch: async () => ({ ok: true, status: 200, text: async () => 'not json' }), ...clock });
  assert.deepEqual([garbage.status, garbage.exit], ['invalid', EXIT.unknown]);

  /* Emergency retirement is a configuration change: once a key is removed, a token it signed is refused at once. */
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const at = Math.floor(NOW / 1000);
  const head = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'ins_current' })}.${encode({ iss: ISSUER, azp: 'https://app.example', sub: 'user_fixtureAlpha', sid: 'sess_alpha1', iat: at - 1, nbf: at - 10, exp: at + 59, v: 2 })}`;
  const signed = `${head}.${crypto.sign('sha256', Buffer.from(head), pairs.current.privateKey).toString('base64url')}`;
  const options = { issuer: ISSUER, authorizedParties: ['https://app.example'], now: () => at };
  assert.equal(createClerkTokenVerifier({ ...options, keys: JSON.stringify({ keys: [current, next] }) }).verify(signed).subject, 'user_fixtureAlpha');
  assert.throws(() => createClerkTokenVerifier({ ...options, keys: JSON.stringify({ keys: [next] }) }).verify(signed), error => error.reason === 'unknown-key');

  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: 'https://clerk.nebula.example' }, { fetch: serving([current]) }), /development instance/);
  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: async () => ({ ok: false, status: 503, text: async () => '' }) }), /503/);
  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: serving([{ ...current, d: 'private' }]) }), /private key/);
  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: async () => ({ ok: true, status: 200, text: async () => 'x'.repeat(70 * 1024) }) }), /larger/);
  await assert.rejects(main(['rotate'], { NV_CLERK_ISSUER: ISSUER }), /print, check or monitor/);
  await assert.rejects(main(['check', '--overlap'], env([current]), { fetch: serving([current]), ...clock }), /Unknown argument/);

  /*
   * The daily monitor: the trust set the deployment says it runs with, against what the instance serves. Both sides
   * are read; the deployment's answer is checked for shape; the public line names no key, instance or host.
   */
  const TARGET = 'https://deployment.example';
  const trustOf = keys => keys.map(key => ({ kid: key.kid, thumbprint: thumbprint(key) }));
  const sides = (trusted, published, { deployment } = {}) => {
    const asked = [];
    const fetch = async (url, options) => {
      asked.push(url);
      assert.equal(options.redirect, 'error', 'neither side is followed to another host');
      if (url === `${TARGET}/api/account/keys`) {
        if (deployment) return deployment();
        return { ok: true, status: 200, text: async () => JSON.stringify({ issuer: ISSUER, keys: trusted }) };
      }
      return serving(published)(url, options);
    };
    return { fetch, asked, wait: async () => undefined, ...clock };
  };
  const watch = { NV_CLERK_ISSUER: ISSUER, NV_KEY_MONITOR_TARGET: TARGET };
  const secretsIn = line => [ISSUER, TARGET, 'deployment.example', 'fixture-instance-12', 'other-instance-3', 'ins_current', 'ins_next', canonical, thumbprint(next)].filter(each => line.includes(each));

  const steady = sides(trustOf([current]), [current]);
  const fine = await main(['monitor'], watch, steady);
  assert.deepEqual([fine.ok, fine.status, fine.exit], [true, 'current', EXIT.ok]);
  assert.deepEqual(steady.asked.sort(), [`${ISSUER}/.well-known/jwks.json`, `${TARGET}/api/account/keys`].sort(), 'both sides are read');
  assert.deepEqual(fine.deployed, [{ kid: 'ins_current', thumbprint: canonical }]);
  assert.equal((await main(['monitor'], { ...watch, NV_CLERK_JWKS: JSON.stringify({ keys: [next] }) }, sides(trustOf([current]), [current]))).status, 'current',
    'what is compared is what the deployment runs with, not a copy the operator holds');

  const cases = [
    ['missing', sides(trustOf([current]), [current, next]), EXIT.unhealthy, { missing: ['ins_next'] }],
    ['retired', sides(trustOf([current, next]), [next]), EXIT.unhealthy, { retired: ['ins_current'] }],
    ['mismatch', sides(trustOf([current]), [impostor]), EXIT.unhealthy, { mismatched: ['ins_current'] }],
    ['unreachable', { ...sides(trustOf([current]), [current]), fetch: async url => (url.startsWith(TARGET) ? { ok: true, status: 200, text: async () => JSON.stringify({ issuer: ISSUER, keys: trustOf([current]) }) } : { ok: false, status: 503, text: async () => '' }) }, EXIT.unknown, {}],
    ['invalid', sides(trustOf([current]), [current, current]), EXIT.unknown, {}],
    ['deployment-unreachable', sides(null, [current], { deployment: () => ({ ok: false, status: 503, text: async () => '' }) }), EXIT.unknown, {}],
    ['deployment-unreachable', sides(null, [current], { deployment: () => ({ ok: false, status: 404, text: async () => '' }) }), EXIT.unknown, {}],
    ['deployment-unreachable', sides(null, [current], { deployment: () => ({ ok: true, status: 200, text: async () => JSON.stringify({ issuer: ISSUER, keys: [{ kid: 'ins_current', thumbprint: 'short' }] }) }) }), EXIT.unknown, {}],
    ['deployment-unreachable', sides(null, [current], { deployment: () => ({ ok: true, status: 200, text: async () => JSON.stringify({ issuer: ISSUER, keys: [...trustOf([current]), ...trustOf([current])] }) }) }), EXIT.unknown, {}],
    /* A set that does not say which instance it is trusted for is not one the monitor can compare. */
    ['deployment-unreachable', sides(null, [current], { deployment: () => ({ ok: true, status: 200, text: async () => JSON.stringify({ keys: trustOf([current]) }) }) }), EXIT.unknown, {}],
    ['deployment-unreachable', sides(null, [current], { deployment: () => ({ ok: true, status: 200, text: async () => 'null' }) }), EXIT.unknown, {}],
    /* The deployment trusts another instance's keys (or the monitor names the wrong one): the very keys the instance serves are no comfort. */
    ['issuer-mismatch', sides(null, [current], { deployment: () => ({ ok: true, status: 200, text: async () => JSON.stringify({ issuer: 'https://other-instance-3.clerk.accounts.dev', keys: trustOf([current]) }) }) }), EXIT.unhealthy, {}],
    ['deployment-unreachable', sides(null, [current], { deployment: () => ({ ok: true, status: 200, text: async () => JSON.stringify({ issuer: ISSUER, keys: [{ ...trustOf([current])[0], n: current.n }] }) }) }), EXIT.ok, {}]
  ];
  for (const [status, dependencies, exit, detail] of cases) {
    const result = await main(['monitor'], watch, dependencies);
    if (exit === EXIT.ok) { assert.equal(result.status, 'current', 'a member it does not use is no reason to refuse the set'); continue; }
    assert.deepEqual([result.ok, result.status, result.exit], [false, status, exit], `${status}: ${JSON.stringify(result).slice(0, 160)}`);
    for (const [name, value] of Object.entries(detail)) assert.deepEqual(result[name], value);
    const line = (await main(['monitor', '--public'], watch, dependencies)).line;
    assert.match(line, new RegExp(`^identity keys: ${status}( |$)`));
    assert.deepEqual(secretsIn(line), [], `the public line names nothing: ${line}`);
  }
  /* A sleeping host gets one more try before the deployment counts as not answering. */
  let tries = 0;
  const waking = sides(null, [current], { deployment: () => (tries++ === 0 ? Promise.reject(new TypeError('fetch failed')) : { ok: true, status: 200, text: async () => JSON.stringify({ issuer: ISSUER, keys: trustOf([current]) }) }) });
  assert.deepEqual([(await main(['monitor'], watch, waking)).status, tries], ['current', 2]);
  /* An overlap the owner approved excuses a retired key in the monitor as in the check. */
  assert.equal((await main(['monitor', '--overlap-until', until], watch, sides(trustOf([current, next]), [next]))).status, 'overlap');
  /* Without its target or its issuer the monitor fails, so a missing secret is seen. */
  for (const partial of [{ NV_CLERK_ISSUER: ISSUER }, { NV_KEY_MONITOR_TARGET: TARGET }, { ...watch, NV_KEY_MONITOR_TARGET: 'http://deployment.example' },
    { ...watch, NV_KEY_MONITOR_TARGET: `${TARGET}/path` }, { ...watch, NV_KEY_MONITOR_TARGET: 'https://user:pass@deployment.example' }, { ...watch, NV_CLERK_ISSUER: 'https://clerk.nebula.example' }]) {
    const result = await main(['monitor', '--public'], partial, sides(trustOf([current]), [current]));
    assert.deepEqual([result.ok, result.status, result.exit, result.line], [false, 'unconfigured', EXIT.unknown, 'identity keys: unconfigured']);
  }
  assert.equal((await main(['monitor'], { ...watch, NV_KEY_MONITOR_TARGET: 'http://localhost:4317' }, { ...sides(trustOf([current]), [current]), fetch: async (url, options) => (url.startsWith('http://localhost') ? { ok: true, status: 200, text: async () => JSON.stringify({ issuer: ISSUER, keys: trustOf([current]) }) } : serving([current])(url, options)) })).status, 'current', 'a local rehearsal target is allowed over http');
  const healthyLine = (await main(['monitor', '--public'], watch, sides(trustOf([current]), [current]))).line;
  assert.equal(healthyLine, 'identity keys: current (deployed 1, served 1, missing 0, mismatched 0, retired 0)');
  await assert.rejects(main(['check', '--public'], env([current]), { fetch: serving([current]), ...clock }), /Unknown argument/, 'only the monitor prints for a public log');

  /*
   * Behind the staging access boundary (ADR-103): the monitor-scoped credential goes to the target only, in its own
   * header, never to the provider and never into a result; a refusal names what to do. A planned suspension is
   * bounded, still reads the provider, and alerts if the deployment answers meanwhile.
   */
  const CREDENTIAL = `nvst.mon1.${'A'.repeat(43)}`;
  const gated = { ...watch, NV_KEY_MONITOR_STAGING_CREDENTIAL: CREDENTIAL };
  const headersSeen = [];
  const recording = sides(trustOf([current]), [current]);
  const withHeaders = { ...recording, fetch: async (url, options) => { headersSeen.push([url, options.headers || {}]); return recording.fetch(url, options); } };
  const through = await main(['monitor'], gated, withHeaders);
  assert.equal(through.status, 'current');
  for (const [url, headers] of headersSeen) {
    assert.equal(headers['x-nv-staging-token'], url.startsWith(TARGET) ? CREDENTIAL : undefined, `the credential goes to the deployment only: ${url}`);
  }
  assert(!JSON.stringify(through).includes(CREDENTIAL), 'the credential is never in a result');
  const answering = status => sides(null, [current], { deployment: () => ({ ok: false, status, text: async () => '{"code":"STAGING_ACCESS_REQUIRED"}' }) });
  for (const [environment, status, reason] of [[watch, 401, /has no credential/], [gated, 401, /expired, revoked or not monitor-scoped/], [gated, 403, /expired, revoked or not monitor-scoped/]]) {
    const refused = await main(['monitor'], environment, answering(status));
    assert.deepEqual([refused.ok, refused.status, refused.exit], [false, 'deployment-refused', EXIT.unknown]);
    assert.match(refused.reason, reason);
    assert.equal((await main(['monitor', '--public'], environment, answering(status))).line, 'identity keys: deployment-refused');
  }
  const SUSPENDED = new Date(NOW + 7 * DAY).toISOString();
  const paused = { ...gated, NV_KEY_MONITOR_SUSPENDED_UNTIL: SUSPENDED };
  const asleep = sides(null, [current], { deployment: () => ({ ok: false, status: 503, text: async () => '' }) });
  const suspended = await main(['monitor'], paused, asleep);
  assert.deepEqual([suspended.ok, suspended.status, suspended.exit, suspended.suspendedUntil], [true, 'suspended', EXIT.ok, SUSPENDED]);
  assert.deepEqual(asleep.asked.filter(url => url.startsWith(ISSUER)), [`${ISSUER}/.well-known/jwks.json`], 'the provider is still read');
  const pausedLine = (await main(['monitor', '--public'], paused, asleep)).line;
  assert.equal(pausedLine, 'identity keys: suspended (served 1)');
  assert(!pausedLine.includes(SUSPENDED.slice(0, 10)), 'the public line does not publish the schedule');
  const providerDown = await main(['monitor'], paused, { ...asleep, fetch: async url => (url.startsWith(TARGET) ? { ok: false, status: 503, text: async () => '' } : { ok: false, status: 502, text: async () => '' }) });
  assert.deepEqual([providerDown.ok, providerDown.exit], [false, EXIT.unknown], 'suspension does not excuse the provider');
  const contradicted = await main(['monitor'], paused, sides(trustOf([current]), [current]));
  assert.deepEqual([contradicted.ok, contradicted.status, contradicted.exit], [false, 'suspension-contradicted', EXIT.unhealthy]);
  const drifted = await main(['monitor'], paused, sides(trustOf([current]), [current, next]));
  assert.deepEqual([drifted.status, drifted.exit], ['missing', EXIT.unhealthy], 'a key finding outranks the contradiction');
  const ended = await main(['monitor'], { ...gated, NV_KEY_MONITOR_SUSPENDED_UNTIL: new Date(NOW - 1000).toISOString() }, asleep);
  assert.deepEqual([ended.ok, ended.status, ended.exit], [false, 'deployment-unreachable', EXIT.unknown], 'once the suspension ends, silence is a failure again');
  for (const bad of [new Date(NOW + 36 * DAY).toISOString(), 'next week', '2026-13-01']) {
    const refused = await main(['monitor'], { ...gated, NV_KEY_MONITOR_SUSPENDED_UNTIL: bad }, asleep);
    assert.deepEqual([refused.ok, refused.status, refused.exit], [false, 'unconfigured', EXIT.unknown], `refused suspension: ${bad}`);
  }
  /* The scheduled workflow: the credential from a secret, the suspension from a variable, only the public line printed. */
  const workflow = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', '.github', 'workflows', 'identity-key-monitor.yml'), 'utf8');
  assert.match(workflow, /NV_KEY_MONITOR_STAGING_CREDENTIAL: \$\{\{ secrets\.NV_KEY_MONITOR_STAGING_CREDENTIAL \}\}/);
  assert.match(workflow, /NV_KEY_MONITOR_SUSPENDED_UNTIL: \$\{\{ vars\.NV_KEY_MONITOR_SUSPENDED_UNTIL \}\}/);
  assert.match(workflow, /- run: node scripts\/clerk-keys\.js monitor --public\n/);
  assert.equal((workflow.match(/STAGING_CREDENTIAL/g) || []).length, 3, 'named in the comment and the env line only, never echoed');
  console.log('  ok  the monitor passes the boundary with its own credential, names a refusal, and bounds a planned suspension');

  console.log('Clerk key-set tool checks passed');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exitCode = 1; });

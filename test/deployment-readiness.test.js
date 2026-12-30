'use strict';
const assert = require('assert/strict');
const http = require('http');
const path = require('path');
const { checkDeployment } = require('../scripts/check-deployment-readiness');
const { loadMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');

(async () => {
  const migration = loadMigrations(path.join(__dirname, '../db/migrations')).at(-1).id;
  const fingerprint = 'a'.repeat(64);
  const assets = 'c'.repeat(64);
  const compiledTree = 'd'.repeat(64);
  /* The candidate whole: its source, the page it builds and, for a compiled deployment, its server. */
  const expected = { releaseTreeSha256: fingerprint, servedAssetsSha256: assets, serverBuildSha256: null };
  const states = {
    '/healthz': { ok: true, maintenance: false },
    '/readyz': { ok: true, database: 'connected', migration },
    '/api/version': { product: 'Nebulavisory', releaseTreeSha256: fingerprint, servedAssetsSha256: assets, serverRuntime: 'native-ts' },
    '/api/account': { error: 'You are signed out.', code: 'ACCOUNT_SIGNED_OUT' }
  };
  /* The status each route answers with, where it is not 200: nobody is signed in here. */
  const SIGNED_OUT = Object.freeze({ '/api/account': 401 });
  const statuses = { ...SIGNED_OUT };
  let stalled = false;
  let redirect = false;
  /* What the staging access boundary admits, where there is one: as http/pipeline/staging-access.ts answers, and liveness for anybody. */
  let admits = null;
  const server = http.createServer((req, res) => {
    if (admits && req.url !== '/healthz' && req.headers['x-nv-staging-token'] !== admits) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'This deployment is restricted.', code: 'STAGING_ACCESS_REQUIRED' }));
      return;
    }
    if (req.url === '/api/version' && stalled) { res.writeHead(200); res.write('{'); return; }
    if (req.url === '/api/version' && redirect) { res.writeHead(302, { Location: '/healthz' }); res.end(); return; }
    res.writeHead(statuses[req.url] || 200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(states[req.url]));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  // Positive HTTP cases need scheduling headroom under parallel browser load.
  // The stalled-body case below keeps its strict, short deadline.
  const options = { baseUrl: `http://127.0.0.1:${server.address().port}`, expected, timeoutMs: 2000 };
  try {
    assert.equal((await checkDeployment(options)).ok, true);
    assert.equal((await checkDeployment({ ...options, purpose: 'open' })).ok, true, 'open is what is meant when nothing is said');
    /* Behind the staging access boundary it passes with the operator's credential alone, for both purposes, and says what is wrong without one. */
    admits = `nvst.gate.${'s'.repeat(43)}`;
    assert.equal((await checkDeployment({ ...options, stagingCredential: admits })).ok, true, 'the credential is presented');
    for (const [stagingCredential, reason] of [[undefined, 'the staging access boundary is closed, and no credential was given'], [`nvst.gate.${'x'.repeat(43)}`, 'the staging access boundary refuses this credential']]) {
      const kept = await checkDeployment({ ...options, stagingCredential });
      assert.deepStrictEqual(kept.checks.map(check => [check.route, check.ok, check.reason]),
        [['/healthz', true, 'matched'], ...['/readyz', '/api/version', '/api/account'].map(route => [route, false, reason])]);
      assert(!JSON.stringify(kept).includes('nvst.'), 'no credential is told');
    }
    admits = null;
    /* A deployment of the earlier product answers its account route otherwise, or not at all: it does not pass. */
    for (const [status, body] of [[401, { code: 'AUTH_REQUIRED' }], [404, { error: 'Not found' }], [200, { code: 'ACCOUNT_SIGNED_OUT' }], [503, { code: 'DATABASE_NOT_READY' }]]) {
      statuses['/api/account'] = status;
      states['/api/account'] = body;
      const other = await checkDeployment(options);
      assert.deepStrictEqual([other.ok, other.checks.filter(check => !check.ok).map(check => check.route)], [false, ['/api/account']], `${status} ${JSON.stringify(body)}`);
    }
    states['/api/account'] = { error: 'You are signed out.', code: 'ACCOUNT_SIGNED_OUT' };
    statuses['/api/account'] = 401;
    assert.equal((await checkDeployment({ ...options, expected: { ...expected, releaseTreeSha256: 'b'.repeat(64) } })).ok, false);
    /*
     * The candidate's source, serving bytes its build does not make: a build
     * step that ran otherwise, or not at all. The fingerprint alone passed it.
     */
    const otherBuild = await checkDeployment({ ...options, expected: { ...expected, servedAssetsSha256: 'e'.repeat(64) } });
    assert.equal(otherBuild.ok, false, 'another page than the candidate\'s');
    assert.deepStrictEqual(otherBuild.checks.find(check => check.route === '/api/version'),
      { route: '/api/version', ok: false, reason: 'deployment does not match the required state' });
    /* A compiled deployment is the candidate only with the candidate's compiled tree; a native one names none. */
    states['/api/version'] = { ...states['/api/version'], serverRuntime: 'compiled', serverBuildSha256: compiledTree };
    assert.equal((await checkDeployment(options)).ok, false, 'a compiled deployment against a candidate named without its compiled tree');
    assert.equal((await checkDeployment({ ...options, expected: { ...expected, serverBuildSha256: compiledTree } })).ok, true);
    assert.equal((await checkDeployment({ ...options, expected: { ...expected, serverBuildSha256: 'e'.repeat(64) } })).ok, false);
    states['/api/version'] = { ...states['/api/version'], serverRuntime: 'native-ts' };
    assert.equal((await checkDeployment({ ...options, expected: { ...expected, serverBuildSha256: compiledTree } })).ok, false,
      'a native server that names a compiled tree');
    const { serverBuildSha256: _tree, serverRuntime: _runtime, ...unnamed } = states['/api/version'];
    states['/api/version'] = unnamed;
    assert.equal((await checkDeployment(options)).ok, false, 'a deployment that does not say how its server runs');
    states['/api/version'] = { ...unnamed, serverRuntime: 'native-ts' };
    assert.equal((await checkDeployment(options)).ok, true);
    states['/readyz'].migration = '015_alpha_privacy';
    assert.equal((await checkDeployment(options)).ok, false);
    states['/readyz'].migration = migration;
    states['/readyz'].database = 'waking';
    assert.equal((await checkDeployment(options)).ok, false);
    states['/readyz'].database = 'connected';
    states['/healthz'].maintenance = true;
    assert.equal((await checkDeployment(options)).ok, false);
    states['/healthz'].maintenance = false;
    /*
     * Behind the maintenance switch, before it is lifted: the deployment is
     * the candidate and serves no account. The open deployment does not pass
     * for a closed one, nor the closed one for an open one.
     */
    const maintenance = { ...options, purpose: 'maintenance' };
    assert.equal((await checkDeployment(maintenance)).ok, false, 'an open deployment is not in maintenance');
    const open = JSON.parse(JSON.stringify(states));
    const closed = { error: 'SERVICE_IN_MAINTENANCE' };
    const close = () => {
      Object.assign(states, { '/healthz': { ok: true, service: 'maintenance', maintenance: true },
        '/readyz': { ok: false, service: 'maintenance', maintenance: true }, '/api/account': closed });
      Object.assign(statuses, { '/readyz': 503, '/api/account': 503 });
    };
    close();
    const held = await checkDeployment(maintenance);
    assert.deepStrictEqual([held.ok, held.purpose, held.migrationChecked], [true, 'maintenance', false]);
    assert.deepStrictEqual(held.checks.map(check => check.route), ['/healthz', '/readyz', '/api/version', '/api/account']);
    assert.equal((await checkDeployment(options)).ok, false, 'a deployment in maintenance does not pass for an open one');
    /* Another build behind the switch is refused by each of its identities. */
    for (const field of ['releaseTreeSha256', 'servedAssetsSha256']) {
      const other = await checkDeployment({ ...maintenance, expected: { ...expected, [field]: 'e'.repeat(64) } });
      assert.deepStrictEqual([other.ok, other.checks.filter(check => !check.ok).map(check => check.route)], [false, ['/api/version']], field);
    }
    /* Each thing maintenance means is required, one at a time. */
    const refusedAt = async (route, change) => {
      const before = [JSON.stringify(states[route]), statuses[route]];
      change();
      const result = await checkDeployment(maintenance);
      assert.deepStrictEqual([result.ok, result.checks.filter(check => !check.ok).map(check => check.route)], [false, [route]], route);
      states[route] = JSON.parse(before[0]);
      if (before[1] === undefined) delete statuses[route]; else statuses[route] = before[1];
    };
    await refusedAt('/healthz', () => { states['/healthz'].maintenance = false; });
    await refusedAt('/healthz', () => { states['/healthz'].ok = false; });
    await refusedAt('/readyz', () => { statuses['/readyz'] = 200; });
    await refusedAt('/readyz', () => { states['/readyz'] = { ok: false, database: 'unavailable' }; });
    await refusedAt('/readyz', () => { states['/readyz'].ok = true; });
    await refusedAt('/api/version', () => { statuses['/api/version'] = 503; });
    await refusedAt('/api/account', () => { statuses['/api/account'] = 401; });
    await refusedAt('/api/account', () => { states['/api/account'] = { code: 'RATE_LIMIT_UNAVAILABLE' }; });
    assert.equal((await checkDeployment(maintenance)).ok, true);
    Object.assign(states, open);
    for (const route of Object.keys(statuses)) delete statuses[route];
    Object.assign(statuses, SIGNED_OUT);
    assert.equal((await checkDeployment(options)).ok, true);
    stalled = true;
    const start = Date.now();
    assert.equal((await checkDeployment({ ...options, timeoutMs: 200 })).ok, false);
    assert(Date.now() - start < 3000, 'deadline must include the response body');
    stalled = false;
    redirect = true;
    assert.equal((await checkDeployment(options)).ok, false);
    redirect = false;
    assert.equal((await checkDeployment(options)).ok, true);
    for (const purpose of ['public', 'cohort', 'operator-verification']) await assert.rejects(checkDeployment({ ...options, purpose }), /purpose/);
    for (const baseUrl of ['http://nebula.example', 'https://user:pw@nebula.example', 'https://nebula.example/path', 'nebula.example', '']) await assert.rejects(checkDeployment({ ...options, baseUrl }), /NV_ALPHA_BASE_URL/, baseUrl);
    await assert.rejects(checkDeployment({ ...options, expected: { ...expected, releaseTreeSha256: '' } }), /fingerprint/);
    await assert.rejects(checkDeployment({ ...options, expected: { ...expected, servedAssetsSha256: undefined } }), /served-assets digest/);
    await assert.rejects(checkDeployment({ ...options, expected: { releaseTreeSha256: fingerprint, servedAssetsSha256: assets } }), /served-assets digest/,
      'an expectation names the compiled tree, or says null');
    await assert.rejects(checkDeployment({ ...options, expected: undefined }), /fingerprint/);
    console.log('deployment readiness gate tests passed');
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
})().catch(error => { console.error(error); process.exitCode = 1; });

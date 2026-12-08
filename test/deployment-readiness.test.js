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
    '/api/version': { product: 'NebulaVisory', releaseTreeSha256: fingerprint, servedAssetsSha256: assets, serverRuntime: 'native-ts' },
    '/api/alpha/status': { mode: 'invite' },
    '/api/config': { profile: 'hosted-alpha' }
  };
  /* The status each route answers with, where it is not 200. */
  const statuses = {};
  let stalled = false;
  let redirect = false;
  const server = http.createServer((req, res) => {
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
    states['/api/alpha/status'].mode = 'off';
    assert.equal((await checkDeployment(options)).ok, false, 'gate-off deployment cannot admit the cohort');
    const operator = await checkDeployment({ ...options, purpose: 'operator-verification' });
    assert.equal(operator.ok, true);
    assert.equal(operator.cohortAdmissionChecked, false);
    states['/api/alpha/status'].mode = 'invite';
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
    states['/readyz'].database = 'optional-not-configured';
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
        '/readyz': { ok: false, service: 'maintenance', maintenance: true }, '/api/alpha/status': closed, '/api/config': closed });
      Object.assign(statuses, { '/readyz': 503, '/api/alpha/status': 503, '/api/config': 503 });
    };
    close();
    const held = await checkDeployment(maintenance);
    assert.deepStrictEqual([held.ok, held.purpose, held.cohortAdmissionChecked, held.migrationChecked], [true, 'maintenance', false, false]);
    assert.deepStrictEqual(held.checks.map(check => check.route), ['/healthz', '/readyz', '/api/version', '/api/alpha/status', '/api/config']);
    assert.equal((await checkDeployment(options)).ok, false, 'a deployment in maintenance admits no cohort');
    assert.equal((await checkDeployment({ ...options, purpose: 'operator-verification' })).ok, false, 'nor passes for an open one');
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
    await refusedAt('/api/alpha/status', () => { statuses['/api/alpha/status'] = 200; });
    await refusedAt('/api/alpha/status', () => { states['/api/alpha/status'] = { mode: 'invite' }; });
    await refusedAt('/api/config', () => { statuses['/api/config'] = 200; });
    await refusedAt('/api/config', () => { states['/api/config'] = { error: 'ALPHA_ACCESS_REQUIRED' }; });
    assert.equal((await checkDeployment(maintenance)).ok, true);
    Object.assign(states, open);
    for (const route of Object.keys(statuses)) delete statuses[route];
    assert.equal((await checkDeployment(options)).ok, true);
    stalled = true;
    const start = Date.now();
    assert.equal((await checkDeployment({ ...options, timeoutMs: 200 })).ok, false);
    assert(Date.now() - start < 3000, 'deadline must include the response body');
    stalled = false;
    redirect = true;
    assert.equal((await checkDeployment(options)).ok, false);
    /*
     * A qualification deployment serves capabilities ahead of their proof
     * (src/qualification-capabilities.js). It may be inspected, never admit a
     * cohort -- which is what keeps the switch out of production.
     */
    redirect = false;
    assert.equal((await checkDeployment(options)).ok, true);
    states['/api/config'] = { profile: 'hosted-alpha', qualification: { capabilities: ['live-events'] } };
    const qualifying = await checkDeployment(options);
    assert.equal(qualifying.ok, false, 'a qualification deployment cannot admit the cohort');
    assert.deepStrictEqual(qualifying.checks.find(check => check.route === '/api/config'), { route: '/api/config', ok: false, reason: 'deployment does not match the required state' });
    assert.equal((await checkDeployment({ ...options, purpose: 'operator-verification' })).ok, true, 'it can still be inspected');
    states['/api/config'] = { profile: 'hosted-alpha' };
    assert.equal((await checkDeployment(options)).ok, true);
    await assert.rejects(checkDeployment({ ...options, purpose: 'public' }), /purpose/);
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

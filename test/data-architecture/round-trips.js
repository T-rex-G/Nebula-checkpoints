'use strict';
/*
 * The two heaviest writes when the database is a network hop away.
 *
 *   node test/data-architecture/round-trips.js nv_da_small
 *
 * The stores run unchanged. A relay between them and the server delays every
 * packet by a fixed time each way, so one round trip costs that twice over;
 * the statements each write sent are counted by the server.
 */
const net = require('node:net');
const { Pool } = require('pg');
const { adminUrl, urlFor, sha256, sha1, elapsed, statementStatistics, auditResult, exposureFinding } = require('./local');
const { CodeAuditHistory } = require('../../apps/api/src/modules/uranus/index.ts').auditHistory;
const { ExposureStore, EXPOSURE_CONFIG_VERSION } = require('../../apps/api/src/modules/quasar/index.ts');

function relay(delayMs) {
  const target = adminUrl();
  return new Promise(resolve => {
    const server = net.createServer(client => {
      const upstream = net.connect(Number(target.port || 5432), target.hostname);
      client.setNoDelay(true); upstream.setNoDelay(true);
      const pipe = (from, to) => from.on('data', chunk => { if (delayMs) setTimeout(() => { if (!to.destroyed) to.write(chunk); }, delayMs); else to.write(chunk); });
      pipe(client, upstream); pipe(upstream, client);
      const close = () => { client.destroy(); upstream.destroy(); };
      for (const socket of [client, upstream]) { socket.on('close', close); socket.on('error', close); }
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

(async () => {
  const database = process.argv[2];
  const stats = new Pool({ connectionString: urlFor(database), max: 1 });
  await statementStatistics(stats);
  console.log(`${database}\neach way  statements  in the server    in all  write`);
  for (const delayMs of [0, 0.5, 2.5]) {
    const server = await relay(delayMs);
    const through = new URL(urlFor(database)); through.hostname = '127.0.0.1'; through.port = String(server.address().port);
    const pool = new Pool({ connectionString: through.toString(), max: 3 });
    const history = new CodeAuditHistory({ pool });
    const exposure = new ExposureStore({ pool });
    const tag = `rt-${String(delayMs).replace('.', '_')}-${Date.now()}`;
    const identity = sha256(tag);
    const scope = { provider: 'github', authority: 'github.com', owner: 'roundtrip', repo: tag };
    const now = Date.now();
    const measure = async (name, run) => {
      await stats.query('SELECT pg_stat_statements_reset()');
      const started = process.hrtime.bigint();
      await run();
      const wall = elapsed(started);
      const sent = (await stats.query(`SELECT sum(calls)::int AS statements, round(sum(total_exec_time)::numeric, 1) AS ms FROM pg_stat_statements
        WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND query !~* 'pg_stat_statements'`)).rows[0];
      console.log(`${`${delayMs} ms`.padStart(8)} ${String(sent.statements).padStart(11)} ${`${sent.ms} ms`.padStart(14)} ${`${Math.round(wall)} ms`.padStart(9)}  ${name}`);
    };
    await history.record({ scope, identityKey: identity, now: now - 2 * 86400000, result: auditResult({ seed: tag, at: now - 2 * 86400000, findings: 400, components: 1000 }) });
    await measure('an audit of 400 findings and 1,000 components, after an earlier one',
      () => history.record({ scope, identityKey: identity, now: now - 86400000, result: auditResult({ seed: tag, at: now - 86400000, first: 20, findings: 400, components: 1000 }) }));
    const requested = await exposure.requestScan({ scope, identityKey: identity, requestedBy: 'rt', refName: 'refs/heads/main', commitSha: sha1(tag), rulesVersion: 1, engineVersion: 1,
      fingerprintKeyVersion: 1, configVersion: EXPOSURE_CONFIG_VERSION, idempotencyKey: 'idem-00000001', now });
    let held = null;
    for (let i = 0; i < 5000 && !(held && held.scan.scanId === requested.scan.scanId); i += 1) held = await exposure.claimScan({ now: now + 10 + i });
    if (!held || held.scan.scanId !== requested.scan.scanId) throw new Error('the scan was not claimed: another queued scan is ahead of it');
    await measure('a scan recording 400 exposed credentials',
      () => exposure.recordObservations({ scanId: requested.scan.scanId, claimOwner: held.claimOwner, now: now + 5000, findings: Array.from({ length: 400 }, (_, n) => exposureFinding(tag, n)) }));
    await exposure.finalizeScan({ scanId: requested.scan.scanId, claimOwner: held.claimOwner, state: 'complete', coverage: 'complete', now: now + 6000 });
    await pool.end(); server.close();
  }
  await stats.end();
})().catch(error => { console.error(error); process.exitCode = 1; });

'use strict';

/*
 * A scan's recording, several findings to a statement, on a real server.
 *
 * The recording used to send a statement for each row. What it wrote was
 * decided row by row, in order: a credential seen in the tree and again in
 * the commit that added it is merged, a decision somebody made is kept, a
 * sighting in history never pulls a finding in the tree back. Writing
 * several rows to a statement must leave every one of those outcomes as it
 * was. So the way it was written is kept here, as the measure: the same
 * recordings go through the store and through that, into two repositories of
 * one database, and every row of every table they touch is compared.
 *
 * Then the point of the change, counted: the statements one recording sends.
 */

const assert = require('assert');
const crypto = require('crypto');
const path = require('path');
const { Client, Pool } = require('pg');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { EXPOSURE_CONFIG_VERSION, ExposureStore } = require('../apps/api/src/modules/quasar/index.ts');
const { normalizeFinding } = require('../apps/api/src/modules/quasar/persistence/exposure-records.ts');
const { OBSERVATION_BATCH } = require('../apps/api/src/modules/quasar/persistence/exposure-scan-writes.ts');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const ADMIN_URL = String(process.env.NV_TEST_DATABASE_URL || '').trim();
if (!ADMIN_URL) throw new Error('NV_TEST_DATABASE_URL is required: this gate records scans in a real PostgreSQL database');

const IDENTITY = 'a'.repeat(64);
const T0 = Date.parse('2026-09-22T10:00:00.000Z');
const commit = n => crypto.createHash('sha1').update(`commit-${n}`).digest('hex');
const fingerprint = seed => crypto.createHash('sha256').update(`recording:${seed}`).digest('hex');
const scopeOf = repo => ({ provider: 'github', authority: 'github.com', owner: 'Acme', repo });

/* A generator a test can replay: the same recordings every run. */
function sequence(seed) {
  let state = seed >>> 0;
  return () => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return state / 4294967296; };
}

function finding(seed, overrides = {}) {
  return {
    fingerprint: fingerprint(seed), fingerprintKeyVersion: 1, rulesVersion: 1, engineVersion: 1,
    rule: 'github-token', path: `app/${seed}.js`, placeholder: '<github-token #1>',
    occurrences: [{ line: 4, column: 11 }], occurrenceCount: 1, ...overrides
  };
}

/* The findings of one recording: credentials in the tree, in history, in both, and named more than once in every order. */
function recording(random, pool, size) {
  const findings = [];
  while (findings.length < size) {
    const seed = pool[Math.floor(random() * pool.length)];
    const places = 1 + Math.floor(random() * 3);
    const lines = Array.from({ length: places }, (_, index) => ({ line: 1 + Math.floor(random() * 400) + index, column: 1 + Math.floor(random() * 60) }));
    const inHistory = random() < 0.45;
    const verified = random() < 0.3;
    const base = finding(seed, {
      occurrences: lines, occurrenceCount: places + (random() < 0.2 ? 3 : 0),
      rule: random() < 0.5 ? 'github-token' : 'aws-access-key', placeholder: random() < 0.5 ? '<github-token #1>' : '<aws-access-key #2>',
      verification: verified ? {
        state: ['verified', 'rejected', 'unverifiable'][Math.floor(random() * 3)], reason: 'provider-answered', adapter: random() < 0.5 ? 'github' : null,
        subjectDigest: random() < 0.5 ? 'f'.repeat(32) : null, observedAt: new Date(T0 + Math.floor(random() * 5000)).toISOString(),
        freshnessDeadline: random() < 0.5 ? new Date(T0 + 86400000).toISOString() : null, retryAfterMs: random() < 0.3 ? 5000 : null
      } : null
    });
    if (!inHistory) { findings.push({ ...base, inTree: true }); continue; }
    /* In history: sometimes only there, sometimes in the tree as well, the two in either order; sometimes in two commits, or the same commit twice. */
    const first = { ...base, inTree: false, introducedCommit: commit(Math.floor(random() * 6)), introducedAt: new Date(T0 - Math.floor(random() * 9e9)).toISOString(), decodedFrom: random() < 0.2 ? 'base64' : null };
    const shape = random();
    if (shape < 0.3) findings.push(first);
    else if (shape < 0.5) findings.push(first, { ...base, inTree: true });
    else if (shape < 0.7) findings.push({ ...base, inTree: true }, first);
    else if (shape < 0.85) findings.push(first, { ...first, introducedCommit: commit(6 + Math.floor(random() * 3)), occurrences: [{ line: 9, column: 2 }], occurrenceCount: 1 });
    else findings.push(first, { ...base, inTree: true }, first, { ...base, inTree: true, introducedCommit: first.introducedCommit, introducedAt: first.introducedAt });
  }
  return findings.slice(0, size);
}

/*
 * The recording as it was written before: a statement for each row, in the
 * order the findings were given. Kept as the measure of what the batched
 * writing must leave behind.
 */
async function recordOneAtATime(pool, { scanId, claimOwner, findings, now }) {
  const normalized = findings.map(normalizeFinding);
  const at = new Date(now);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const scan = (await client.query(`SELECT * FROM nv_exposure_scans WHERE scan_id=$1 AND claim_owner=$2 AND state='running' AND claim_expires_at > $3 FOR UPDATE`, [scanId, claimOwner, at])).rows[0];
    assert(scan, 'the scan is held');
    await client.query('SELECT fingerprint FROM nv_exposure_observations WHERE scan_id=$1', [scanId]);
    let written = 0;
    for (const item of normalized) {
      await client.query(
        `INSERT INTO nv_exposure_findings (
           provider, authority, owner_login, repo_name, fingerprint, identity_key,
           fingerprint_key_version, rules_version, engine_version, rule, file_path, placeholder,
           first_observed_at, last_observed_at, commit_sha
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13,$14)
         ON CONFLICT (provider, authority, owner_login, repo_name, fingerprint, identity_key) DO UPDATE
            SET last_observed_at=GREATEST(nv_exposure_findings.last_observed_at, $13),
                commit_sha=CASE
                  WHEN $15::boolean AND $13 >= nv_exposure_findings.last_observed_at THEN EXCLUDED.commit_sha
                  WHEN nv_exposure_findings.commit_sha IS NULL THEN EXCLUDED.commit_sha
                  ELSE nv_exposure_findings.commit_sha END,
                disposition=CASE WHEN nv_exposure_findings.disposition='removed-from-tree' THEN 'open' ELSE nv_exposure_findings.disposition END,
                disposition_at=CASE WHEN nv_exposure_findings.disposition='removed-from-tree' THEN NULL ELSE nv_exposure_findings.disposition_at END`,
        [scan.provider, scan.authority, scan.owner_login, scan.repo_name, item.fingerprint, scan.identity_key, item.fingerprintKeyVersion, item.rulesVersion,
          item.engineVersion, item.rule, item.path, item.placeholder, at, item.inTree ? scan.commit_sha : item.introducedCommit, item.inTree]
      );
      const observation = await client.query(
        `INSERT INTO nv_exposure_observations (
           scan_id, fingerprint, occurrence_count, occurrence_lines, occurrence_columns, truncated,
           verification_state, verification_reason, verification_adapter, verification_subject_digest,
           verification_observed_at, verification_freshness_deadline, verification_retry_after_ms,
           observed_at, in_tree, introduced_commit, introduced_at, history_commits, decoded_from, history_count_exact
         ) VALUES ($1,$2,$3,$4::integer[],$5::integer[],$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,
           CASE WHEN $16::text IS NULL THEN NULL ELSE 1 END, $18, true)
         ON CONFLICT (scan_id, fingerprint) DO UPDATE SET
           occurrence_count=CASE WHEN EXCLUDED.in_tree AND nv_exposure_observations.in_tree IS FALSE THEN EXCLUDED.occurrence_count ELSE nv_exposure_observations.occurrence_count END,
           occurrence_lines=CASE WHEN EXCLUDED.in_tree AND nv_exposure_observations.in_tree IS FALSE THEN EXCLUDED.occurrence_lines ELSE nv_exposure_observations.occurrence_lines END,
           occurrence_columns=CASE WHEN EXCLUDED.in_tree AND nv_exposure_observations.in_tree IS FALSE THEN EXCLUDED.occurrence_columns ELSE nv_exposure_observations.occurrence_columns END,
           truncated=CASE WHEN EXCLUDED.in_tree AND nv_exposure_observations.in_tree IS FALSE THEN EXCLUDED.truncated ELSE nv_exposure_observations.truncated END,
           in_tree=(nv_exposure_observations.in_tree IS NOT FALSE) OR EXCLUDED.in_tree,
           introduced_commit=COALESCE(nv_exposure_observations.introduced_commit, EXCLUDED.introduced_commit),
           introduced_at=CASE WHEN nv_exposure_observations.introduced_commit IS NULL THEN EXCLUDED.introduced_at ELSE nv_exposure_observations.introduced_at END,
           history_commits=COALESCE(nv_exposure_observations.history_commits, EXCLUDED.history_commits),
           decoded_from=COALESCE(nv_exposure_observations.decoded_from, EXCLUDED.decoded_from)
         RETURNING (xmax = 0) AS inserted`,
        [scanId, item.fingerprint, item.occurrenceCount, item.lines, item.columns, item.truncated,
          item.verification && item.verification.state, item.verification && item.verification.reason, item.verification && item.verification.adapter,
          item.verification && item.verification.subjectDigest, item.verification && item.verification.observedAt,
          item.verification && item.verification.freshnessDeadline, item.verification && item.verification.retryAfterMs,
          at, item.inTree, item.introducedCommit, item.introducedAt, item.decodedFrom]
      );
      if (item.introducedCommit) {
        const sighting = await client.query(
          'INSERT INTO nv_exposure_history_sightings (scan_id, fingerprint, commit_sha) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING RETURNING commit_sha',
          [scanId, item.fingerprint, item.introducedCommit]
        );
        if (sighting.rows.length) {
          await client.query(
            `UPDATE nv_exposure_observations SET history_commits=(SELECT count(*)::integer FROM nv_exposure_history_sightings WHERE scan_id=$1 AND fingerprint=$2)
              WHERE scan_id=$1 AND fingerprint=$2`,
            [scanId, item.fingerprint]
          );
        }
      }
      if (observation.rows[0] && observation.rows[0].inserted) written += 1;
    }
    await client.query('COMMIT');
    return { recorded: written, submitted: normalized.length };
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally { client.release(); }
}

/* Everything the recordings left for one repository: each table's rows, every column, with the scan named by its place in the order they were asked for. */
async function leftBehind(pool, repo, scanIds) {
  const place = new Map(scanIds.map((id, index) => [id, index]));
  const plain = rows => rows.map(row => Object.fromEntries(Object.entries(row).map(([name, value]) =>
    [name, name === 'scan_id' ? place.get(value) : value instanceof Date ? value.toISOString() : value])));
  const findings = await pool.query(`SELECT provider, authority, owner_login, fingerprint, identity_key, fingerprint_key_version, rules_version, engine_version, rule, file_path,
      placeholder, disposition, disposition_at, disposition_by, first_observed_at, last_observed_at, commit_sha
    FROM nv_exposure_findings WHERE repo_name=$1 ORDER BY fingerprint`, [repo]);
  const observations = await pool.query(`SELECT * FROM nv_exposure_observations WHERE scan_id = ANY($1::uuid[]) ORDER BY scan_id, fingerprint`, [scanIds]);
  const sightings = await pool.query(`SELECT * FROM nv_exposure_history_sightings WHERE scan_id = ANY($1::uuid[]) ORDER BY scan_id, fingerprint, commit_sha`, [scanIds]);
  const sort = rows => rows.sort((a, b) => JSON.stringify([a.scan_id, a.fingerprint, a.commit_sha]).localeCompare(JSON.stringify([b.scan_id, b.fingerprint, b.commit_sha])));
  return { findings: plain(findings.rows), observations: sort(plain(observations.rows)), sightings: sort(plain(sightings.rows)) };
}

/* A pool that counts what goes through it: statements on a checked-out client, and on the pool itself. */
function counting(pool) {
  const sent = [];
  return {
    sent,
    query: (...args) => { sent.push(String(args[0]).trim().split(/\s+/)[0]); return pool.query(...args); },
    connect: async () => {
      const client = await pool.connect();
      return new Proxy(client, { get(target, name) {
        if (name === 'query') return (...args) => { sent.push(String(args[0]).trim().split(/\s+/)[0]); return target.query(...args); };
        const value = target[name];
        return typeof value === 'function' ? value.bind(target) : value;
      } });
    }
  };
}

async function main() {
  const name = `nvx_recording_${crypto.randomBytes(6).toString('hex')}`;
  const admin = new Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`CREATE DATABASE ${name}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${name}`;
  const pool = new Pool({ connectionString: url.toString(), max: 4 });
  try {
    const setup = await pool.connect();
    try { await runMigrations(setup, { directory: DIRECTORY, logger: { info() {} } }); } finally { setup.release(); }
    const store = new ExposureStore({ pool });
    let requests = 0;
    const begin = async (repo, commitSha, now) => {
      requests += 1;
      const requested = await store.requestScan({
        scope: scopeOf(repo), identityKey: IDENTITY, requestedBy: 'alice', refName: 'refs/heads/main', commitSha,
        rulesVersion: 1, engineVersion: 1, fingerprintKeyVersion: 1, configVersion: EXPOSURE_CONFIG_VERSION, idempotencyKey: `recording-${String(requests).padStart(6, '0')}`, now
      });
      const held = await store.claimScan({ now });
      assert.strictEqual(held.scan.scanId, requested.scan.scanId);
      return { scanId: requested.scan.scanId, claimOwner: held.claimOwner };
    };
    const finish = (scan, now) => store.finalizeScan({ ...scan, state: 'complete', coverage: 'complete', now });

    /*
     * The same recordings, both ways. Three scans of each repository, the
     * second and third meeting what the first left; two recordings in the
     * first scan, the second naming credentials the first already wrote; and
     * between the scans, decisions made on findings -- one kept whatever is
     * seen, one undone by being seen again.
     */
    for (const seed of [11, 20260922, 77]) {
      const batched = `Batched-${seed}`;
      const single = `Single-${seed}`;
      const credentials = Array.from({ length: 180 }, (_, index) => `${seed}-${index}`);
      const scans = { [batched]: [], [single]: [] };
      const answers = { [batched]: [], [single]: [] };
      for (const [repo, record] of [[batched, input => store.recordObservations(input)], [single, input => recordOneAtATime(pool, input)]]) {
        const random = sequence(seed);
        for (let round = 0; round < 3; round += 1) {
          const now = T0 + round * 3600000;
          const scan = await begin(repo, commit(100 + round), now);
          scans[repo].push(scan.scanId);
          const recordings = round === 0 ? [recording(random, credentials, 420), recording(random, credentials, 150)] : [recording(random, credentials, 380)];
          for (const [index, findings] of recordings.entries()) answers[repo].push(await record({ ...scan, findings, now: now + 1000 + index * 1000 }));
          await finish(scan, now + 5000);
          /* Decisions, made by hand between scans: the first tenth concluded as gone from the tree, the next tenth accepted. */
          await pool.query(`UPDATE nv_exposure_findings SET disposition='removed-from-tree', disposition_at=$2
            WHERE repo_name=$1 AND fingerprint = ANY($3::text[])`, [repo, new Date(now + 6000), credentials.slice(0, 18).map(fingerprint)]);
          await pool.query(`UPDATE nv_exposure_findings SET disposition='accepted-risk', disposition_at=$2, disposition_by='alice'
            WHERE repo_name=$1 AND fingerprint = ANY($3::text[])`, [repo, new Date(now + 6000), credentials.slice(18, 36).map(fingerprint)]);
        }
      }
      assert.deepStrictEqual(answers[batched], answers[single], `seed ${seed}: what a recording says it wrote`);
      const [ours, theirs] = [await leftBehind(pool, batched, scans[batched]), await leftBehind(pool, single, scans[single])];
      assert(theirs.findings.length > 150 && theirs.observations.length > 400 && theirs.sightings.length > 150, 'the recordings wrote too little to compare');
      assert(theirs.observations.some(row => row.history_commits > 1) && theirs.observations.some(row => row.in_tree && row.introduced_commit),
        'no credential was seen in two commits, or in the tree and in history');
      assert(theirs.findings.some(row => row.disposition === 'accepted-risk') && theirs.findings.some(row => row.disposition === 'removed-from-tree'));
      for (const table of ['findings', 'observations', 'sightings']) {
        assert.strictEqual(ours[table].length, theirs[table].length, `seed ${seed}: ${table} written`);
        for (const [index, row] of theirs[table].entries()) assert.deepStrictEqual(ours[table][index], row, `seed ${seed}: ${table}, row ${index}`);
      }
    }

    /*
     * Counted. Four hundred credentials, half of them in history: the
     * statements the recording sends, against what a statement for each row
     * sent for the same findings.
     */
    {
      const findings = Array.from({ length: 400 }, (_, index) => finding(`counted-${index}`, index % 2
        ? { inTree: false, introducedCommit: commit(index % 5), introducedAt: new Date(T0).toISOString() } : { inTree: true }));
      const counted = counting(pool);
      const scan = await begin('Counted', commit(200), T0);
      const answer = await new ExposureStore({ pool: counted }).recordObservations({ ...scan, findings, now: T0 + 1000 });
      assert.deepStrictEqual(answer, { recorded: 400, submitted: 400 });
      const batches = Math.ceil(400 / OBSERVATION_BATCH);
      /* The scan and what it holds, then for each batch: findings in the tree, findings in history, observations, sightings and their count; inside one transaction. */
      assert.strictEqual(counted.sent.length, 2 + batches * 5 + 2, `the recording sent ${counted.sent.length} statements: ${counted.sent.join(' ')}`);
      assert.strictEqual(OBSERVATION_BATCH, 200);
      const before = counting(pool);
      const reference = await begin('CountedBefore', commit(200), T0);
      await recordOneAtATime(before, { ...reference, findings, now: T0 + 1000 });
      assert(before.sent.length > 1200, `a statement for each row sent ${before.sent.length}, so the comparison proves little`);
    }

    /* A finding that does not carry its scan's versions refuses the whole recording, and nothing of it is written. */
    {
      const scan = await begin('Refused', commit(300), T0);
      const findings = [...Array.from({ length: 250 }, (_, index) => finding(`refused-${index}`, { inTree: true })), finding('refused-last', { inTree: true, rulesVersion: 2 })];
      await assert.rejects(() => store.recordObservations({ ...scan, findings, now: T0 + 1000 }), error => error.code === 'EXPOSURE_FINDING_VERSION_MISMATCH');
      assert.strictEqual((await pool.query(`SELECT count(*)::int AS n FROM nv_exposure_findings WHERE repo_name='Refused'`)).rows[0].n, 0);
      assert.strictEqual((await pool.query('SELECT count(*)::int AS n FROM nv_exposure_observations WHERE scan_id=$1', [scan.scanId])).rows[0].n, 0);
    }
    console.log('exposure recording tests passed (three sets of recordings leave what a statement for each row left, in 14 statements for 400 credentials)');
  } finally {
    await pool.end();
    /*
     * A client the store gave back after a refusal is closed by the pool in
     * its own time. Dropping the database under it would end that connection
     * from the server's side, and a connection ended that way reports it to
     * nobody: so the drop waits until the database has no one in it.
     */
    for (const until = Date.now() + 5000; Date.now() < until;) {
      if ((await admin.query('SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname=$1', [name])).rows[0].n === 0) break;
      await new Promise(resolve => setTimeout(resolve, 25));
    }
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    await admin.end();
  }
}

main().catch(error => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});

'use strict';

/*
 * The exposure store against a real PostgreSQL server.
 *
 * Almost every property this store depends on belongs to the database rather
 * than to JavaScript: idempotency is a unique index, single-ownership is a
 * partial unique index, the fencing token is a conditional UPDATE matching zero
 * rows, and the guarantee that no row can carry a credential is a set of CHECK
 * constraints and two integer arrays. A fake database is the wrong instrument
 * for all of it -- a fake that decides a conflict atomically does so because it
 * was written to, so a store that read and then wrote would pass against it and
 * race against a real server.
 *
 * So this gate needs a server and refuses without one, for the same reason the
 * migration gate does: a gate that quietly passes when its dependency is
 * missing is the same as not having the gate.
 */

const assert = require('assert');
const crypto = require('crypto');
const path = require('path');
const { Client, Pool } = require('pg');

const { loadMigrations, runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const {
  EXPOSURE_CONFIG_VERSION,
  ExposureStore,
  ExposureStoreError,
  MAX_OCCURRENCES
} = require('../apps/api/src/modules/quasar/index.ts');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const ADMIN_URL = String(process.env.NV_TEST_DATABASE_URL || '').trim();

if (!ADMIN_URL) {
  throw new Error(
    'NV_TEST_DATABASE_URL is required: this gate runs the exposure store against a real PostgreSQL server'
  );
}

/* A synthetic credential, so the leak sweep at the end has something real to
   look for. Split prefix, because this file is scanned by the release gate. */
const SECRET = `gh${'p'}_${'Z'.repeat(36)}`;

const scope = Object.freeze({
  provider: 'github', authority: 'github.com', owner: 'Acme', repo: 'Demo'
});
const otherScope = Object.freeze({ ...scope, repo: 'Elsewhere' });
const IDENTITY = 'a'.repeat(64);
const OTHER_IDENTITY = 'b'.repeat(64);
const COMMIT = 'c'.repeat(40);
const SECOND_COMMIT = 'd'.repeat(40);
const REF = 'refs/heads/main';
const T0 = Date.parse('2026-09-22T10:00:00.000Z');

function fingerprint(seed) {
  return crypto.createHash('sha256').update(`fixture:${seed}`).digest('hex');
}

function findingFixture(seed, overrides = {}) {
  return {
    fingerprint: fingerprint(seed),
    fingerprintKeyVersion: 1,
    rulesVersion: 1,
    engineVersion: 1,
    rule: 'github-token',
    path: `app/${seed}.js`,
    placeholder: '<github-token #1>',
    occurrences: [{ line: 4, column: 11 }],
    occurrenceCount: 1,
    truncated: false,
    ...overrides
  };
}

function scanRequest(overrides = {}) {
  return {
    scope, identityKey: IDENTITY, requestedBy: 'alice', refName: REF, commitSha: COMMIT,
    rulesVersion: 1, engineVersion: 1, fingerprintKeyVersion: 1, configVersion: EXPOSURE_CONFIG_VERSION,
    idempotencyKey: 'idem-00000001', now: T0,
    ...overrides
  };
}

function scratchName() {
  return `nvx_exposure_gate_${crypto.randomBytes(6).toString('hex')}`;
}

function urlForDatabase(base, databaseName) {
  const url = new URL(base);
  url.pathname = `/${databaseName}`;
  return url.toString();
}

async function withClient(connectionString, run) {
  const client = new Client({ connectionString });
  await client.connect();
  try {
    return await run(client);
  } finally {
    await client.end();
  }
}

/* Every claim needs a token, and a claim is how a worker gets one. */
async function claim(store, now = T0) {
  const claimed = await store.claimScan({ now });
  assert(claimed, 'a queued scan must be claimable');
  return claimed;
}

(async () => {
  const databaseName = scratchName();
  await withClient(ADMIN_URL, client => client.query(`CREATE DATABASE ${databaseName}`));
  const scratchUrl = urlForDatabase(ADMIN_URL, databaseName);

  const pool = new Pool({ connectionString: scratchUrl, max: 4 });
  try {
    await withClient(scratchUrl, async client => {
      await runMigrations(client, { directory: DIRECTORY });
    });
    const store = new ExposureStore({ pool });

    /* Full findings pagination is scope-bound and detects mutable evidence. */
    {
      const pagedScope = { ...scope, repo: 'Paging' };
      const requested = await store.requestScan(scanRequest({ scope: pagedScope, idempotencyKey: 'paging-scan-001' }));
      const held = await claim(store);
      const fixtures = Array.from({ length: 235 }, (_, index) => findingFixture(`paged-${index}`, {
        path: index === 234 ? 'release/special-last.js' : `src/file-${index}.js`,
        rule: index % 2 ? 'aws-access-key' : 'github-token',
        placeholder: index % 2 ? '<aws-access-key #1>' : '<github-token #1>',
        inTree: index % 2 === 0,
        introducedCommit: index % 2 ? COMMIT : null,
        introducedAt: index % 2 ? new Date(T0).toISOString() : null,
        decodedFrom: index === 233 ? 'base64' : null
      }));
      await store.recordObservations({ scanId: requested.scan.scanId, claimOwner: held.claimOwner, findings: fixtures, now: T0 + 1000 });
      await store.finalizeScan({ scanId: requested.scan.scanId, claimOwner: held.claimOwner, state: 'complete', coverage: 'complete', now: T0 + 2000 });
      const input = { scope: pagedScope, identityKey: IDENTITY, currentGeneration: true, limit: 50 };
      const first = await store.listFindingsPage(input);
      assert.equal(first.total, 235);
      assert.equal(first.findings.length, 50);
      assert.equal(first.counts.all, 235);
      assert.equal(first.counts.bySeverity.critical, 118);
      const all = [...first.findings];
      let cursor = first.nextCursor;
      const peer = new ExposureStore({ pool });
      while (cursor) {
        const page = await peer.listFindingsPage({ ...input, cursor });
        all.push(...page.findings);
        cursor = page.nextCursor;
      }
      assert.equal(all.length, 235);
      assert.equal(new Set(all.map(f => f.fingerprint)).size, 235);
      assert.equal((await store.listFindingsPage({ ...input, query: 'special-last' })).total, 1);
      assert.equal((await store.listFindingsPage({ ...input, severity: 'serious', where: 'history' })).total, 117);
      assert.equal((await store.listFindingsPage({ ...input, where: 'encoded' })).total, 1);
      assert.equal((await store.listFindingsPage({ ...input, identityKey: OTHER_IDENTITY })).total, 0);
      for (const extra of [{ identityKey: OTHER_IDENTITY }, { scope }, { severity: 'critical' }, { cursor: first.nextCursor + 'x' }]) {
        await assert.rejects(store.listFindingsPage({ ...input, cursor: first.nextCursor, ...extra }), e => e.code === 'EXPOSURE_CURSOR_INVALID');
      }
      await pool.query("UPDATE nv_exposure_findings SET disposition='accepted-risk', disposition_at=now(), disposition_by='fixture-reviewer' WHERE fingerprint=$1", [fixtures[0].fingerprint]);
      await assert.rejects(store.listFindingsPage({ ...input, cursor: first.nextCursor }), e => e.code === 'EXPOSURE_CURSOR_STALE');
      const sharedKey = Buffer.from('pagination-test-key-0123456789abcdef');
      const left = new ExposureStore({ pool, cursorKey: sharedKey });
      const right = new ExposureStore({ pool, cursorKey: sharedKey });
      const page = await left.listFindingsPage(input);
      assert.equal((await right.listFindingsPage({ ...input, cursor: page.nextCursor })).findings.length, 50);
      await pool.query("DELETE FROM nv_exposure_scans WHERE repo_name='Paging'");
      await pool.query("DELETE FROM nv_exposure_findings WHERE repo_name='Paging'");
    }

    /*
     * A rule's severity is the narration table's own entry. A rule named like
     * something every object inherits counts as serious -- as the query that
     * filters by severity already counts it -- and adds no key of its own to
     * the tally.
     */
    {
      const oddScope = { ...scope, repo: 'Inherited' };
      const requested = await store.requestScan(scanRequest({ scope: oddScope, idempotencyKey: 'inherited-rules-01' }));
      const held = await claim(store);
      await store.recordObservations({
        scanId: requested.scan.scanId, claimOwner: held.claimOwner, now: T0 + 1000,
        findings: ['constructor', 'toString', '__proto__'].map(rule => findingFixture(`inherited-${rule}`, { rule }))
      });
      await store.finalizeScan({ scanId: requested.scan.scanId, claimOwner: held.claimOwner, state: 'complete', coverage: 'complete', now: T0 + 2000 });
      const input = { scope: oddScope, identityKey: IDENTITY, currentGeneration: true };
      const page = await store.listFindingsPage(input);
      assert.deepEqual(page.counts.bySeverity, { critical: 0, serious: 3, warning: 0 });
      assert.equal((await store.listFindingsPage({ ...input, severity: 'serious' })).total, 3);
      await pool.query("DELETE FROM nv_exposure_scans WHERE repo_name='Inherited'");
      await pool.query("DELETE FROM nv_exposure_findings WHERE repo_name='Inherited'");
    }

    /* ---- Idempotency, and the difference from a conflicting scan --------- */

    {
      const first = await store.requestScan(scanRequest());
      assert.strictEqual(first.created, true);
      assert.strictEqual(first.scan.state, 'queued');
      assert.strictEqual(first.scan.coverage, 'unknown');
      assert.strictEqual(first.scan.commitSha, COMMIT);
      assert.strictEqual(first.scan.finishedAt, null);

      /* The same key is the same scan, not a second one. */
      const repeat = await store.requestScan(scanRequest());
      assert.strictEqual(repeat.created, false);
      assert.strictEqual(repeat.scan.scanId, first.scan.scanId);

      /*
       * Concurrently, too. Ten simultaneous requests carrying one key must
       * produce one scan -- which is the property a fake database cannot
       * test, because it decides the conflict in one thread either way.
       */
      const racers = await Promise.all(
        Array.from({ length: 10 }, () => store.requestScan(scanRequest()))
      );
      assert.strictEqual(new Set(racers.map(item => item.scan.scanId)).size, 1);
      assert.strictEqual(racers.filter(item => item.created).length, 0);

      /* A different key while one is live is a conflict, not a second scan. */
      await assert.rejects(
        store.requestScan(scanRequest({ idempotencyKey: 'idem-00000002' })),
        error => error instanceof ExposureStoreError && error.code === 'EXPOSURE_SCAN_ALREADY_ACTIVE'
          && error.status === 409,
        'one repository has one live scan'
      );

      /* Another repository is unaffected. */
      const elsewhere = await store.requestScan(scanRequest({
        scope: otherScope, idempotencyKey: 'idem-00000003'
      }));
      assert.strictEqual(elsewhere.created, true);
      const elsewhereClaim = await claim(store);
      await store.finalizeScan({
        scanId: elsewhereClaim.scan.scanId, claimOwner: elsewhereClaim.claimOwner,
        state: 'canceled', coverage: 'unknown', skippedReason: 'canceled', now: T0 + 1000
      });
    }

    /* ---- Claims and fencing --------------------------------------------- */

    let firstScanId = null;
    {
      const claimed = await claim(store, T0 + 2000);
      firstScanId = claimed.scan.scanId;
      assert.strictEqual(claimed.scan.state, 'running');
      assert.match(claimed.claimOwner, /^[0-9a-f]{32}$/);

      /* Nothing else is claimable: the only live scan is now held. */
      assert.strictEqual(await store.claimScan({ now: T0 + 2500 }), null);

      /* A stale token cannot write. */
      await assert.rejects(
        store.recordObservations({
          scanId: firstScanId, claimOwner: 'f'.repeat(32), findings: [findingFixture('one')], now: T0 + 3000
        }),
        error => error instanceof ExposureStoreError && error.code === 'EXPOSURE_SCAN_NOT_OWNED'
      );
      await assert.rejects(
        store.finalizeScan({
          scanId: firstScanId, claimOwner: 'f'.repeat(32), state: 'complete', coverage: 'complete', now: T0 + 3000
        }),
        error => error instanceof ExposureStoreError && error.code === 'EXPOSURE_SCAN_NOT_OWNED'
      );

      /* The holder can renew; nobody else can. */
      assert.strictEqual(await store.renewClaim({
        scanId: firstScanId, claimOwner: claimed.claimOwner, leaseMs: 60_000, now: T0 + 3000
      }), true);
      assert.strictEqual(await store.renewClaim({
        scanId: firstScanId, claimOwner: 'f'.repeat(32), leaseMs: 60_000, now: T0 + 3000
      }), false);

      /*
       * And a lease that has run out is reclaimable, which is what makes a
       * killed worker's job recoverable without anything noticing it died. The
       * reclaim issues a new token, so the original holder is fenced out --
       * tested by having it try to finalize afterwards.
       */
      const reclaimed = await store.claimScan({ now: T0 + 3000 + 61_000 });
      assert(reclaimed, 'an expired lease must be reclaimable');
      assert.strictEqual(reclaimed.scan.scanId, firstScanId);
      assert.notStrictEqual(reclaimed.claimOwner, claimed.claimOwner);
      await assert.rejects(
        store.finalizeScan({
          scanId: firstScanId, claimOwner: claimed.claimOwner,
          state: 'complete', coverage: 'complete', now: T0 + 65_000
        }),
        error => error.code === 'EXPOSURE_SCAN_NOT_OWNED',
        'a worker whose lease expired cannot finalize a job somebody else owns'
      );

      /* Two workers claiming at once get at most one scan between them. */
      await store.finalizeScan({
        scanId: firstScanId, claimOwner: reclaimed.claimOwner,
        state: 'canceled', coverage: 'unknown', skippedReason: 'canceled', now: T0 + 66_000
      });
      await store.requestScan(scanRequest({ idempotencyKey: 'idem-00000004', now: T0 + 67_000 }));
      const contenders = await Promise.all([
        store.claimScan({ now: T0 + 68_000 }),
        store.claimScan({ now: T0 + 68_000 }),
        store.claimScan({ now: T0 + 68_000 })
      ]);
      const winners = contenders.filter(Boolean);
      /*
       * One winner, and the reason is the predicate rather than the lock hint.
       * A second claimer that blocks on the row re-evaluates the qualifying
       * conditions when the first commits, and by then the scan is running
       * with a live lease -- so it no longer qualifies. `SKIP LOCKED` only
       * decides whether that claimer waits to be told no or moves on
       * immediately, which is why removing it does not make this fail.
       */
      assert.strictEqual(winners.length, 1, 'two processes must not own the same repository scan');
      assert.strictEqual(
        new Set(winners.map(item => item.claimOwner)).size, 1,
        'and one token, so there is one writer'
      );
      await store.finalizeScan({
        scanId: winners[0].scan.scanId, claimOwner: winners[0].claimOwner,
        state: 'canceled', coverage: 'unknown', skippedReason: 'canceled', now: T0 + 69_000
      });
    }

    /* ---- Observations are append-only ----------------------------------- */

    let baselineScanId = null;
    {
      const requested = await store.requestScan(scanRequest({
        idempotencyKey: 'idem-baseline-1', now: T0 + 100_000
      }));
      baselineScanId = requested.scan.scanId;
      const held = await claim(store, T0 + 101_000);

      const findings = [
        findingFixture('one', {
          occurrences: [{ line: 4, column: 11 }, { line: 9, column: 3 }],
          occurrenceCount: 2,
          verification: {
            state: 'verified', reason: 'identity-confirmed', adapter: 'github-user-token',
            subjectDigest: '0'.repeat(32),
            observedAt: new Date(T0 + 101_500).toISOString(),
            freshnessDeadline: new Date(T0 + 101_500 + 86_400_000).toISOString(),
            retryAfterMs: null
          }
        }),
        findingFixture('two', { rule: 'slack-token', placeholder: '<slack-token #1>' }),
        findingFixture('three', {
          occurrences: Array.from({ length: MAX_OCCURRENCES }, (_value, index) => ({ line: index + 1, column: 2 })),
          occurrenceCount: 400
        })
      ];
      const written = await store.recordObservations({
        scanId: baselineScanId, claimOwner: held.claimOwner, findings, now: T0 + 102_000
      });
      assert.deepStrictEqual({ ...written }, { recorded: 3, submitted: 3 });

      /* A retry writes nothing further and does not fail. */
      const retried = await store.recordObservations({
        scanId: baselineScanId, claimOwner: held.claimOwner, findings, now: T0 + 102_500
      });
      assert.strictEqual(retried.recorded, 0, 'an observation is written once');
      assert.strictEqual(retried.submitted, 3);

      const observations = await store.listObservations({ scope,
        scanId: baselineScanId, identityKey: IDENTITY, limit: 10
      });
      assert.strictEqual(observations.length, 3);
      const capped = observations.find(item => item.occurrenceCount === 400);
      assert.strictEqual(capped.occurrences.length, MAX_OCCURRENCES, 'the locations are bounded');
      assert.strictEqual(capped.truncated, true, 'and the row says the list was cut');

      const verified = observations.find(item => item.verification);
      assert.strictEqual(verified.verification.state, 'verified');
      assert.strictEqual(verified.verification.reason, 'identity-confirmed');
      assert.deepStrictEqual(
        verified.occurrences.map(item => [item.line, item.column]), [[4, 11], [9, 3]]
      );

      /* A finding must carry the versions its scan ran under. */
      await assert.rejects(
        store.recordObservations({
          scanId: baselineScanId, claimOwner: held.claimOwner,
          findings: [findingFixture('four', { rulesVersion: 2 })], now: T0 + 103_000
        }),
        error => error.code === 'EXPOSURE_FINDING_VERSION_MISMATCH'
      );

      /* A partially redacted placeholder is refused before it reaches SQL. */
      await assert.rejects(
        store.recordObservations({
          scanId: baselineScanId, claimOwner: held.claimOwner,
          findings: [findingFixture('five', { placeholder: `<${SECRET.slice(0, 8)}...>` })],
          now: T0 + 103_000
        }),
        /generated label/
      );

      /*
       * A count below its own list of locations. The schema refuses it too,
       * but refusing here says which field is wrong -- and a count that can
       * disagree with its locations is a count nothing downstream can read.
       */
      await assert.rejects(
        store.recordObservations({
          scanId: baselineScanId, claimOwner: held.claimOwner,
          findings: [findingFixture('seven', {
            occurrences: [{ line: 1, column: 1 }, { line: 2, column: 1 }], occurrenceCount: 1
          })],
          now: T0 + 103_000
        }),
        /count cannot be smaller/
      );

      /*
       * And the truncation flag is derived rather than accepted. A caller that
       * claimed a complete list while handing over a cut one would be telling
       * a reader they had seen everything.
       */
      {
        const lying = await store.recordObservations({
          scanId: baselineScanId, claimOwner: held.claimOwner,
          findings: [findingFixture('eight', {
            occurrences: [{ line: 1, column: 1 }], occurrenceCount: 9, truncated: false
          })],
          now: T0 + 103_500
        });
        assert.strictEqual(lying.recorded, 1);
        const written = (await store.listObservations({ scope,
          scanId: baselineScanId, identityKey: IDENTITY, limit: 50
        })).find(item => item.occurrenceCount === 9);
        assert.strictEqual(written.truncated, true, 'the store decides this, not the caller');
      }

      /* A location that is not a location is refused too. */
      for (const occurrences of [
        [{ line: 'const token = x', column: 1 }],
        [{ line: 0, column: 1 }],
        [{ line: 1, column: -4 }],
        []
      ]) {
        await assert.rejects(
          store.recordObservations({
            scanId: baselineScanId, claimOwner: held.claimOwner,
            findings: [findingFixture('six', { occurrences, occurrenceCount: occurrences.length || 1 })],
            now: T0 + 103_000
          }),
          error => error instanceof TypeError,
          JSON.stringify(occurrences)
        );
      }

      await store.finalizeScan({
        scanId: baselineScanId, claimOwner: held.claimOwner,
        state: 'complete', coverage: 'complete', filesScanned: 120, bytesScanned: 4096, now: T0 + 104_000
      });
    }

    /* ---- Nothing concludes a credential is gone without the evidence ---- */

    /*
     * Each of these runs a scan that is missing one of the three findings and
     * then asks for a conclusion. Every one must refuse with its own reason:
     * absence in a scan that was canceled, that was truncated, that ran under
     * different versions, or that looked at a different ref is an artefact of
     * the scan and not a fact about the repository.
     */
    async function scanMissingOne(overrides, finalize) {
      const requested = await store.requestScan(scanRequest({
        idempotencyKey: `idem-${crypto.randomBytes(5).toString('hex')}`,
        commitSha: SECOND_COMMIT,
        now: overrides.now,
        ...overrides.request
      }));
      const held = await claim(store, overrides.now + 100);
      const versions = {
        rulesVersion: (overrides.request && overrides.request.rulesVersion) || 1,
        engineVersion: (overrides.request && overrides.request.engineVersion) || 1,
        fingerprintKeyVersion: (overrides.request && overrides.request.fingerprintKeyVersion) || 1
      };
      await store.recordObservations({
        scanId: requested.scan.scanId,
        claimOwner: held.claimOwner,
        findings: ['one', 'two'].map(seed => findingFixture(seed, {
          ...versions,
          fingerprint: fingerprint(overrides.reseed ? `${seed}-v2` : seed),
          placeholder: seed === 'two' ? '<slack-token #1>' : '<github-token #1>',
          rule: seed === 'two' ? 'slack-token' : 'github-token'
        })),
        now: overrides.now + 200
      });
      await finalize(requested.scan.scanId, held.claimOwner);
      return requested.scan.scanId;
    }

    {
      let clock = T0 + 200_000;
      const refusals = [];

      /* Canceled. */
      const canceled = await scanMissingOne({ now: clock }, async (scanId, owner) => {
        await store.finalizeScan({
          scanId, claimOwner: owner, state: 'canceled', coverage: 'partial',
          skippedReason: 'canceled', parentScanId: baselineScanId, now: clock + 300
        });
      });
      refusals.push(['canceled', await store.concludeRemovedFromTree({
        scanId: canceled, identityKey: IDENTITY, now: clock + 400
      })]);
      clock += 10_000;

      /* Failed. */
      const failed = await scanMissingOne({ now: clock }, async (scanId, owner) => {
        await store.finalizeScan({
          scanId, claimOwner: owner, state: 'failed', coverage: 'unknown',
          skippedReason: 'transport-refused', parentScanId: baselineScanId, now: clock + 300
        });
      });
      refusals.push(['failed', await store.concludeRemovedFromTree({
        scanId: failed, identityKey: IDENTITY, now: clock + 400
      })]);
      clock += 10_000;

      /* Truncated: it finished, but it did not read everything. */
      const truncated = await scanMissingOne({ now: clock }, async (scanId, owner) => {
        await store.finalizeScan({
          scanId, claimOwner: owner, state: 'partial', coverage: 'partial',
          skippedReason: 'file-count-limit', parentScanId: baselineScanId, now: clock + 300
        });
      });
      refusals.push(['truncated', await store.concludeRemovedFromTree({
        scanId: truncated, identityKey: IDENTITY, now: clock + 400
      })]);
      clock += 10_000;

      /*
       * Finished cleanly, and still did not read everything.
       *
       * This is the combination worth a case of its own: state says how the
       * run ended and coverage says what it actually read, and they are
       * independent. A scan that walked the whole tree it was given but could
       * not decode nine files ended fine and saw less than all of it -- so it
       * is `complete` with `partial` coverage, and it is exactly as unable to
       * conclude that a credential is gone as a scan that crashed.
       */
      const incompleteCoverage = await scanMissingOne({ now: clock }, async (scanId, owner) => {
        await store.finalizeScan({
          scanId, claimOwner: owner, state: 'complete', coverage: 'partial',
          skippedReason: 'unreadable-files', parentScanId: baselineScanId, now: clock + 300
        });
      });
      refusals.push(['incomplete coverage', await store.concludeRemovedFromTree({
        scanId: incompleteCoverage, identityKey: IDENTITY, now: clock + 400
      })]);
      clock += 10_000;

      /* Complete, but with no recorded predecessor to compare against. */
      const orphan = await scanMissingOne({ now: clock }, async (scanId, owner) => {
        await store.finalizeScan({
          scanId, claimOwner: owner, state: 'complete', coverage: 'complete', now: clock + 300
        });
      });
      refusals.push(['no predecessor', await store.concludeRemovedFromTree({
        scanId: orphan, identityKey: IDENTITY, now: clock + 400
      })]);
      clock += 10_000;

      /* Complete, but a different ref: the comparison would be meaningless. */
      const otherRef = await scanMissingOne({
        now: clock, request: { refName: 'refs/heads/release' }
      }, async (scanId, owner) => {
        await store.finalizeScan({
          scanId, claimOwner: owner, state: 'complete', coverage: 'complete',
          parentScanId: baselineScanId, now: clock + 300
        });
      });
      refusals.push(['other ref', await store.concludeRemovedFromTree({
        scanId: otherRef, identityKey: IDENTITY, now: clock + 400
      })]);
      clock += 10_000;

      /*
       * Complete, same ref, but a rotated fingerprint key. This is the one
       * that matters most: every fingerprint changed, so every previous
       * finding is missing from this scan for a reason that has nothing to do
       * with the repository, and a diff would mark all of them resolved.
       */
      const rotated = await scanMissingOne({
        now: clock, reseed: true, request: { fingerprintKeyVersion: 2 }
      }, async (scanId, owner) => {
        await store.finalizeScan({
          scanId, claimOwner: owner, state: 'complete', coverage: 'complete',
          parentScanId: baselineScanId, now: clock + 300
        });
      });
      refusals.push(['rotated key', await store.concludeRemovedFromTree({
        scanId: rotated, identityKey: IDENTITY, now: clock + 400
      })]);
      clock += 10_000;

      assert.deepStrictEqual(refusals.map(([label, result]) => [label, result.concluded, result.removed]), [
        ['canceled', false, 0],
        ['failed', false, 0],
        ['truncated', false, 0],
        ['incomplete coverage', false, 0],
        ['no predecessor', false, 0],
        ['other ref', false, 0],
        ['rotated key', false, 0]
      ]);
      assert.deepStrictEqual(refusals.map(([, result]) => result.reason), [
        'scan-not-complete', 'scan-not-complete', 'scan-not-complete',
        'coverage-not-complete', 'no-comparable-predecessor', 'ref-lineage-mismatch',
        'incompatible-versions'
      ]);

      /* And nothing was touched by any of them. */
      const stillOpen = await store.listFindings({
        scope, identityKey: IDENTITY, dispositions: ['open'], limit: 50
      });
      assert.strictEqual(
        stillOpen.filter(item => item.fingerprintKeyVersion === 1).length, 4,
        'a refused conclusion must leave every finding exactly as it was'
      );

      /* Another identity cannot ask at all. */
      const denied = await store.concludeRemovedFromTree({
        scanId: baselineScanId, identityKey: OTHER_IDENTITY, now: clock
      });
      assert.deepStrictEqual({ ...denied }, { concluded: false, reason: 'scan-not-found', removed: 0 });
    }

    /* ---- The conclusion, when it is earned ------------------------------ */

    {
      const clock = T0 + 400_000;
      const complete = await scanMissingOne({ now: clock }, async (scanId, owner) => {
        await store.finalizeScan({
          scanId, claimOwner: owner, state: 'complete', coverage: 'complete',
          filesScanned: 120, bytesScanned: 4096, parentScanId: baselineScanId, now: clock + 300
        });
      });
      const concluded = await store.concludeRemovedFromTree({
        scanId: complete, identityKey: IDENTITY, now: clock + 400
      });
      assert.strictEqual(concluded.concluded, true);
      /*
       * Exactly the findings the baseline saw and this scan did not -- and no
       * others. `one` and `two` are in both trees and must be untouched, which
       * is the half of this that a conclusion marking everything resolved
       * would also satisfy if it were only counted.
       */
      assert.deepStrictEqual(
        [...concluded.fingerprints].sort(),
        [fingerprint('three'), fingerprint('eight')].sort()
      );
      assert.strictEqual(concluded.removed, 2);

      const removed = await store.listFindings({
        scope, identityKey: IDENTITY, dispositions: ['removed-from-tree'], limit: 50
      });
      assert.deepStrictEqual(
        removed.map(item => item.fingerprint).sort(),
        [fingerprint('three'), fingerprint('eight')].sort()
      );
      const stillThere = await store.listFindings({
        scope, identityKey: IDENTITY, dispositions: ['open'], limit: 50
      });
      assert.deepStrictEqual(
        stillThere.filter(item => item.fingerprintKeyVersion === 1).map(item => item.fingerprint).sort(),
        [fingerprint('one'), fingerprint('two')].sort(),
        'a credential still in the tree is still open'
      );
      for (const finding of removed) {
        assert.strictEqual(
          finding.dispositionBy, null,
          'a tree comparison has no actor, and recording one would invent an approval'
        );
      }
      /*
       * And the word is not "resolved". A credential absent from HEAD is still
       * in the repository's history, reachable by anybody with a clone -- which
       * is why no disposition in this schema says the exposure is over on the
       * strength of a tree comparison.
       */
      for (const finding of removed) assert.strictEqual(finding.disposition, 'removed-from-tree');

      /* Seeing it again is a statement that the removal claim was wrong, so it
         goes back to open rather than staying quietly removed. */
      const seenAgain = await store.requestScan(scanRequest({
        idempotencyKey: 'idem-seen-again', now: clock + 500_000
      }));
      const held = await claim(store, clock + 500_100);
      await store.recordObservations({
        scanId: seenAgain.scan.scanId, claimOwner: held.claimOwner,
        findings: [findingFixture('three')], now: clock + 500_200
      });
      await store.finalizeScan({
        scanId: seenAgain.scan.scanId, claimOwner: held.claimOwner,
        state: 'complete', coverage: 'complete', now: clock + 500_300
      });
      const reopened = await store.listFindings({
        scope, identityKey: IDENTITY, dispositions: ['open'], limit: 50
      });
      assert(
        reopened.some(item => item.fingerprint === fingerprint('three')),
        'a credential that is back in the tree is open again'
      );
    }

    /* ---- Dispositions a person or a provider set ------------------------ */

    {
      const now = T0 + 900_000;
      const rejected = await store.markCredentialRejected({
        scope, fingerprint: fingerprint('one'), identityKey: IDENTITY, now
      });
      assert.strictEqual(rejected.disposition, 'credential-rejected');
      assert.strictEqual(rejected.dispositionBy, null, 'the provider said no, not a person');

      const accepted = await store.acceptRisk({
        scope, fingerprint: fingerprint('two'), identityKey: IDENTITY, actor: 'alice', now
      });
      assert.strictEqual(accepted.disposition, 'accepted-risk');
      assert.strictEqual(accepted.dispositionBy, 'alice');

      /* A provider refusal does not overturn a person's decision. */
      const unchanged = await store.markCredentialRejected({
        scope, fingerprint: fingerprint('two'), identityKey: IDENTITY, now: now + 1000
      });
      assert.strictEqual(unchanged, null);
      const stillAccepted = await store.listFindings({
        scope, identityKey: IDENTITY, dispositions: ['accepted-risk'], limit: 10
      });
      assert.strictEqual(stillAccepted.length, 1);

      /* Neither reaches another identity's findings. */
      assert.strictEqual(await store.markCredentialRejected({
        scope, fingerprint: fingerprint('one'), identityKey: OTHER_IDENTITY, now
      }), null);
      assert.strictEqual(await store.acceptRisk({
        scope, fingerprint: fingerprint('one'), identityKey: OTHER_IDENTITY, actor: 'mallory', now
      }), null);
    }

    /* ---- The identity boundary is in the query, not after it ------------ */

    {
      assert.strictEqual(await store.getScan({ scope, scanId: baselineScanId, identityKey: OTHER_IDENTITY }), null);
      assert(await store.getScan({ scope, scanId: baselineScanId, identityKey: IDENTITY }));
      assert.deepStrictEqual(
        await store.listObservations({ scope, scanId: baselineScanId, identityKey: OTHER_IDENTITY, limit: 10 }),
        []
      );
      assert.deepStrictEqual(
        await store.listFindings({ scope, identityKey: OTHER_IDENTITY, limit: 10 }), []
      );
      /* Another repository under the same identity is a different list. */
      assert.deepStrictEqual(
        await store.listFindings({ scope: otherScope, identityKey: IDENTITY, limit: 10 }), []
      );
    }

    /* ---- Retention keeps the finding and ages out the measurement ------- */

    {
      const expiring = await store.requestScan(scanRequest({
        scope: otherScope, identityKey: IDENTITY, idempotencyKey: 'idem-expiring-1',
        now: T0 + 1_000_000, retainUntil: T0 + 1_000_500
      }));
      const held = await claim(store, T0 + 1_000_100);
      await store.recordObservations({
        scanId: expiring.scan.scanId, claimOwner: held.claimOwner,
        findings: [findingFixture('elsewhere')], now: T0 + 1_000_200
      });
      await store.finalizeScan({
        scanId: expiring.scan.scanId, claimOwner: held.claimOwner,
        state: 'complete', coverage: 'complete', now: T0 + 1_000_300
      });

      /* Not yet due: a sweep must not take an unexpired scan. */
      assert.strictEqual(await store.sweepExpiredScans({ now: T0 + 1_000_400, limit: 100 }), 0);

      const swept = await store.sweepExpiredScans({ now: T0 + 1_000_600, limit: 100 });
      assert.strictEqual(swept, 1);
      assert.strictEqual(
        await store.getScan({ scope, scanId: expiring.scan.scanId, identityKey: IDENTITY }), null
      );
      const survived = await store.listFindings({
        scope: otherScope, identityKey: IDENTITY, limit: 10
      });
      assert.strictEqual(
        survived.length, 1,
        'retention ages out what was seen where; that a credential was exposed is not forgotten'
      );
      /* Its observations went with the scan, by cascade. */
      const orphans = await pool.query(
        'SELECT count(*)::int AS total FROM nv_exposure_observations WHERE scan_id=$1',
        [expiring.scan.scanId]
      );
      assert.strictEqual(orphans.rows[0].total, 0);
    }

    /* ---- Verification attempts are history, not a column ---------------- */

    /*
     * The sequence is the point. "Verified live on Tuesday, rejected on
     * Friday" is what proves somebody's revocation worked; a single mutable
     * column would keep only the last answer and throw that away.
     */
    {
      const target = fingerprint('one');
      const base = T0 + 2_000_000;

      const live = await store.recordVerification({
        scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
        adapterVersion: 1, targetId: 'api.github.com', authorizationId: 'grant-1',
        record: {
          state: 'verified', reason: 'identity-confirmed', adapter: 'github-user-token',
          subjectDigest: '1'.repeat(32),
          observedAt: new Date(base).toISOString(),
          freshnessDeadline: new Date(base + 86_400_000).toISOString(),
          retryAfterMs: null
        }
      });
      assert.strictEqual(live.verification.state, 'verified');
      assert.strictEqual(live.verification.adapter, 'github-user-token');
      assert.strictEqual(live.verification.subjectDigest, '1'.repeat(32));
      assert.strictEqual(live.verification.requestedBy, 'alice');
      assert.strictEqual(
        live.finding.disposition, 'open',
        'a newly verified credential reopens the earlier machine rejection'
      );

      /* An unverifiable attempt never reached an account, so it names none. */
      const couldNotTell = await store.recordVerification({
        scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
        record: {
          state: 'unverifiable', reason: 'provider-throttled', adapter: 'github-user-token',
          subjectDigest: '2'.repeat(32),
          observedAt: new Date(base + 1000).toISOString(),
          retryAfterMs: 60_000
        }
      });
      assert.strictEqual(couldNotTell.verification.state, 'unverifiable');
      assert.strictEqual(
        couldNotTell.verification.subjectDigest, null,
        'an attempt that reached no account must not record one'
      );
      assert.strictEqual(couldNotTell.verification.retryAfterMs, 60_000);

      /*
       * And the provider saying no is the one answer that ends an exposure, so
       * it moves the finding in the same transaction that records it.
       */
      const refused = await store.recordVerification({
        scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
        record: {
          state: 'rejected', reason: 'credential-refused', adapter: 'github-user-token',
          observedAt: new Date(base + 2000).toISOString()
        }
      });
      assert.strictEqual(refused.verification.state, 'rejected');
      assert.strictEqual(refused.finding.disposition, 'credential-rejected');
      assert.strictEqual(
        refused.finding.dispositionBy, null,
        'the provider said no, not a person'
      );

      /* All three kept, newest first. */
      const history = await store.listVerifications({
        scope, identityKey: IDENTITY, fingerprint: target, limit: 10
      });
      assert.deepStrictEqual(
        history.map(item => item.state), ['rejected', 'unverifiable', 'verified'],
        'every attempt is kept, and the order is the story'
      );

      /* A default deadline is supplied rather than left open: an attempt that
         never goes stale would read as current forever. */
      assert(Date.parse(history[0].freshnessDeadline) > Date.parse(history[0].observedAt));
    }

    /*
     * A credential the tree no longer holds says so through a rejection that
     * a later live verdict overturns. The verdict is about the credential; it
     * says nothing about the tree, so it must not put the finding back in it.
     */
    {
      const target = fingerprint('eight');
      const before = await store.listFindings({ scope, identityKey: IDENTITY, dispositions: ['removed-from-tree'], limit: 50 });
      assert(before.some(item => item.fingerprint === target), 'the fixture must already be removed from the tree');
      const base = T0 + 2_050_000;
      const refused = await store.recordVerification({
        scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
        record: { state: 'rejected', reason: 'credential-refused', adapter: 'github-user-token', observedAt: new Date(base).toISOString() }
      });
      assert.strictEqual(refused.finding.disposition, 'credential-rejected');
      const live = await store.recordVerification({
        scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
        record: {
          state: 'verified', reason: 'identity-confirmed', adapter: 'github-user-token', subjectDigest: '3'.repeat(32),
          observedAt: new Date(base + 1000).toISOString(), freshnessDeadline: new Date(base + 86_400_000).toISOString(), retryAfterMs: null
        }
      });
      assert.strictEqual(live.finding.disposition, 'removed-from-tree',
        'a live credential that left the tree is live and still out of it, not back in it');
    }

    /* A person's decision is not overturned by a later provider answer. */
    {
      const target = fingerprint('two');
      const accepted = await store.listFindings({
        scope, identityKey: IDENTITY, dispositions: ['accepted-risk'], limit: 10
      });
      assert.strictEqual(accepted[0].fingerprint, target, 'the fixture must already be accepted');

      const refused = await store.recordVerification({
        scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
        record: {
          state: 'rejected', reason: 'credential-refused', adapter: 'slack-user-token',
          observedAt: new Date(T0 + 2_100_000).toISOString()
        }
      });
      assert.strictEqual(refused.verification.state, 'rejected', 'the attempt is still recorded');
      assert.strictEqual(
        refused.finding, null,
        'but an accepted risk is a person\'s decision and a provider does not overturn it'
      );
      const stillAccepted = await store.listFindings({
        scope, identityKey: IDENTITY, dispositions: ['accepted-risk'], limit: 10
      });
      assert.strictEqual(stillAccepted.length, 1);
    }

    /* The identity boundary, here as everywhere. */
    {
      const target = fingerprint('one');
      await assert.rejects(
        store.recordVerification({
          scope, identityKey: OTHER_IDENTITY, fingerprint: target, requestedBy: 'mallory',
          record: { state: 'verified', reason: 'identity-confirmed', adapter: 'github-user-token', observedAt: new Date(T0).toISOString() }
        }),
        error => error.code === 'EXPOSURE_FINDING_NOT_FOUND' && error.status === 404,
        'another identity cannot record an attempt against this finding'
      );
      assert.deepStrictEqual(
        await store.listVerifications({ scope, identityKey: OTHER_IDENTITY, fingerprint: target, limit: 10 }),
        []
      );
    }

    /* ---- Readability probes are history too ----------------------------- */

    /*
     * The same shape and one crucial difference: a probe never moves a
     * finding. "The anonymous role can read this table" and "this key still
     * works" are different facts, and a probe that changed a disposition would
     * be reporting the second on the evidence of the first.
     */
    {
      const target = fingerprint('one');
      const base = T0 + 2_200_000;
      const project = 'q'.repeat(20);

      const readable = await store.recordReadabilityProbe({
        scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
        authorizationId: 'probe-grant-1',
        record: {
          state: 'readable', reason: 'rows-visible',
          projectRef: project, relation: 'profiles', projection: ['id', 'email'],
          testedRole: 'anon', rowCount: 1,
          observedAt: new Date(base).toISOString()
        }
      });
      assert.strictEqual(readable.probe.state, 'readable');
      assert.strictEqual(readable.probe.rowCount, 1);
      assert.strictEqual(readable.probe.relation, 'profiles');
      assert.deepStrictEqual(
        readable.probe.projection, ['id', 'email'],
        'the question comes back in the order it was asked, because the grant was signed over that order'
      );
      /* A default deadline, and a shorter one than a verification's: a policy
         is a far more ordinary thing to change in an afternoon than a key. */
      assert(Date.parse(readable.probe.freshnessDeadline) > Date.parse(readable.probe.observedAt));
      assert(
        Date.parse(readable.probe.freshnessDeadline) - Date.parse(readable.probe.observedAt) <= 24 * 60 * 60 * 1000,
        'a readability answer goes stale sooner than a credential answer'
      );

      /* A refused shape never reached the network and is recorded anyway: it
         says this server was asked to probe something it will not probe. */
      const refusedShape = await store.recordReadabilityProbe({
        scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
        record: {
          state: 'unverifiable', reason: 'relation-refused',
          projectRef: project, relation: 'auth.users', projection: ['*'],
          rowCount: 0,
          observedAt: new Date(base + 1000).toISOString()
        }
      });
      assert.strictEqual(refusedShape.probe.state, 'unverifiable');
      assert.strictEqual(
        refusedShape.probe.relation, null,
        'a relation this server refuses to ask about is not stored as though it had been asked'
      );
      assert.deepStrictEqual(refusedShape.probe.projection, []);

      const denied = await store.recordReadabilityProbe({
        scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
        record: {
          state: 'denied', reason: 'access-denied-for-tested-request',
          projectRef: project, relation: 'profiles', projection: ['id'],
          testedRole: 'publishable', rowCount: 0,
          observedAt: new Date(base + 2000).toISOString()
        }
      });
      assert.strictEqual(denied.probe.testedRole, 'publishable');

      const history = await store.listReadabilityProbes({
        scope, identityKey: IDENTITY, fingerprint: target, limit: 10
      });
      assert.deepStrictEqual(
        history.map(item => item.state), ['denied', 'unverifiable', 'readable'],
        'every probe is kept, and the order is the story'
      );

      /* And the finding is exactly where it was. */
      const untouched = await store.listFindings({ scope, identityKey: IDENTITY, limit: 20 });
      assert.strictEqual(
        untouched.find(item => item.fingerprint === target).disposition, 'credential-rejected',
        'a probe moves no disposition: the provider answer above is still the only thing that did'
      );

      /* A record disagreeing with itself is refused here, not at the database:
         the constraint violation would be unreadable. */
      await assert.rejects(
        store.recordReadabilityProbe({
          scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
          record: {
            state: 'denied', reason: 'access-denied-for-tested-request',
            projectRef: project, relation: 'profiles', projection: ['id'],
            testedRole: 'anon', rowCount: 1,
            observedAt: new Date(base + 3000).toISOString()
          }
        }),
        /row count must agree with its state/
      );

      /* A service-role answer is not the anonymous role's and is not storable
         as one. */
      await assert.rejects(
        store.recordReadabilityProbe({
          scope, identityKey: IDENTITY, fingerprint: target, requestedBy: 'alice',
          record: {
            state: 'denied', reason: 'key-not-anonymous',
            projectRef: project, relation: 'profiles', projection: ['id'],
            testedRole: 'service-role', rowCount: 0,
            observedAt: new Date(base + 4000).toISOString()
          }
        }),
        /tested role must be the anonymous role/
      );

      /* The identity boundary, here as everywhere. */
      await assert.rejects(
        store.recordReadabilityProbe({
          scope, identityKey: OTHER_IDENTITY, fingerprint: target, requestedBy: 'mallory',
          record: {
            state: 'denied', reason: 'access-denied-for-tested-request',
            projectRef: project, relation: 'profiles', projection: ['id'],
            testedRole: 'anon', rowCount: 0,
            observedAt: new Date(base + 5000).toISOString()
          }
        }),
        error => error.code === 'EXPOSURE_FINDING_NOT_FOUND' && error.status === 404
      );
      assert.deepStrictEqual(
        await store.listReadabilityProbes({ scope, identityKey: OTHER_IDENTITY, fingerprint: target, limit: 10 }),
        []
      );
    }

    /* ---- The latest answers, for a list that does not forget ------------ */

    /*
     * A screen showing only what was asked in this session is a screen that
     * forgets, and making a week-old answer reappear by asking again would
     * mean using somebody's credential a second time to redisplay a fact
     * already recorded. So the list carries the latest of each kind, in two
     * queries rather than two per finding.
     */
    {
      const one = fingerprint('one');
      const two = fingerprint('two');
      const answers = await store.latestAnswers({
        scope, identityKey: IDENTITY, fingerprints: [one, two, fingerprint('three')]
      });

      /* The latest, not the first: three verifications were recorded against
         `one` above and the newest is the rejection. */
      assert.strictEqual(answers.verifications[one].state, 'rejected');
      assert.strictEqual(answers.verifications[two].state, 'rejected');
      /* And the latest probe, which was the denial rather than the readable
         answer that preceded it. */
      assert.strictEqual(answers.probes[one].state, 'denied');
      assert.strictEqual(
        answers.probes[two], undefined,
        'a finding nobody probed has no probe, rather than an invented one'
      );
      assert.strictEqual(
        answers.verifications[fingerprint('three')], undefined,
        'and a finding nobody asked about has neither'
      );

      /* The identity boundary is in the query, as everywhere else here. */
      const stranger = await store.latestAnswers({
        scope, identityKey: OTHER_IDENTITY, fingerprints: [one, two]
      });
      assert.deepStrictEqual(stranger.verifications, {});
      assert.deepStrictEqual(stranger.probes, {});

      /* An empty or unusable list asks nothing rather than asking for
         everything. */
      assert.deepStrictEqual(
        await store.latestAnswers({ scope, identityKey: IDENTITY, fingerprints: [] }),
        { verifications: {}, probes: {} }
      );
      assert.deepStrictEqual(
        await store.latestAnswers({ scope, identityKey: IDENTITY, fingerprints: ['not-a-digest', ''] }),
        { verifications: {}, probes: {} }
      );
    }

    /* ---- History, reports, and clearing -------------------------------- */

    /*
     * A reader looking back: every scan of this repository, newest first, each
     * with how many findings it recorded and what it did not read -- and a
     * report per scan that says which credentials, where. Then a clear that
     * takes all of it away for this person and nobody else.
     */
    {
      const historyScope = Object.freeze({ ...scope, repo: 'History' });
      const base = T0 + 3_000_000;
      const leftovers = await pool.query(
        `SELECT count(*)::int AS total FROM nv_exposure_scans WHERE state IN ('queued','running')`
      );
      assert.strictEqual(leftovers.rows[0].total, 0, 'this block claims scans, so nothing else may be waiting');

      async function runScan(identityKey, key, at, findings, counts) {
        const requested = await store.requestScan(scanRequest({
          scope: historyScope, identityKey, idempotencyKey: key, now: at
        }));
        const held = await claim(store, at + 1000);
        assert.strictEqual(held.scan.scanId, requested.scan.scanId);
        if (findings.length) {
          await store.recordObservations({ scanId: held.scan.scanId, claimOwner: held.claimOwner, findings, now: at + 2000 });
        }
        return store.finalizeScan({
          scanId: held.scan.scanId, claimOwner: held.claimOwner, now: at + 3000,
          state: 'partial', coverage: 'partial', skippedReason: 'unreadable-files',
          filesScanned: 7, bytesScanned: 700, ...counts
        });
      }

      const older = await runScan(IDENTITY, 'hist-00000001', base, [
        findingFixture('hist-a', { path: 'src/b.js' }),
        findingFixture('hist-b', { path: 'src/a.js', rule: 'slack-token', placeholder: '<slack-token #1>' })
      ], { filesTotal: 10, filesSkippedBinary: 2, filesSkippedOther: 1 });
      const newer = await runScan(IDENTITY, 'hist-00000002', base + 60_000, [
        /* The same credential, moved down the file since the older scan. */
        findingFixture('hist-a', { path: 'src/b.js', occurrences: [{ line: 12, column: 2 }] })
      ], { filesTotal: 9, filesSkippedBinary: 2, filesSkippedOther: 0 });
      /* Somebody else's scan of the same repository. */
      await runScan(OTHER_IDENTITY, 'hist-00000003', base + 120_000, [
        findingFixture('hist-other', { path: 'src/c.js' })
      ], {});

      /* The skip counts survive the round trip, and absent ones stay absent. */
      assert.strictEqual(older.filesTotal, 10);
      assert.strictEqual(older.filesSkippedBinary, 2);
      assert.strictEqual(older.filesSkippedOther, 1);

      const history = await store.listScans({ scope: historyScope, identityKey: IDENTITY, limit: 10 });
      assert.deepStrictEqual(
        history.map(item => item.scanId), [newer.scanId, older.scanId],
        'newest first, and only this identity\'s'
      );
      assert.deepStrictEqual(history.map(item => item.findingCount), [1, 2]);
      assert.strictEqual(history[1].filesSkippedBinary, 2);

      /* Paged from the last row seen, not by offset. */
      const firstPage = await store.listScans({ scope: historyScope, identityKey: IDENTITY, limit: 1 });
      assert.deepStrictEqual(firstPage.map(item => item.scanId), [newer.scanId]);
      const secondPage = await store.listScans({
        scope: historyScope, identityKey: IDENTITY, limit: 1,
        before: { createdAt: firstPage[0].createdAt, scanId: firstPage[0].scanId }
      });
      assert.deepStrictEqual(secondPage.map(item => item.scanId), [older.scanId]);

      /* A malformed cursor is the caller's mistake, not a server error. */
      for (const before of [
        { createdAt: 'yesterday-ish', scanId: firstPage[0].scanId },
        { createdAt: firstPage[0].createdAt, scanId: 'not-a-uuid' },
        { createdAt: firstPage[0].createdAt, scanId: "x' OR '1'='1" }
      ]) {
        await assert.rejects(
          store.listScans({ scope: historyScope, identityKey: IDENTITY, limit: 1, before }),
          error => error.code === 'EXPOSURE_CURSOR_INVALID' && error.status === 400,
          JSON.stringify(before)
        );
      }

      /* Rule counts for a history row, in one query. */
      const counts = await store.scanRuleCounts({
        scope: historyScope, identityKey: IDENTITY, scanIds: [older.scanId, newer.scanId]
      });
      const byScan = key => counts.filter(item => item.scanId === key)
        .map(item => `${item.rule}:${item.total}`).sort();
      assert.deepStrictEqual(byScan(older.scanId), ['github-token:1', 'slack-token:1']);
      assert.deepStrictEqual(byScan(newer.scanId), ['github-token:1']);

      /* A report: each observation with the finding it is about. */
      const report = await store.scanReport({ scope: historyScope, scanId: older.scanId, identityKey: IDENTITY, limit: 10 });
      assert.deepStrictEqual(report.map(item => item.finding.path), ['src/a.js', 'src/b.js'], 'ordered by file');
      assert.strictEqual(report[0].finding.rule, 'slack-token');
      assert.strictEqual(report[0].observation.fingerprint, report[0].finding.fingerprint);
      assert.deepStrictEqual(report[1].observation.occurrences.map(item => ({ ...item })), [{ line: 4, column: 11 }]);

      /*
       * Where each finding was last seen, for the list that is not a report:
       * the newest observation's lines, not the first ones, and nothing
       * invented for a finding no scan of this person's saw.
       */
      const lines = entry => entry.occurrences.map(item => ({ ...item }));
      const locations = await store.latestLocations({
        scope: historyScope, identityKey: IDENTITY,
        fingerprints: [fingerprint('hist-a'), fingerprint('hist-b'), fingerprint('hist-never'), 'not-a-digest']
      });
      assert.deepStrictEqual(lines(locations[fingerprint('hist-a')]), [{ line: 12, column: 2 }], 'the newest scan, not the first');
      assert.deepStrictEqual(lines(locations[fingerprint('hist-b')]), [{ line: 4, column: 11 }]);
      assert.strictEqual(locations[fingerprint('hist-a')].occurrenceCount, 1);
      assert.strictEqual(locations[fingerprint('hist-never')], undefined);
      assert.deepStrictEqual(
        { ...(await store.latestLocations({ scope: historyScope, identityKey: OTHER_IDENTITY, fingerprints: [fingerprint('hist-a')] })) },
        {},
        'another person never learns where somebody else\'s scan saw a credential'
      );
      assert.deepStrictEqual({ ...(await store.latestLocations({ scope: historyScope, identityKey: IDENTITY, fingerprints: [] })) }, {});

      /* The identity boundary, in all three. */
      assert.deepStrictEqual(
        (await store.listScans({ scope: historyScope, identityKey: OTHER_IDENTITY, limit: 10 })).map(item => item.findingCount),
        [1],
        'the other person sees only their own scan'
      );
      assert.deepStrictEqual(
        await store.scanReport({ scope: historyScope, scanId: older.scanId, identityKey: OTHER_IDENTITY, limit: 10 }), []
      );
      assert.deepStrictEqual(
        await store.scanRuleCounts({ scope: historyScope, identityKey: OTHER_IDENTITY, scanIds: [older.scanId] }), []
      );

      /* Evidence attached to a finding, so the clear can be seen to take it. */
      await store.recordVerification({
        scope: historyScope, identityKey: IDENTITY, fingerprint: fingerprint('hist-a'), requestedBy: 'alice',
        record: { state: 'unverifiable', reason: 'no-adapter', observedAt: new Date(base + 200_000).toISOString() }
      });

      /* Refused while a scan is queued: clearing under it would make results
         reappear a minute later. */
      const pending = await store.requestScan(scanRequest({
        scope: historyScope, identityKey: IDENTITY, idempotencyKey: 'hist-00000004', now: base + 300_000
      }));
      await assert.rejects(
        store.clearHistory({ scope: historyScope, identityKey: IDENTITY }),
        error => error.code === 'EXPOSURE_SCAN_ACTIVE' && error.status === 409
      );
      assert.strictEqual(
        (await store.listScans({ scope: historyScope, identityKey: IDENTITY, limit: 10 })).length, 3,
        'a refused clear removes nothing'
      );
      await store.cancelScan({ scope: historyScope, scanId: pending.scan.scanId, identityKey: IDENTITY, now: base + 301_000 });

      const cleared = await store.clearHistory({ scope: historyScope, identityKey: IDENTITY });
      assert.deepStrictEqual({ ...cleared }, { scans: 3, findings: 2 });
      assert.deepStrictEqual(await store.listScans({ scope: historyScope, identityKey: IDENTITY, limit: 10 }), []);
      assert.deepStrictEqual(await store.listFindings({ scope: historyScope, identityKey: IDENTITY, limit: 10 }), []);
      assert.deepStrictEqual(
        await store.listVerifications({ scope: historyScope, identityKey: IDENTITY, fingerprint: fingerprint('hist-a'), limit: 10 }),
        [],
        'the evidence attached to a finding leaves with it'
      );
      const orphaned = await pool.query(
        `SELECT count(*)::int AS total FROM nv_exposure_observations WHERE scan_id = ANY($1::uuid[])`,
        [[older.scanId, newer.scanId]]
      );
      assert.strictEqual(orphaned.rows[0].total, 0, 'observations went with their scans');

      /* Nobody else's history moved, in this repository or any other. */
      assert.strictEqual((await store.listScans({ scope: historyScope, identityKey: OTHER_IDENTITY, limit: 10 })).length, 1);
      assert.strictEqual((await store.listFindings({ scope: historyScope, identityKey: OTHER_IDENTITY, limit: 10 })).length, 1);
      assert((await store.listFindings({ scope, identityKey: IDENTITY, limit: 50 })).length > 0, 'another repository is untouched');

      /* A second clear has nothing left to take, and says so. */
      assert.deepStrictEqual({ ...(await store.clearHistory({ scope: historyScope, identityKey: IDENTITY })) }, { scans: 0, findings: 0 });
    }

    /* ---- History scans, merged sightings, and the current generation ----- */

    /*
     * A history scan records where a credential is: in the tree, in the commit
     * that added it, or both. The two sightings of one credential in one scan
     * are one observation -- in the tree, with the tree's lines, and with the
     * earliest introduction -- and a credential only in history must say which
     * commit introduced it.
     */
    {
      const deepScope = Object.freeze({ ...scope, repo: 'Deep' });
      const base = T0 + 5_000_000;
      const INTRODUCED = '1'.repeat(40);
      const LATER = '2'.repeat(40);
      async function historyScan(key, at, commitSha, writes, finalize = {}) {
        const requested = await store.requestScan(scanRequest({
          scope: deepScope, identityKey: IDENTITY, idempotencyKey: key, now: at, commitSha, scanMode: 'history'
        }));
        const held = await claim(store, at + 1000);
        assert.strictEqual(held.scan.scanId, requested.scan.scanId);
        assert.strictEqual(held.scan.scanMode, 'history');
        for (const findings of writes) {
          await store.recordObservations({ scanId: held.scan.scanId, claimOwner: held.claimOwner, findings, now: at + 2000 });
        }
        const done = await store.finalizeScan({
          scanId: held.scan.scanId, claimOwner: held.claimOwner, now: at + 3000,
          state: 'complete', coverage: 'complete', filesScanned: 3, bytesScanned: 30,
          commitsTotal: 5, commitsScanned: 5, commitsSkipped: 0, archivesScanned: 1, archiveMembersScanned: 4,
          ...finalize
        });
        return { requested: requested.scan, done };
      }

      const inTree = findingFixture('deep-a', { path: 'src/a.js', occurrences: [{ line: 30, column: 5 }], inTree: true });
      const inHistory = findingFixture('deep-a', {
        path: 'src/a.js', occurrences: [{ line: 3, column: 5 }], inTree: false,
        introducedCommit: INTRODUCED, introducedAt: new Date(base - 86_400_000).toISOString()
      });
      const historyOnly = findingFixture('deep-b', {
        path: 'old/secrets.env', occurrences: [{ line: 1, column: 1 }], inTree: false,
        introducedCommit: INTRODUCED, introducedAt: new Date(base - 86_400_000).toISOString(), decodedFrom: 'base64'
      });
      const again = findingFixture('deep-b', {
        path: 'old/secrets.env', occurrences: [{ line: 9, column: 1 }], inTree: false,
        introducedCommit: LATER, introducedAt: new Date(base).toISOString()
      });
      const first = await historyScan('deep-00000001', base, COMMIT, [[inTree], [inHistory, historyOnly], [again]]);
      assert.strictEqual(first.requested.historyBaseCommit, null, 'nothing to start from yet');
      assert.strictEqual(first.done.commitsScanned, 5);
      assert.strictEqual(first.done.archiveMembersScanned, 4);

      const report = await store.scanReport({ scope: deepScope, scanId: first.done.scanId, identityKey: IDENTITY, limit: 10 });
      const byPath = Object.fromEntries(report.map(item => [item.finding.path, item.observation]));
      const merged = byPath['src/a.js'];
      assert.strictEqual(merged.inTree, true, 'seen in the tree and in history is in the tree');
      assert.deepStrictEqual(merged.occurrences.map(item => ({ ...item })), [{ line: 30, column: 5 }], 'with the tree\'s lines');
      assert.strictEqual(merged.introducedCommit, INTRODUCED, 'and the commit that introduced it');
      assert.strictEqual(merged.historyCommits, 1);
      const past = byPath['old/secrets.env'];
      assert.strictEqual(past.inTree, false);
      assert.strictEqual(past.introducedCommit, INTRODUCED, 'the earliest introduction is kept');
      assert.strictEqual(past.historyCommits, 2, 'added twice in history');
      assert.strictEqual(past.decodedFrom, 'base64');
      assert.deepStrictEqual(past.occurrences.map(item => ({ ...item })), [{ line: 1, column: 1 }]);

      /* Read back at the commit it can be found at. */
      const findingA = await store.getFinding({ scope: deepScope, identityKey: IDENTITY, fingerprint: fingerprint('deep-a') });
      const findingB = await store.getFinding({ scope: deepScope, identityKey: IDENTITY, fingerprint: fingerprint('deep-b') });
      assert.strictEqual(findingA.commit, COMMIT, 'a credential in the tree is read back from the tree, not from where it began');
      assert.strictEqual(findingB.commit, INTRODUCED, 'one only in history is read back where it was added');

      const located = await store.latestLocations({ scope: deepScope, identityKey: IDENTITY, fingerprints: [fingerprint('deep-b')] });
      assert.strictEqual(located[fingerprint('deep-b')].inTree, false);
      assert.strictEqual(located[fingerprint('deep-b')].introducedCommit, INTRODUCED);

      /* Nowhere is not a place: a finding out of the tree must name its commit. */
      const lonely = await store.requestScan(scanRequest({ scope: deepScope, identityKey: IDENTITY, idempotencyKey: 'deep-00000009', now: base + 50_000, scanMode: 'history' }));
      const heldLonely = await claim(store, base + 51_000);
      await assert.rejects(
        store.recordObservations({ scanId: heldLonely.scan.scanId, claimOwner: heldLonely.claimOwner, now: base + 52_000,
          findings: [findingFixture('deep-c', { inTree: false })] }),
        /must name the commit/
      );
      await assert.rejects(
        store.recordObservations({ scanId: heldLonely.scan.scanId, claimOwner: heldLonely.claimOwner, now: base + 52_000,
          findings: [findingFixture('deep-c', { decodedFrom: 'rot13' })] }),
        /Decoding/
      );
      await store.finalizeScan({ scanId: heldLonely.scan.scanId, claimOwner: heldLonely.claimOwner, now: base + 53_000, state: 'failed', coverage: 'unknown' });
      await assert.rejects(
        pool.query(`UPDATE nv_exposure_observations SET in_tree=false, introduced_commit=NULL, history_commits=NULL WHERE scan_id=$1`, [first.done.scanId]),
        /presence_check/, 'the schema refuses a finding that is nowhere'
      );

      /* The next history scan of the same ref starts where this one finished. */
      const second = await historyScan('deep-00000002', base + 100_000, 'd'.repeat(40), []);
      assert.strictEqual(second.requested.historyBaseCommit, COMMIT);
      /* A tree scan never has one, and another person's history is not a starting point. */
      const tree = await store.requestScan(scanRequest({ scope: deepScope, identityKey: IDENTITY, idempotencyKey: 'deep-00000003', now: base + 200_000 }));
      assert.strictEqual(tree.scan.scanMode, 'tree');
      assert.strictEqual(tree.scan.historyBaseCommit, null);
      await store.cancelScan({ scope: deepScope, scanId: tree.scan.scanId, identityKey: IDENTITY, now: base + 200_500 });
      const stranger = await store.requestScan(scanRequest({ scope: deepScope, identityKey: OTHER_IDENTITY, idempotencyKey: 'deep-00000004', now: base + 300_000, scanMode: 'history' }));
      assert.strictEqual(stranger.scan.historyBaseCommit, null);
      await store.cancelScan({ scope: deepScope, scanId: stranger.scan.scanId, identityKey: OTHER_IDENTITY, now: base + 300_500 });
      await assert.rejects(store.requestScan(scanRequest({ scope: deepScope, identityKey: IDENTITY, idempotencyKey: 'deep-00000005', scanMode: 'everything' })), /Scan mode/);

      /*
       * The list is the current generation. A finding recorded under older
       * rules stays on the screen until a scan under the new rules finishes,
       * and then it is not shown twice.
       */
      await pool.query(
        `UPDATE nv_exposure_findings SET rules_version=rules_version + 1 WHERE repo_name='Deep' AND fingerprint=$1`,
        [fingerprint('deep-a')]
      );
      const current = await store.listFindings({ scope: deepScope, identityKey: IDENTITY, limit: 50, currentGeneration: true });
      assert.deepStrictEqual(current.map(item => item.fingerprint), [fingerprint('deep-b')],
        'a finding from an older generation is not listed beside the newer scan');
      const everything = await store.listFindings({ scope: deepScope, identityKey: IDENTITY, limit: 50 });
      assert.strictEqual(everything.length, 2, 'every generation is still there for anything that asks for all of it');
      await store.clearHistory({ scope: deepScope, identityKey: IDENTITY });
      await store.clearHistory({ scope: deepScope, identityKey: OTHER_IDENTITY });
    }

    /* ---- The workspace summary the overview scores ---------------------- */

    /*
     * The overview's leaked-credential reading. Counts and rule names only;
     * the newest finished scan per repository decides the generation; only
     * findings still exposed are counted -- `removed-from-tree` included,
     * because it is still in history -- and nothing another identity scanned,
     * nothing a failed scan saw, and nothing a person accepted is counted.
     */
    {
      const clock = T0 + 5_000_000;
      const alpha = Object.freeze({ ...scope, repo: 'PostureAlpha' });
      const beta = Object.freeze({ ...scope, repo: 'PostureBeta' });
      const gamma = Object.freeze({ ...scope, repo: 'PostureGamma' });
      const finish = async (target, identity, key, at, findings, state = 'complete') => {
        const requested = await store.requestScan(scanRequest({ scope: target, identityKey: identity, idempotencyKey: key, now: at }));
        const held = await claim(store, at + 10);
        assert.strictEqual(held.scan.scanId, requested.scan.scanId, 'the summary fixture must claim its own scan');
        if (findings.length) {
          await store.recordObservations({ scanId: held.scan.scanId, claimOwner: held.claimOwner, now: at + 20, findings });
        }
        await store.finalizeScan({
          scanId: held.scan.scanId, claimOwner: held.claimOwner, now: at + 30,
          state, coverage: state === 'complete' ? 'complete' : state === 'partial' ? 'partial' : 'unknown'
        });
        return held.scan.scanId;
      };
      await finish(alpha, IDENTITY, 'posture-00000001', clock, [
        findingFixture('posture-a1', { rule: 'aws-access-key' }),
        findingFixture('posture-a2', { rule: 'aws-access-key' }),
        findingFixture('posture-a3', { rule: 'slack-webhook' }),
        findingFixture('posture-a4', { rule: 'github-token' })
      ]);
      await store.acceptRisk({ scope: alpha, fingerprint: fingerprint('posture-a4'), identityKey: IDENTITY, actor: 'alice', now: clock + 100 });
      await pool.query(
        `UPDATE nv_exposure_findings SET disposition='removed-from-tree', disposition_at=$2
          WHERE repo_name='PostureAlpha' AND fingerprint=$1`,
        [fingerprint('posture-a3'), new Date(clock + 200)]
      );
      await finish(beta, IDENTITY, 'posture-00000002', clock + 1000, [], 'partial');
      await finish(gamma, IDENTITY, 'posture-00000003', clock + 2000, [findingFixture('posture-g1')], 'failed');
      await finish(gamma, OTHER_IDENTITY, 'posture-00000004', clock + 3000, [findingFixture('posture-g2')]);

      const rows = await store.workspaceSummary({ provider: 'github', authority: 'github.com', identityKey: IDENTITY });
      const mine = rows.filter(row => /^Posture/.test(row.repo));
      assert.deepStrictEqual(
        mine.map(row => [row.repo, row.state, row.rule, row.count]),
        [
          ['PostureAlpha', 'complete', 'aws-access-key', 2],
          ['PostureAlpha', 'complete', 'slack-webhook', 1],
          ['PostureBeta', 'partial', null, 0]
        ],
        'the summary counts exposed findings of each repository\'s newest finished scan, and nothing else'
      );
      for (const row of mine) {
        assert.deepStrictEqual(Object.keys(row).sort(), ['count', 'finishedAt', 'owner', 'repo', 'rule', 'state'],
          'a summary row carries counts and names, never a path or a placeholder');
      }
      const theirs = await store.workspaceSummary({ provider: 'github', authority: 'github.com', identityKey: OTHER_IDENTITY });
      assert.deepStrictEqual(theirs.filter(row => /^Posture/.test(row.repo)).map(row => [row.repo, row.count]), [['PostureGamma', 1]],
        'another identity sees its own scans and nobody else\'s');
      assert.deepStrictEqual(
        await store.workspaceSummary({ provider: 'github', authority: 'gitlab.com', identityKey: IDENTITY }), [],
        'another provider authority is another workspace'
      );
      await assert.rejects(store.workspaceSummary({ provider: 'github', authority: 'github.com', identityKey: 'nope' }), /sha-256/);

      /*
       * The same scans, as a weekly series for the Overview. Every finding of
       * the newest scan arrived when it was first observed, whatever became of
       * it; only a credential the provider rejected is fixed -- removed from
       * the tree is not, its history still holds it -- and an accepted risk
       * is counted as one. A failed scan and another identity's scan add
       * nothing.
       */
      const DAY = 24 * 60 * 60 * 1000;
      const TREND = 'e'.repeat(64);
      const delta = Object.freeze({ ...scope, repo: 'PostureDelta' });
      const epsilon = Object.freeze({ ...scope, repo: 'PostureEpsilon' });
      await finish(delta, TREND, 'posture-00000005', clock, [
        findingFixture('posture-d1', { rule: 'aws-access-key' }),
        findingFixture('posture-d2', { rule: 'aws-access-key' }),
        findingFixture('posture-d3', { rule: 'slack-webhook' }),
        findingFixture('posture-d4', { rule: 'github-token' })
      ]);
      await store.acceptRisk({ scope: delta, fingerprint: fingerprint('posture-d4'), identityKey: TREND, actor: 'alice', now: clock + 100 });
      await pool.query(
        `UPDATE nv_exposure_findings SET disposition='removed-from-tree', disposition_at=$2
          WHERE repo_name='PostureDelta' AND fingerprint=$1`,
        [fingerprint('posture-d3'), new Date(clock + 200)]
      );
      await finish(epsilon, TREND, 'posture-00000006', clock + 2000, [findingFixture('posture-e1')], 'failed');
      await finish(epsilon, OTHER_IDENTITY, 'posture-00000007', clock + 3000, [findingFixture('posture-e2')]);
      const trend = input => store.workspaceTrend({ provider: 'github', authority: 'github.com', identityKey: TREND, weeks: 12, ...input });
      const before = await trend({ now: clock + DAY });
      assert.deepStrictEqual(JSON.parse(JSON.stringify(before)), {
        weeks: 12, opened: [{ weeksAgo: 0, count: 4 }], fixed: [], accepted: 1
      }, 'four arrived this week, none is fixed, one is an accepted risk, and the failed scan adds nothing');
      await pool.query(
        `UPDATE nv_exposure_findings SET disposition='credential-rejected', disposition_at=$2
          WHERE repo_name='PostureDelta' AND fingerprint=$1`,
        [fingerprint('posture-d2'), new Date(clock + 300)]
      );
      const rejected = await trend({ now: clock + 8 * DAY });
      assert.deepStrictEqual(JSON.parse(JSON.stringify(rejected.opened)), [{ weeksAgo: 1, count: 4 }],
        'a week on, the same arrivals sit one window back');
      assert.deepStrictEqual(JSON.parse(JSON.stringify(rejected.fixed)), [{ weeksAgo: 1, count: 1 }],
        'a credential the provider rejected is the one fixed; removed from the tree is not');
      assert.deepStrictEqual(JSON.parse(JSON.stringify((await trend({ now: clock + 100 * DAY })).opened)), [],
        'arrivals older than the window are not in it');
      assert.deepStrictEqual(JSON.parse(JSON.stringify((await trend({ now: clock - DAY })).opened)), [],
        'nothing observed after the moment asked about is counted');
      /*
       * The inbox's leaked credentials: what is not over -- open, removed from
       * the tree (still in history) and accepted -- and not the credential the
       * provider rejected, nor what a failed scan saw.
       */
      const listed = await store.workspaceFindings({ provider: 'github', authority: 'github.com', identityKey: TREND });
      assert.strictEqual(listed.truncated, false);
      assert.deepStrictEqual(listed.findings.map(item => [item.scope.repo, item.disposition]).sort(), [
        ['PostureDelta', 'accepted-risk'], ['PostureDelta', 'open'], ['PostureDelta', 'removed-from-tree']
      ], 'every finding that is not over, from the newest finished scan, and nothing else');
      const bounded = await store.workspaceFindings({ provider: 'github', authority: 'github.com', identityKey: TREND, limit: 1 });
      assert.deepStrictEqual([bounded.findings.length, bounded.truncated], [1, true], 'a bounded list says it was bounded');
      assert.deepStrictEqual((await store.workspaceFindings({ provider: 'github', authority: 'github.com', identityKey: OTHER_IDENTITY }))
        .findings.filter(item => /^Posture/.test(item.scope.repo)).map(item => item.scope.repo).sort(), ['PostureEpsilon', 'PostureGamma'],
      'another identity lists its own scans and nobody else\'s');
      await assert.rejects(store.workspaceFindings({ provider: 'github', authority: 'github.com', identityKey: 'nope' }), /sha-256/);
      for (const [target, identity] of [[delta, TREND], [epsilon, TREND], [epsilon, OTHER_IDENTITY]]) {
        await store.clearHistory({ scope: target, identityKey: identity });
      }
      await assert.rejects(store.workspaceTrend({ provider: 'github', authority: 'github.com', identityKey: 'nope' }), /sha-256/);
      for (const [target, identity] of [[alpha, IDENTITY], [beta, IDENTITY], [gamma, IDENTITY], [gamma, OTHER_IDENTITY]]) {
        await store.clearHistory({ scope: target, identityKey: identity });
      }
    }

    /* ---- The attempt table holds no credential either ------------------- */

    /* ---- No row, anywhere, can carry a credential ----------------------- */

    /*
     * The strong version of the claim: every value in every column of every
     * one of the three tables, dumped as text, searched for the synthetic
     * credential and for slices of it. Column names prove nothing -- this is
     * the whole table.
     */
    {
      const tables = ['nv_exposure_scans', 'nv_exposure_findings', 'nv_exposure_observations', 'nv_exposure_verifications', 'nv_exposure_readability_probes'];
      let cellsExamined = 0;
      for (const table of tables) {
        const dumped = await pool.query(`SELECT to_jsonb(row) AS row FROM ${table} AS row`);
        assert(dumped.rows.length > 0, `${table} must have rows for this sweep to mean anything`);
        for (const { row } of dumped.rows) {
          for (const [column, value] of Object.entries(row)) {
            cellsExamined += 1;
            const rendered = value == null ? '' : String(value);
            for (const probe of [SECRET, SECRET.slice(0, 12), SECRET.slice(4, 24), 'BEGIN PRIVATE KEY']) {
              assert.strictEqual(
                rendered.includes(probe), false,
                `${table}.${column} carries credential material: ${rendered.slice(0, 80)}`
              );
            }
          }
        }
      }
      assert(cellsExamined > 100, `the sweep must actually have examined rows: ${cellsExamined}`);

      /*
       * And the columns that could hold one are typed so that they cannot.
       * An integer array is the claim the schema makes rather than the
       * serializer -- so it is asserted as a type, against the live catalog.
       */
      const types = await pool.query(
        `SELECT table_name, column_name, data_type
           FROM information_schema.columns
          WHERE table_name LIKE 'nv_exposure%'
          ORDER BY table_name, column_name`
      );
      const typeOf = new Map(types.rows.map(row => [`${row.table_name}.${row.column_name}`, row.data_type]));
      assert.strictEqual(typeOf.get('nv_exposure_observations.occurrence_lines'), 'ARRAY');
      assert.strictEqual(typeOf.get('nv_exposure_observations.occurrence_columns'), 'ARRAY');
      const elements = await pool.query(
        `SELECT column_name, element_types.data_type AS element_type
           FROM information_schema.columns AS columns
           JOIN information_schema.element_types
             ON columns.dtd_identifier = element_types.collection_type_identifier
            AND element_types.object_name = columns.table_name
          WHERE columns.table_name='nv_exposure_observations'`
      );
      for (const row of elements.rows) {
        assert.strictEqual(row.element_type, 'integer', `${row.column_name} must be integers`);
      }

      /* No text column exists that a file's contents could be written to. */
      const textColumns = types.rows
        .filter(row => row.data_type === 'text')
        .map(row => `${row.table_name}.${row.column_name}`);
      const unbounded = [];
      /*
       * Every migration that defines one of these tables, not just the first.
       * The column list comes from the live catalog and spans all of them, so
       * reading one file made a column added later look unconstrained -- which
       * is how this check would have decayed into noise the moment somebody
       * added a table.
       */
      const sql = require('fs').readdirSync(DIRECTORY)
        .filter(file => /^\d+_exposure_.*\.sql$/.test(file))
        .sort()
        .map(file => require('fs').readFileSync(path.join(DIRECTORY, file), 'utf8'))
        .join('\n');
      for (const column of textColumns) {
        const name = column.split('.')[1];
        const constrained = new RegExp(`${name} text[^,]*CHECK`, 's').test(sql)
          || new RegExp(`CHECK \\(${name} `, 's').test(sql)
          || new RegExp(`CHECK \\(length\\(${name}\\)`, 's').test(sql)
          || new RegExp(`${name} IS NULL OR`, 's').test(sql);
        if (!constrained) unbounded.push(column);
      }
      assert.deepStrictEqual(
        unbounded, [],
        'every text column must be bounded or shape-constrained, or it is somewhere a file could be stored'
      );
    }

    await require('./fixtures/exposure-store-hardening-cases')(pool);

    /*
     * The session a scan reads through, resolved when the scan runs (Quasar's
     * resolveExposureSession): the identity comes from the scan's own row,
     * for the repository that row names; a live session of that identity is
     * used only when it holds the very account that asked for the scan, not
     * merely one sharing its identity; and resolving writes nothing, so the
     * token it hands back never reaches a row and outlives the consent behind it.
     */
    {
      const { resolveExposureSession } = require('../apps/api/src/modules/quasar/index.ts');
      const requested = await store.requestScan(scanRequest({ idempotencyKey: 'session-resolve-01' }));
      const scanId = requested.scan.scanId;
      const sessionOf = accounts => JSON.stringify({ accounts: accounts.map(login => ({ login, provider: 'github', token: `token-of-${login}`, identityKey: IDENTITY })) });
      /* A session row carries only a scope a principal owns: the scan's identity is one. */
      await require('./helpers/bound-account').ownedScope(pool, IDENTITY);
      await pool.query(
        `INSERT INTO nv_sessions (sid, data, identity_keys, principal_ids, updated) VALUES
           ('resolve-alice', $1, ARRAY[$3]::text[], ${require('./helpers/bound-account').namedOwners(4)}, now() - interval '1 minute'),
           ('resolve-bob', $2, ARRAY[$3]::text[], ${require('./helpers/bound-account').namedOwners(4)}, now())`,
        [sessionOf(['alice']), sessionOf(['bob']), IDENTITY, [IDENTITY]]
      );
      const statements = [];
      const recorded = { query: (text, values) => { statements.push(String(text).trim().split(/\s+/)[0].toUpperCase()); return pool.query(text, values); } };
      const resolve = (input, options = {}) => resolveExposureSession(input, {
        pool: recorded, unseal: data => JSON.parse(data), identityKey: account => account.identityKey, providerAuthority: () => 'github.com',
        resolveAccount: async account => ({ resolved: account.login, token: account.token }),
        alphaEnabled: Boolean(options.alpha), readAlphaSession: async () => { throw new Error('no alpha here'); },
        readOwnedSession: async () => { throw new Error('no alpha here'); }, repositoryAllowed: () => true
      });
      assert.deepStrictEqual(await resolve({ scope, scanId, requestedBy: 'alice' }), { resolved: 'alice', token: 'token-of-alice' },
        'the session of the account that asked, though another sharing its identity was used more recently');
      assert.strictEqual(await resolve({ scope, scanId, requestedBy: 'carol' }), null, 'nobody else\'s, however they share the identity');
      assert.strictEqual(await resolve({ scope: otherScope, scanId, requestedBy: 'alice' }), null, 'and only for the repository the scan names');
      assert.strictEqual(await resolve({ scope, scanId, requestedBy: 'alice' }, { alpha: true }), null, 'in the alpha, only a scan a tester asked for');
      assert.deepStrictEqual([...new Set(statements)], ['SELECT'], 'resolving reads and writes nothing');
      await pool.query("DELETE FROM nv_sessions WHERE sid IN ('resolve-alice', 'resolve-bob')");
    }

    const review = require('./fixtures/exposure-review-cases');
    const reviewDatabase = scratchName();
    await withClient(ADMIN_URL, client => client.query(`CREATE DATABASE ${reviewDatabase}`));
    const reviewUrl = urlForDatabase(ADMIN_URL, reviewDatabase);
    const reviewPool = new Pool({ connectionString: reviewUrl, max: 4 });
    try {
      await withClient(reviewUrl, client => runMigrations(client, { directory: DIRECTORY }));
      await review.checkStoreBoundaries(reviewPool);
      await withClient(reviewUrl, review.checkLegacyUpgrade);
    } finally {
      reviewPool.on('error', () => {});
      await reviewPool.end();
      await withClient(ADMIN_URL, client => client.query(`DROP DATABASE IF EXISTS ${reviewDatabase} WITH (FORCE)`));
    }
    console.log('exposure store tests passed');
  } finally {
    /*
     * pool.end() resolves once its clients are handed back, not once their
     * sockets have closed, so the forced drop below can still reach one that is
     * on its way out. That termination is the teardown working, not a failure.
     */
    pool.on('error', () => {});
    await pool.end();
    await withClient(ADMIN_URL, client => client.query(`DROP DATABASE IF EXISTS ${databaseName} WITH (FORCE)`));
  }
})().catch(error => {
  console.error(error && error.stack || error);
  process.exitCode = 1;
});

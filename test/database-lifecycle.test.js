'use strict';
/*
 * The database lifecycle (apps/api/src/platform/persistence/database-lifecycle.ts):
 * one pool, one shared initialization, the backoff after a failure, the
 * generation that keeps a late success from undoing an invalidation, what the
 * readiness probe publishes, the upkeep a ready store is given once, and the
 * asking at start that readies it with nobody there.
 *
 * Every database operation is a deferred the test settles itself, the clock
 * is the test's, and the timers and the console are recorded.
 */
const assert = require('assert');
const path = require('path');
const { createDatabaseLifecycle, readyAtStart } = require('../apps/api/src/platform/persistence/database-lifecycle.ts');
const { MigrationMismatchError } = require('../apps/api/src/platform/persistence/migrations.ts');
const { createDatabasePool, DATABASE_BUDGETS, BACKGROUND_BUDGETS, CONNECTIONS_AN_INSTANCE } = require('../apps/api/src/platform/persistence/database-pool.ts');
const { retentionRules, sweep, RETENTION_BATCH } = require('../apps/api/src/platform/persistence/retention.ts');
const { RUNTIME_ROLE_SETTINGS, roleSettingStatements, readSessionSettings, settingDifferences } = require('../apps/api/src/platform/persistence/role-settings.ts');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const URL = 'postgres://tester:secret@db.example/nebula?sslmode=require';

function harness(options = {}) {
  const calls = [];
  const pending = [];
  const deferred = label => new Promise((resolve, reject) => pending.push({ label, resolve, reject }));
  let idle = null;
  let backgroundIdle = null;
  let clients = 0;
  const pool = {
    connect() {
      calls.push(['connect']);
      return deferred('connect').then(() => {
        const id = ++clients;
        return { id, release() { calls.push(['release', id]); } };
      });
    },
    query(text, values) { calls.push(['request-query', text, values]); return deferred('request-query'); },
    end() { calls.push(['end']); return Promise.resolve(); }
  };
  /* The pool background work uses: what the upkeep sends goes through here, recorded as it always was. */
  const background = {
    connect() { calls.push(['background-connect']); return deferred('background-connect'); },
    query(text, values) { calls.push(['query', text, values]); return deferred('query'); },
    end() { calls.push(['end-background']); return Promise.resolve(); }
  };
  const migrations = {
    load(directory) { calls.push(['load', directory]); return options.migrations || [{ id: '001_sessions' }, { id: '023_exposure_verifications' }]; },
    run(client, runOptions) {
      calls.push(['run', client.id, runOptions.directory]);
      return deferred('run').then(result => { runOptions.logger.info('Applied database migration 023_exposure_verifications'); return result; });
    },
    verify(client, verifyOptions) { calls.push(['verify', client.id, verifyOptions.directory, Object.keys(verifyOptions)]); return deferred('verify'); }
  };
  const lifecycle = createDatabaseLifecycle({
    databaseUrl: options.databaseUrl === undefined ? URL : options.databaseUrl,
    migrationMode: options.mode || 'apply',
    migrationsDirectory: DIRECTORY,
    productName: 'Nebulavisory',
    eventRetentionDays: 90,
    sessionRetentionDays: 35,
    openPool(url, onIdleError, purpose) {
      if (purpose === 'background') { calls.push(['open-background', url]); backgroundIdle = onIdleError; return background; }
      assert.strictEqual(purpose, 'requests');
      calls.push(['open', url]); idle = onIdleError; return pool;
    },
    migrations,
    ...(options.sessionDifferences ? { sessionDifferences: client => { calls.push(['settings', client.id]); return options.sessionDifferences(); } } : {}),
    ...(options.privilegeDifferences ? { privilegeDifferences: client => { calls.push(['privileges', client.id]); return options.privilegeDifferences(); } } : {}),
    ...(options.enforceRoleStanding === undefined ? {} : { enforceRoleStanding: options.enforceRoleStanding }),
    ...(options.transport ? { transport: client => { calls.push(['transport', client.id]); return options.transport(); } } : {})
  });
  const settle = async (label, answer, fail) => {
    const index = pending.findIndex(item => item.label === label);
    assert(index >= 0, `nothing pending for ${label}`);
    const [item] = pending.splice(index, 1);
    if (fail) item.reject(answer); else item.resolve(answer);
    for (let i = 0; i < 10; i += 1) await new Promise(resolve => setImmediate(resolve));
  };
  return { lifecycle, calls, pending, settle, idle: error => idle(error), backgroundIdle: error => backgroundIdle(error), pool, background };
}

const world = { now: 1_700_000_000_000, timers: [], logs: [] };
const saved = { now: Date.now, setInterval: global.setInterval, log: console.log, error: console.error };
function install() {
  Date.now = () => world.now;
  global.setInterval = (callback, ms) => {
    const timer = { callback, ms, unrefed: false, unref() { timer.unrefed = true; } };
    world.timers.push(timer);
    return timer;
  };
  console.log = (...args) => world.logs.push(['log', ...args]);
  console.error = (...args) => world.logs.push(['error', ...args]);
}
function restore() {
  Date.now = saved.now;
  global.setInterval = saved.setInterval;
  console.log = saved.log;
  console.error = saved.error;
}
function reset() { world.timers = []; world.logs = []; }
const json = entry => JSON.parse(entry[1]);
const state = lifecycle => lifecycle.readiness().state;

async function main() {
  install();
  try {
    /* Before anybody asks: nothing is dialled, the store is waking, and the release's latest migration is reported. */
    {
      reset();
      const { lifecycle, calls } = harness();
      assert.deepStrictEqual(lifecycle.readiness(), { state: 'waking', ok: false, retryable: true, message: 'Database is waking; retry shortly.' });
      assert.strictEqual(lifecycle.migration(), '023_exposure_verifications');
      assert.deepStrictEqual(calls, [['load', DIRECTORY]]);
      await lifecycle.close();
      assert.deepStrictEqual(calls, [['load', DIRECTORY]], 'closing never opens a pool');
      assert.strictEqual(harness({ migrations: [] }).lifecycle.migration(), '');
    }

    /*
     * At start the store is asked for until it is ready, half a minute apart: a page that nobody opens still has its
     * migrations verified and its rows swept. A stopping process asks no more, and the wait keeps no process alive.
     */
    {
      const asked = [];
      const waits = [];
      const savedTimeout = global.setTimeout;
      global.setTimeout = (callback, ms) => { const wait = { callback, ms, unrefed: false, unref() { wait.unrefed = true; } }; waits.push(wait); return wait; };
      try {
        let stopping = false;
        const answers = [false, false, true];
        const ready = async () => { asked.push(waits.length); return answers.shift(); };
        await readyAtStart(ready, () => stopping);
        assert.deepStrictEqual([asked, waits.map(wait => [wait.ms, wait.unrefed])], [[0], [[30000, true]]], 'asked at once, and again in half a minute');
        const next = async () => { waits.at(-1).callback(); for (let i = 0; i < 4; i += 1) await new Promise(resolve => setImmediate(resolve)); };
        await next();
        assert.deepStrictEqual([asked.length, waits.length], [2, 2], 'a store still not ready is asked again');
        await next();
        assert.deepStrictEqual([asked.length, waits.length], [3, 2], 'a ready one is not');
        answers.push(false);
        await readyAtStart(ready, () => stopping);
        stopping = true;
        await next();
        assert.deepStrictEqual([asked.length, waits.length], [4, 3], 'and a stopping process asks no more');
      } finally {
        global.setTimeout = savedTimeout;
      }
    }

    /* A cold start migrates once, however many callers ask, and then starts the upkeep. */
    {
      reset();
      const h = harness();
      const { lifecycle, calls } = h;
      assert.strictEqual(state(lifecycle), 'waking', 'a configured database is waking until it answers');
      const first = lifecycle.ready();
      assert.strictEqual(lifecycle.ready(), first, 'callers share one initialization');
      assert.strictEqual(state(lifecycle), 'waking');
      assert.deepStrictEqual(calls.slice(1), [['open', URL], ['connect']]);
      await h.settle('connect');
      assert.deepStrictEqual(calls.slice(3), [['run', 1, DIRECTORY]]);
      await h.settle('run', { applied: ['022_exposure_scans', '023_exposure_verifications'], total: 23 });
      assert.strictEqual(await first, true);
      assert.strictEqual(state(lifecycle), 'connected');
      assert.deepStrictEqual(calls.slice(4, 5), [['release', 1]], 'the client goes back to the pool');
      const logged = world.logs.filter(entry => entry[0] === 'log').map(json);
      assert.deepStrictEqual(logged.map(entry => entry.db), ['Applied database migration 023_exposure_verifications', 'Nebulavisory intelligence store ready']);
      assert.deepStrictEqual([logged[1].migrationsApplied, logged[1].migrationsTotal], [2, 23]);
      assert(logged.every(entry => /^\d{4}-\d{2}-\d{2}T/.test(entry.t)));
      /* The upkeep: one table after another, a batch a statement, each with its own retention -- through the background pool, opened for it, and never the pool requests use. */
      assert.deepStrictEqual(calls.slice(5, 6), [['open-background', URL]], 'the background pool is opened when the upkeep first needs it');
      const swept = () => calls.slice(5).filter(call => call[0] === 'query').map(call => [/FROM (nv_\w+) WHERE/.exec(call[1])[1], call[2]]);
      const nothing = { rows: [{ found: 0, removed: 0 }] };
      assert.deepStrictEqual(swept(), [['nv_intelligence_events', [RETENTION_BATCH, 90]]], 'one statement at a time');
      await h.settle('query', nothing);
      assert.deepStrictEqual(swept().slice(1), [['nv_sessions', [RETENTION_BATCH, 35]]]);
      await h.settle('query', nothing);
      assert.deepStrictEqual(swept().slice(2), [['nv_governance_idempotency', [RETENTION_BATCH]]]);
      await h.settle('query', nothing);
      assert.deepStrictEqual(swept().slice(3), [['nv_account_sessions', [RETENTION_BATCH]]]);
      await h.settle('query', nothing);
      assert.deepStrictEqual(swept().slice(4), [['nv_single_use_guards', [RETENTION_BATCH]]]);
      await h.settle('query', nothing);
      assert.deepStrictEqual(swept().slice(5), [['nv_rate_limit_buckets', [RETENTION_BATCH]]]);
      await h.settle('query', nothing);
      assert.strictEqual(swept().length, 6, 'events and sessions past retention, idempotency keys past their day, account sessions and guards past their end, and closed counters');
      assert.deepStrictEqual(world.timers.map(timer => [timer.ms, timer.unrefed]), [[12 * 60 * 60 * 1000, true], [10 * 60 * 1000, true], [60 * 1000, true]],
        'the sweep, the counters\' own, and the look at a ready store');
      assert.strictEqual(lifecycle.ready(), first, 'a ready store is not initialized again');
      assert.strictEqual(world.logs.filter(entry => entry[0] === 'log').length, 2, 'a round with no backlog says nothing');

      /* The timer runs the upkeep again. A table with a backlog is swept until a statement finds less than a batch, and the log says so. */
      world.timers[0].callback();
      assert.strictEqual(swept().length, 7);
      world.timers[0].callback();
      world.timers[1].callback();
      assert.strictEqual(swept().length, 7, 'a round that finds the last one still running leaves it to finish');
      await h.settle('query', { rows: [{ found: RETENTION_BATCH, removed: RETENTION_BATCH }] });
      assert.deepStrictEqual(swept().slice(7), [['nv_intelligence_events', [RETENTION_BATCH, 90]]], 'a full batch asks for the next');
      await h.settle('query', { rows: [{ found: 12, removed: 12 }] });
      assert.deepStrictEqual(swept().slice(8), [['nv_sessions', [RETENTION_BATCH, 35]]]);
      const backlog = world.logs.filter(entry => entry[0] === 'log').map(json).at(-1);
      assert.deepStrictEqual({ ...backlog, t: undefined }, { t: undefined, event: 'database-retention-backlog', table: 'nv_intelligence_events', removed: RETENTION_BATCH + 12, statements: 2 });
      for (let rest = 0; rest < 5; rest += 1) await h.settle('query', nothing);
      /* The counters' own round, between two of the others, asks for nothing else. */
      world.timers[1].callback();
      await h.settle('query', nothing);
      assert.deepStrictEqual(swept().slice(13), [['nv_rate_limit_buckets', [RETENTION_BATCH]]]);
      lifecycle.invalidate('unavailable');
      world.timers[1].callback();
      assert.strictEqual(swept().length, 14, 'a store nobody has made ready again is not woken for them');
      world.timers[0].callback();
      assert.strictEqual(swept().length, 15, 'and the round after a finished one runs');
      assert(!calls.some(call => call[0] === 'request-query'), 'a sweep took a connection from the pool requests use');
      assert.strictEqual(calls.filter(call => call[0] === 'open-background').length, 1, 'one background pool, however many rounds');
    }

    /* A table whose sweep fails is reported by its name and the failure's message, and the tables after it are still swept. */
    {
      reset();
      const h = harness();
      const ready = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('run', { applied: [], total: 23 });
      assert.strictEqual(await ready, true);
      await h.settle('query', new Error('canceling statement due to statement timeout'), true);
      assert.deepStrictEqual(world.logs.filter(entry => entry[0] === 'error'), [['error', 'Database retention cleanup failed:', 'nv_intelligence_events', 'canceling statement due to statement timeout']]);
      const tables = () => h.calls.filter(call => call[0] === 'query').map(call => /FROM (nv_\w+) WHERE/.exec(call[1])[1]);
      assert.deepStrictEqual(tables(), ['nv_intelligence_events', 'nv_sessions'], 'the next table is swept');
      await h.settle('query', { rows: [{ found: 0, removed: 0 }] });
      await h.settle('query', { rows: [{ found: 0, removed: 0 }] });
      assert.deepStrictEqual(tables(), ['nv_intelligence_events', 'nv_sessions', 'nv_governance_idempotency', 'nv_account_sessions']);
      await h.settle('query', { rows: [{ found: 0, removed: 0 }] });
      assert.deepStrictEqual(tables(), ['nv_intelligence_events', 'nv_sessions', 'nv_governance_idempotency', 'nv_account_sessions', 'nv_single_use_guards']);
      await h.settle('query', { rows: [{ found: 0, removed: 0 }] });
      await h.settle('query', { rows: [{ found: 0, removed: 0 }] });
    }

    /* Verify mode checks the store and never migrates it; what it expects is what the probe reports. */
    {
      reset();
      const h = harness({ mode: 'verify' });
      const ready = h.lifecycle.ready();
      await h.settle('connect');
      assert.deepStrictEqual(h.calls.slice(3), [['verify', 1, DIRECTORY, ['directory']]]);
      await h.settle('verify', { ok: true, expectedLatest: '024_next', missing: [], changed: ['003_intelligence'], unknown: ['x', 'y'] });
      assert.strictEqual(await ready, true);
      assert.strictEqual(state(h.lifecycle), 'connected');
      assert.strictEqual(h.lifecycle.migration(), '024_next');
      const [log] = world.logs.filter(entry => entry[0] === 'log').map(json);
      assert.deepStrictEqual({ ...log, t: undefined }, {
        t: undefined, db: 'Nebulavisory migration verification complete', migration: '024_next', missingCount: 0, changedCount: 1, unknownCount: 2
      });
      assert(!h.calls.some(call => call[0] === 'run'));
    }

    /*
     * A store whose migrations are not this release's is a mismatch: not
     * ready and given no upkeep. The answer stands for fifteen seconds and
     * then the store is asked again, so a release deployed ahead of its
     * migration is ready once the migration is applied, without a restart.
     * While it asks, the probe goes on saying mismatch.
     */
    {
      reset();
      const h = harness({ mode: 'verify' });
      const connects = () => h.calls.filter(call => call[0] === 'connect').length;
      const mismatch = { ok: false, expectedLatest: '023_exposure_verifications', missing: ['023_exposure_verifications'], changed: [], unknown: [] };
      const ready = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('verify', mismatch);
      assert.strictEqual(await ready, false);
      assert.strictEqual(state(h.lifecycle), 'migration-mismatch');
      assert.strictEqual(h.lifecycle.readiness().retryable, false);
      assert.strictEqual(world.timers.length, 0);
      world.now += 14999;
      assert.strictEqual(await h.lifecycle.ready(), false);
      assert.strictEqual(connects(), 1, 'the answer stands inside the backoff');
      assert.strictEqual(state(h.lifecycle), 'migration-mismatch');

      /* Still behind: asked again, and the same answer, with the probe never leaving it. */
      world.now += 1;
      const second = h.lifecycle.ready();
      assert.strictEqual(connects(), 2, 'the store is asked again once the backoff has passed');
      assert.strictEqual(state(h.lifecycle), 'migration-mismatch', 'a store that has answered is not said to be waking');
      assert.strictEqual(h.lifecycle.ready(), second, 'one look at a time, whoever asks');
      await h.settle('connect');
      await h.settle('verify', mismatch);
      assert.strictEqual(await second, false);
      assert.strictEqual(state(h.lifecycle), 'migration-mismatch');
      assert.strictEqual(await h.lifecycle.ready(), false);
      assert.strictEqual(connects(), 2, 'and the backoff starts over');

      /* The operator migrates: the next look finds a match, and the server is ready as it would be from a start. */
      world.now += 15000;
      const third = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('verify', { ok: true, expectedLatest: '023_exposure_verifications', missing: [], changed: [], unknown: [] });
      assert.strictEqual(await third, true);
      assert.strictEqual(state(h.lifecycle), 'connected');
      assert.strictEqual(world.timers.length, 3, 'upkeep starts with readiness');
      assert.strictEqual(h.lifecycle.ready(), third, 'a ready store is not asked again');
      assert.deepStrictEqual(h.calls.filter(call => call[0] === 'release'), [['release', 1], ['release', 2], ['release', 3]], 'each look gives its client back');
      assert(!h.calls.some(call => call[0] === 'run'), 'looking again never migrates');
    }

    /*
     * In verify mode, once the migrations match, a role that may do more than
     * the runtime role is not ready: a role-excess, said, given no upkeep and
     * looked at again on the mismatch's cadence, so the owner running the
     * statements again recovers it without a restart. What the role lacks is
     * said and refuses nothing. A role that cannot be read is no ready store.
     * A mismatch reads nothing of the role. In apply mode the server is the
     * owner: its role is counted and said, or said to be unread, and refused
     * nothing; outside production it is not read.
     */
    {
      reset();
      const matching = { ok: true, expectedLatest: '023_exposure_verifications', missing: [], changed: [], unknown: [] };
      let answer = { excess: ['SELECT on nv_code_scans', 'the role is SUPERUSER'], missing: [] };
      const h = harness({ mode: 'verify', privilegeDifferences: async () => answer });
      const connects = () => h.calls.filter(call => call[0] === 'connect').length;
      const said = () => world.logs.filter(entry => entry[0] === 'log').map(json).filter(entry => entry.event === 'database-role-privileges').map(entry => ({ ...entry, t: undefined }));
      const first = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('verify', matching);
      assert.strictEqual(await first, false);
      assert.deepStrictEqual(h.lifecycle.readiness(), { state: 'role-excess', ok: false, retryable: false, message: 'Database role holds privileges beyond the runtime role\'s.' });
      assert.deepStrictEqual(said(), [{ t: undefined, event: 'database-role-privileges', ok: false, enforced: true, excess: answer.excess, missing: [] }]);
      assert.deepStrictEqual(h.calls.filter(call => call[0] === 'privileges'), [['privileges', 1]], 'read on the client that verified');
      assert.strictEqual(world.timers.length, 0, 'no upkeep for a role that may do too much');
      world.now += 14999;
      assert.strictEqual(await h.lifecycle.ready(), false);
      assert.strictEqual(connects(), 1, 'the answer stands inside the backoff');

      /* The statements run again: the next look finds the runtime role, short of a grant, and that is said but refuses nothing. */
      world.now += 1;
      answer = { excess: [], missing: ['UPDATE on nv_sessions'] };
      const second = h.lifecycle.ready();
      assert.strictEqual(state(h.lifecycle), 'role-excess', 'a store that has answered is not said to be waking');
      await h.settle('connect');
      await h.settle('verify', matching);
      assert.strictEqual(await second, true);
      assert.strictEqual(state(h.lifecycle), 'connected');
      assert.deepStrictEqual(said().at(-1), { t: undefined, event: 'database-role-privileges', ok: false, enforced: true, excess: [], missing: ['UPDATE on nv_sessions'] });
      assert.strictEqual(world.timers.length, 3);

      /* A development or test server, which may run as the owner, says the excess and is ready: only production refuses it. */
      reset();
      const lenient = harness({ mode: 'verify', enforceRoleStanding: false, privilegeDifferences: async () => ({ excess: ['the role is SUPERUSER'], missing: [] }) });
      const allowed = lenient.lifecycle.ready();
      await lenient.settle('connect');
      await lenient.settle('verify', matching);
      assert.strictEqual(await allowed, true);
      assert.strictEqual(state(lenient.lifecycle), 'connected');
      assert.deepStrictEqual(said().at(-1), { t: undefined, event: 'database-role-privileges', ok: false, enforced: false, excess: ['the role is SUPERUSER'], missing: [] });

      reset();
      const unread = harness({ mode: 'verify', privilegeDifferences: async () => { throw Object.assign(new Error('permission denied for function nv_role_owns_directory'), { code: '42501' }); } });
      const refused = unread.lifecycle.ready();
      await unread.settle('connect');
      await unread.settle('verify', matching);
      assert.strictEqual(await refused, false);
      assert.strictEqual(state(unread.lifecycle), 'unavailable');
      assert.strictEqual(world.timers.length, 0, 'nor for one whose role could not be read');

      reset();
      const behind = harness({ mode: 'verify', privilegeDifferences: async () => { throw new Error('a mismatch reads nothing of the role'); } });
      const mismatched = behind.lifecycle.ready();
      await behind.settle('connect');
      await behind.settle('verify', { ...matching, ok: false, missing: ['023_exposure_verifications'] });
      assert.strictEqual(await mismatched, false);
      assert.strictEqual(state(behind.lifecycle), 'migration-mismatch');
      assert(!behind.calls.some(call => call[0] === 'privileges'));
      const applying = async options => {
        reset();
        const owner = harness(options);
        const applied = owner.lifecycle.ready();
        await owner.settle('connect');
        await owner.settle('run', { applied: [], total: 23 });
        assert.strictEqual(await applied, true, 'apply mode is ready whatever its role holds');
        return said();
      };
      const apply = { t: undefined, event: 'database-role-privileges', mode: 'apply', enforced: false };
      assert.deepStrictEqual(await applying({ privilegeDifferences: async () => ({ excess: ['the role is CREATEROLE', 'TRUNCATE on nv_sessions'], missing: [] }) }),
        [{ ...apply, ok: false, excessCount: 2, missingCount: 0 }]);
      assert.deepStrictEqual(await applying({ privilegeDifferences: async () => { throw Object.assign(new Error('permission denied'), { code: '42501' }); } }),
        [{ ...apply, ok: false, unread: '42501' }]);
      assert.deepStrictEqual(await applying({ enforceRoleStanding: false, privilegeDifferences: async () => { throw new Error('read outside production'); } }), []);
    }

    /* A store lost while it was a mismatch is unavailable, and says waking when it is dialled again. */
    {
      reset();
      const h = harness({ mode: 'verify' });
      const ready = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('verify', { ok: false, expectedLatest: '023_exposure_verifications', missing: ['023_exposure_verifications'], changed: [], unknown: [] });
      assert.strictEqual(await ready, false);
      world.now += 15000;
      const again = h.lifecycle.ready();
      await h.settle('connect', new Error('connect ECONNREFUSED'), true);
      assert.strictEqual(await again, false);
      assert.strictEqual(state(h.lifecycle), 'unavailable');
      world.now += 15000;
      h.lifecycle.ready();
      assert.strictEqual(state(h.lifecycle), 'waking', 'nothing is known of a store that stopped answering');
    }

    /*
     * Once the store is ready, what its session was given is read back on the
     * client that verified or migrated it, before the client goes back, and
     * said: nothing differing, what differs, or that it could not be read --
     * which leaves the store as ready as it was. A mismatch reads nothing.
     */
    for (const mode of ['apply', 'verify']) {
      const settle = async h => {
        await h.settle('connect');
        if (mode === 'verify') await h.settle('verify', { ok: true, expectedLatest: '023_exposure_verifications', missing: [], changed: [], unknown: [] });
        else await h.settle('run', { applied: [], total: 23 });
      };
      const said = () => world.logs.filter(entry => entry[0] === 'log').map(json).filter(entry => entry.event === 'database-session-settings').map(entry => ({ ...entry, t: undefined }));
      reset();
      const matching = harness({ mode, sessionDifferences: async () => [] });
      const first = matching.lifecycle.ready();
      await settle(matching);
      assert.strictEqual(await first, true);
      assert.deepStrictEqual(said(), [{ t: undefined, event: 'database-session-settings', ok: true, differing: [] }]);
      const order = matching.calls.map(call => call[0]).filter(name => ['settings', 'release'].includes(name));
      assert.deepStrictEqual(order.slice(0, 2), ['settings', 'release'], 'read on the client that made the store ready, before it goes back');

      /* How the connection reached the store is said once, from the client that made it ready, and holds no address or secret. */
      reset();
      const transported = harness({ mode, transport: () => ({ tls: true, protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', verified: true, hostnameChecked: true, authentication: 'SCRAM-SHA-256-PLUS' }) });
      const viaTls = transported.lifecycle.ready();
      await settle(transported);
      assert.strictEqual(await viaTls, true);
      const transportSaid = world.logs.filter(entry => entry[0] === 'log').map(json).filter(entry => entry.event === 'database-transport').map(entry => ({ ...entry, t: undefined }));
      assert.deepStrictEqual(transportSaid, [{ t: undefined, event: 'database-transport', tls: true, protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', verified: true, hostnameChecked: true, authentication: 'SCRAM-SHA-256-PLUS' }]);
      assert.deepStrictEqual(transported.calls.map(call => call[0]).filter(name => ['transport', 'release'].includes(name)).slice(0, 2), ['transport', 'release']);
      assert(!JSON.stringify(world.logs).includes(URL), 'the database address never reaches the log');
      reset();
      const unknown = harness({ mode, transport: () => null });
      await (async () => { const pending = unknown.lifecycle.ready(); await settle(unknown); assert.strictEqual(await pending, true); })();
      assert.deepStrictEqual(world.logs.filter(entry => entry[0] === 'log').map(json).filter(entry => entry.event === 'database-transport').map(entry => entry.known), [false],
        'a connection whose transport cannot be read is said to be unknown');

      reset();
      const differing = [{ name: 'jit', expected: 'off', actual: 'on' }];
      const unset = harness({ mode, sessionDifferences: async () => differing });
      const second = unset.lifecycle.ready();
      await settle(unset);
      assert.strictEqual(await second, true, 'a setting that differs is said, and the store is ready');
      assert.deepStrictEqual(said(), [{ t: undefined, event: 'database-session-settings', ok: false, differing }]);

      reset();
      const unread = harness({ mode, sessionDifferences: async () => { throw Object.assign(new Error('permission denied for view pg_settings at db.example'), { code: '42501' }); } });
      const third = unread.lifecycle.ready();
      await settle(unread);
      assert.strictEqual(await third, true);
      assert.deepStrictEqual(said(), [{ t: undefined, event: 'database-session-settings', ok: false, unread: '42501' }]);
      assert(!JSON.stringify(world.logs).includes('db.example'), 'the failure\'s message never reaches the log');
      assert.strictEqual(state(unread.lifecycle), 'connected');
    }
    {
      reset();
      const h = harness({ mode: 'verify', sessionDifferences: async () => [] });
      const ready = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('verify', { ok: false, expectedLatest: '023_exposure_verifications', missing: ['023_exposure_verifications'], changed: [], unknown: [] });
      assert.strictEqual(await ready, false);
      assert(!h.calls.some(call => call[0] === 'settings'), 'a store that is not this release\'s is not asked about its session');
    }

    /* A failure is reported, published as unavailable, and not retried for fifteen seconds. */
    {
      reset();
      const h = harness();
      const ready = h.lifecycle.ready();
      await h.settle('connect', new Error('connect ECONNREFUSED'), true);
      assert.strictEqual(await ready, false);
      assert.strictEqual(state(h.lifecycle), 'unavailable');
      assert.deepStrictEqual(world.logs, [['error', 'DB unavailable; retrying after a short backoff:', 'connect ECONNREFUSED']]);
      world.now += 14999;
      assert.strictEqual(await h.lifecycle.ready(), false);
      assert.strictEqual(h.calls.filter(call => call[0] === 'connect').length, 1, 'no connection inside the backoff');
      world.now += 1;
      const again = h.lifecycle.ready();
      assert.strictEqual(state(h.lifecycle), 'waking');
      assert.strictEqual(h.calls.filter(call => call[0] === 'connect').length, 2, 'the backoff ends at fifteen seconds');
      await h.settle('connect');
      await h.settle('run', new Error('could not obtain lock'), true);
      assert.strictEqual(await again, false);
      assert.deepStrictEqual(h.calls.filter(call => call[0] === 'release'), [['release', 1]], 'a failed migration still gives the client back');
    }

    /* An invalidation while an initialization is in flight wins over its late success. */
    {
      reset();
      const h = harness();
      const ready = h.lifecycle.ready();
      h.lifecycle.invalidate('waking');
      assert.strictEqual(state(h.lifecycle), 'waking');
      await h.settle('connect');
      await h.settle('run', { applied: [], total: 23 });
      assert.strictEqual(await ready, false);
      assert.strictEqual(state(h.lifecycle), 'unavailable');
      assert.strictEqual(world.timers.length, 0, 'no upkeep for a store that was lost');
      world.now += 15000;
      const fresh = h.lifecycle.ready();
      assert.notStrictEqual(fresh, ready, 'the next caller starts over');
      await h.settle('connect');
      await h.settle('run', { applied: [], total: 23 });
      assert.strictEqual(await fresh, true);
    }

    /* Each reason for a loss, and the default; a mismatch shows only once the store answers. */
    {
      reset();
      const h = harness();
      h.lifecycle.invalidate();
      assert.strictEqual(state(h.lifecycle), 'unavailable');
      h.lifecycle.invalidate('waking');
      assert.deepStrictEqual(h.lifecycle.readiness(), { state: 'waking', ok: false, retryable: true, message: 'Database is waking; retry shortly.' });
      h.lifecycle.invalidate('migration-mismatch');
      assert.strictEqual(state(h.lifecycle), 'unavailable');
      assert.strictEqual(await h.lifecycle.ready(), false, 'an invalidation starts the backoff');
      assert(!h.calls.some(call => call[0] === 'connect'));
    }

    /* A connection lost while idle invalidates the store and is logged by its SQLSTATE alone. */
    {
      reset();
      const h = harness();
      const ready = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('run', { applied: [], total: 23 });
      assert.strictEqual(await ready, true);
      world.logs = [];
      h.idle(Object.assign(new Error('terminating connection due to administrator command'), { code: '57P01' }));
      assert.strictEqual(state(h.lifecycle), 'unavailable');
      assert.notStrictEqual(h.lifecycle.ready(), ready, 'the shared answer is forgotten');
      h.idle(Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' }));
      h.idle(Object.assign(new Error('odd'), { code: 12345 }));
      h.idle(null);
      const logged = world.logs.map(json);
      assert.deepStrictEqual(logged.map(entry => [entry.event, entry.code]), [
        ['database-idle-disconnect', '57P01'], ['database-idle-disconnect', 'DB_CONNECTION_FAILED'],
        ['database-idle-disconnect', 12345], ['database-idle-disconnect', 'DB_CONNECTION_FAILED']
      ]);
      assert(!JSON.stringify(world.logs).includes('administrator'), 'the message never reaches the log');
    }

    /* The upkeep starts once, however often the store becomes ready again. */
    {
      reset();
      const h = harness();
      for (let round = 0; round < 2; round += 1) {
        const ready = h.lifecycle.ready();
        await h.settle('connect');
        await h.settle('run', { applied: [], total: 23 });
        assert.strictEqual(await ready, true);
        h.lifecycle.invalidate();
        world.now += 15000;
      }
      assert.strictEqual(world.timers.length, 3);
      assert.strictEqual(h.calls.filter(call => call[0] === 'query').length, 1, 'one sweep, on its first statement');
      assert.strictEqual(h.lifecycle.pool(), h.lifecycle.pool());
      assert.strictEqual(h.calls.filter(call => call[0] === 'open').length, 1, 'one pool for requests for the life of the process');
      assert.strictEqual(h.lifecycle.background(), h.lifecycle.background());
      assert.strictEqual(h.lifecycle.background(), h.background);
      assert.notStrictEqual(h.lifecycle.background(), h.lifecycle.pool(), 'background work has a pool of its own');
      assert.strictEqual(h.calls.filter(call => call[0] === 'open-background').length, 1, 'and one for background work');
      await h.lifecycle.close();
      assert.deepStrictEqual(h.calls.slice(-2).map(call => call[0]).sort(), ['end', 'end-background'], 'closing ends both');
    }

    /*
     * A ready store is looked at again every minute, on the background pool.
     * One migrated by another release, or whose role was widened, is no
     * longer ready, and is ready again once it matches. A look that fails, or
     * one overtaken by a loss, decides nothing.
     */
    for (const mode of ['verify', 'apply']) {
      reset();
      const matching = { ok: true, expectedLatest: '023_exposure_verifications', missing: [], changed: [], unknown: [] };
      let role = { excess: [], missing: [] };
      const h = harness({ mode, privilegeDifferences: async () => role });
      const become = async () => {
        const ready = h.lifecycle.ready();
        await h.settle('connect');
        await (mode === 'verify' ? h.settle('verify', matching) : h.settle('run', { applied: [], total: 23 }));
        return ready;
      };
      const look = async (label, answer, fail) => {
        world.timers.find(timer => timer.ms === 60 * 1000).callback();
        if (label === 'background-connect') { await h.settle(label, answer, fail); return; }
        await h.settle('background-connect', { id: 'again', release() {} });
        await h.settle(label, answer, fail);
      };
      const looks = () => h.calls.filter(call => call[0] === 'background-connect').length;
      assert.strictEqual(await become(), true);
      await look('verify', matching);
      assert.strictEqual(state(h.lifecycle), 'connected', 'a store that still matches stays ready');
      await look('background-connect', new Error('timeout exceeded when trying to connect'), true);
      await look('verify', new Error('canceling statement due to statement timeout'), true);
      assert.strictEqual(state(h.lifecycle), 'connected', 'a look that fails is no mismatch');
      assert.strictEqual(await h.lifecycle.ready(), true);

      const again = world.timers.find(timer => timer.ms === 60 * 1000);
      again.callback();
      again.callback();
      assert.strictEqual(looks(), 4, 'one look at a time');
      h.lifecycle.invalidate('unavailable');
      await h.settle('background-connect', { id: 'late', release() {} });
      await h.settle('verify', { ...matching, ok: false, unknown: ['024_next'] });
      assert.strictEqual(state(h.lifecycle), 'unavailable', 'a store lost meanwhile is not judged by it');
      again.callback();
      assert.strictEqual(looks(), 4, 'a store that is not ready is for ready() to look at');

      world.now += 15000;
      assert.strictEqual(await become(), true);
      world.logs = [];
      await look('verify', { ...matching, ok: false, unknown: ['024_next'] });
      assert.strictEqual(state(h.lifecycle), 'migration-mismatch', 'another release migrated it');
      assert.deepStrictEqual(world.logs.map(entry => ({ ...json(entry), t: undefined })).filter(entry => entry.event === 'database-moved'), [{ t: undefined, event: 'database-moved', migrationMatch: false, excess: [] }]);
      assert.strictEqual(await h.lifecycle.ready(), false);
      world.now += 15000;
      assert.strictEqual(await become(), true, 'and it is ready again once it matches');
      assert.strictEqual(state(h.lifecycle), 'connected');

      role = { excess: ['the role is CREATEROLE'], missing: [] };
      await look('verify', matching);
      assert.strictEqual(state(h.lifecycle), mode === 'verify' ? 'role-excess' : 'connected', 'the owner a server applies as is held to no role');
      assert.strictEqual(world.timers.length, 3, 'the timers are started once');
    }

    /* In apply mode a store another build migrated is a mismatch, asked again on its cadence, and not a store that is down. */
    {
      reset();
      const h = harness();
      const ready = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('run', new MigrationMismatchError('The database holds migrations this build does not have (024_next)'), true);
      assert.strictEqual(await ready, false);
      assert.strictEqual(state(h.lifecycle), 'migration-mismatch');
      assert.match(world.logs.at(-1).join(' '), /DB migrations refused.*024_next/);
      world.now += 15000;
      const again = h.lifecycle.ready();
      assert.strictEqual(state(h.lifecycle), 'migration-mismatch');
      await h.settle('connect');
      await h.settle('run', { applied: [], total: 23 });
      assert.strictEqual(await again, true);
      assert.strictEqual(state(h.lifecycle), 'connected');
    }

    /* The background pool is opened by its first use and not before: a server that does no background work holds no connection for it. */
    {
      reset();
      const h = harness({ mode: 'verify' });
      const ready = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('verify', { ok: false, expectedLatest: '023_exposure_verifications', missing: ['023_exposure_verifications'], changed: [], unknown: [] });
      assert.strictEqual(await ready, false);
      assert(!h.calls.some(call => call[0] === 'open-background'), 'a store that is not ready is given no upkeep, so no second pool');
      await h.lifecycle.close();
      assert.deepStrictEqual(h.calls.filter(call => /^end/.test(call[0])), [['end']], 'closing ends only what was opened');
      const used = harness();
      assert.strictEqual(used.lifecycle.background(), used.background);
      assert.deepStrictEqual(used.calls.slice(1), [['open-background', URL]], 'asked for first, the background pool does not open the other');
    }

    /* A connection of the background pool lost while idle is the store lost: forgotten for both pools, and logged the same way. */
    {
      reset();
      const h = harness();
      const ready = h.lifecycle.ready();
      await h.settle('connect');
      await h.settle('run', { applied: [], total: 23 });
      assert.strictEqual(await ready, true);
      world.logs = [];
      h.backgroundIdle(Object.assign(new Error('terminating connection due to administrator command'), { code: '57P01' }));
      assert.strictEqual(state(h.lifecycle), 'unavailable');
      assert.notStrictEqual(h.lifecycle.ready(), ready);
      assert.deepStrictEqual(world.logs.map(json).map(entry => [entry.event, entry.code]), [['database-idle-disconnect', '57P01']]);
    }
  } finally {
    restore();
  }
  /*
   * A sweep, asked directly (retention.ts): a statement removes at most a
   * batch, a full batch asks for another, and less than one ends it. Each
   * statement names its table once to choose and once to remove, chooses
   * with the limit, locks what it chose and passes over what is held.
   */
  {
    const rules = retentionRules({ eventDays: 90, sessionDays: 35 });
    assert.deepStrictEqual(rules.map(rule => [rule.table, rule.values]), [['nv_intelligence_events', [90]], ['nv_sessions', [35]], ['nv_governance_idempotency', []], ['nv_account_sessions', []], ['nv_single_use_guards', []], ['nv_rate_limit_buckets', []]]);
    assert(Object.isFrozen(rules) && rules.every(Object.isFrozen));
    for (const rule of rules) {
      const text = rule.statement.replace(/\s+/g, ' ');
      assert.strictEqual(text.split(rule.table).length - 1, 2, `${rule.table}: the statement names another table`);
      assert.match(text, /LIMIT \$1 FOR UPDATE SKIP LOCKED/, `${rule.table}: a batch is not limited, or waits on a row that is held`);
      assert.match(text, new RegExp(`DELETE FROM ${rule.table} AS kept USING doomed WHERE kept\\.ctid = doomed\\.ctid`), `${rule.table}: removes more than it chose`);
      /* A row with a retention is measured by its age; an account session or a guard by its own end. Either by the database's clock. */
      assert.match(text, /^nv_(account_sessions|single_use_guards)$/.test(rule.table) ? /WHERE expires_at < now\(\) LIMIT/ : /< now\(\) - /, `${rule.table}: the age is not the database's own clock`);
      assert(!/;/.test(text), 'one statement');
    }
    const answers = [[5, 5], [5, 5], [3, 3]];
    const sent = [];
    const db = { query(text, values) { sent.push(values); const [found, removed] = answers.shift(); return Promise.resolve({ rows: [{ found, removed }] }); } };
    assert.deepStrictEqual(await sweep(db, rules[0], 5), { table: 'nv_intelligence_events', removed: 13, statements: 3 });
    assert.deepStrictEqual(sent, [[5, 90], [5, 90], [5, 90]]);
    /* A full batch found and none of it removed: rows it may not remove. Asking again would find the same ones. */
    let asked = 0;
    const stuck = { query() { asked += 1; if (asked > 3) throw new Error('asked again for rows it could not remove'); return Promise.resolve({ rows: [{ found: 5, removed: 0 }] }); } };
    assert.deepStrictEqual(await sweep(stuck, rules[1], 5), { table: 'nv_sessions', removed: 0, statements: 1 });
    assert.strictEqual(asked, 1);
    /* Rows passed over because another transaction holds them make a short batch, and a short batch ends the sweep. */
    assert.deepStrictEqual(await sweep({ query: () => Promise.resolve({ rows: [{ found: 4, removed: 4 }] }) }, rules[2], 5), { table: 'nv_governance_idempotency', removed: 4, statements: 1 });
    /* An answer that is not a count is none. */
    assert.deepStrictEqual(await sweep({ query: () => Promise.resolve({ rows: [{ found: '5', removed: 'x' }] }) }, rules[0], 5), { table: 'nv_intelligence_events', removed: 0, statements: 1 });
    assert.deepStrictEqual(await sweep({ query: () => Promise.resolve({}) }, rules[0], 5), { table: 'nv_intelligence_events', removed: 0, statements: 1 });
    for (const batch of [0, -1, 1.5, NaN]) await assert.rejects(() => sweep({ query() { throw new Error('sent'); } }, rules[0], batch), RangeError);
    assert.strictEqual(RETENTION_BATCH, 10000);
  }
  /*
   * The runtime role's settings (role-settings.ts): the compiler off and the
   * pool's own limits, as pg_settings reports them; the statements that set
   * a role to them; and where a session's differ.
   */
  {
    assert.deepStrictEqual(RUNTIME_ROLE_SETTINGS, {
      jit: 'off', statement_timeout: String(DATABASE_BUDGETS.statement_timeout), lock_timeout: String(DATABASE_BUDGETS.lock_timeout),
      idle_in_transaction_session_timeout: String(DATABASE_BUDGETS.idle_in_transaction_session_timeout)
    });
    assert(Object.isFrozen(RUNTIME_ROLE_SETTINGS));
    assert.deepStrictEqual(roleSettingStatements('nv_runtime'), [
      'ALTER ROLE "nv_runtime" SET jit = off', 'ALTER ROLE "nv_runtime" SET statement_timeout = 10000',
      'ALTER ROLE "nv_runtime" SET lock_timeout = 3000', 'ALTER ROLE "nv_runtime" SET idle_in_transaction_session_timeout = 15000'
    ]);
    for (const name of ['', 'x"; DROP ROLE y; --', 'a b', '9lives', 'a'.repeat(64), null, undefined, 7, ['nv']]) assert.throws(() => roleSettingStatements(name), TypeError);
    assert.strictEqual(roleSettingStatements('Neon_Owner-1$').length, 4);
    const asked = [];
    const read = await readSessionSettings({ query(text, values) { asked.push([text, values]); return Promise.resolve({ rows: [{ name: 'jit', setting: 'on' }, { name: 'statement_timeout', setting: '10000' }, { name: 'lock_timeout', setting: 3000 }] }); } });
    assert.deepStrictEqual(asked, [['SELECT name, setting FROM pg_settings WHERE name = ANY($1::text[])', [Object.keys(RUNTIME_ROLE_SETTINGS)]]]);
    assert.deepStrictEqual(read, { jit: 'on', statement_timeout: '10000', lock_timeout: '3000' });
    assert.deepStrictEqual(settingDifferences(read), [
      { name: 'jit', expected: 'off', actual: 'on' }, { name: 'idle_in_transaction_session_timeout', expected: '15000', actual: null }
    ]);
    assert.deepStrictEqual(settingDifferences({ ...RUNTIME_ROLE_SETTINGS }), []);
    assert.deepStrictEqual(await readSessionSettings({ query: () => Promise.resolve({}) }), {});
  }
  finished = true;
  /*
   * The pool the server opens: channel binding on, so a credential is only
   * ever proved to the server holding the TLS session it was sent over, and
   * the budgets that bound each wait. Built without connecting.
   */
  {
    const pool = createDatabasePool('postgres://tester:secret@db.example/nebula?sslmode=require', () => {});
    assert.equal(pool.options.enableChannelBinding, true, 'the pool binds its credentials to the channel');
    for (const [name, value] of Object.entries(DATABASE_BUDGETS)) assert.equal(pool.options[name], value, name);
    assert.deepEqual([DATABASE_BUDGETS.max, DATABASE_BUDGETS.connectionTimeoutMillis, DATABASE_BUDGETS.statement_timeout, DATABASE_BUDGETS.lock_timeout], [3, 5000, 10000, 3000]);
    await pool.end();
    /*
     * The background pool: the same limits on every wait and every statement,
     * and fewer connections. What an instance may hold open is the two
     * together, and twenty instances of it fit inside PostgreSQL's default
     * of a hundred with room for the operator.
     */
    const background = createDatabasePool('postgres://tester:secret@db.example/nebula?sslmode=require', () => {}, 'background');
    assert.equal(background.options.enableChannelBinding, true);
    for (const [name, value] of Object.entries(BACKGROUND_BUDGETS)) assert.equal(background.options[name], value, name);
    assert.deepEqual({ ...BACKGROUND_BUDGETS, max: DATABASE_BUDGETS.max }, { ...DATABASE_BUDGETS }, 'the background pool differs from the request pool in something other than its size');
    assert.deepEqual([BACKGROUND_BUDGETS.max, CONNECTIONS_AN_INSTANCE], [2, 5]);
    assert(Object.isFrozen(BACKGROUND_BUDGETS));
    assert(CONNECTIONS_AN_INSTANCE * 20 <= 100);
    assert.equal(createDatabasePool('postgres://tester:secret@db.example/nebula?sslmode=require', () => {}, 'requests').options.max, 3);
    await background.end();
  }
  console.log('database lifecycle tests passed');
}

/* A deferred nobody settles leaves main() waiting with nothing left to run, and Node would exit cleanly. */
let finished = false;
process.on('exit', () => {
  if (finished) return;
  restore();
  console.error('database lifecycle tests did not finish: an operation was left waiting');
  process.exitCode = 1;
});
main().catch(error => { restore(); console.error(error); process.exit(1); });

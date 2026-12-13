'use strict';

/*
 * What a caller is told when a COMMIT's outcome is unknown (transactions.ts,
 * ADR-104): that the change may or may not have been saved -- never that it
 * failed and saved nothing -- and to read the current state before repeating
 * it. Nothing is repeated for the caller. What PostgreSQL's answer proves
 * rolled back is still a definite answer, and a failure before anything was
 * sent is still "unavailable".
 *
 *   - governance: GOVERNANCE_OUTCOME_UNKNOWN, through the routes' own answer;
 *   - Corona's safety controls: SAFETY_STATE_UNCONFIRMED, with what is safe
 *     to assume and what to do next in the public error body;
 *   - exposure storage: EXPOSURE_OUTCOME_UNKNOWN, not "unavailable".
 */

const assert = require('node:assert/strict');
const { serverModule } = require('./helpers/server-module');
const { GovernanceStore, governanceFailure } = serverModule('apps/api/src/modules/kepler/index.ts');
const { createSafetyState } = serverModule('apps/api/src/modules/corona/index.ts');
const { ExposureStore } = serverModule('apps/api/src/modules/quasar/index.ts');
const { publicErrorBody } = serverModule('apps/api/src/http/errors.ts');

const serverError = (code, severity = 'ERROR') => Object.assign(new Error(`refused ${code}`), { code, severity });

/* A pool of one connection: every statement answers, COMMIT as the test says; the status follows what was answered. */
function scriptedPool(commit) {
  const sent = [];
  let status = 'I';
  const client = {
    async query(text) {
      sent.push(text);
      if (/^BEGIN/.test(text)) status = 'T';
      else if (text === 'ROLLBACK') status = 'I';
      else if (text === 'COMMIT') {
        if (commit) { const failure = commit(); status = 'I'; throw failure; }
        status = 'I';
      }
      return { rows: [], rowCount: 0 };
    },
    release() {},
    getTransactionStatus: () => status
  };
  return { sent, pool: { query: client.query, connect: async () => client } };
}

/* The routes' answer, as a response object records it. */
function answered() {
  const res = { statusCode: 0, body: null };
  res.status = code => { res.statusCode = code; return { json: body => { res.body = body; return res; } }; };
  return res;
}

let finished = false;
process.on('exit', code => { if (!finished && code === 0) { console.error('the commit outcome answer tests did not finish'); process.exitCode = 1; } });
const quiet = console.log;
console.log = (...args) => { if (!String(args[0]).includes('database-connection-discarded')) quiet(...args); };

(async () => {
  try {
    /* Governance: an unanswered COMMIT, and one answered by an error that does not prove a rollback. */
    for (const commit of [() => new Error('Query read timeout'), () => serverError('08007'), () => serverError('XX000')]) {
      const db = scriptedPool(commit);
      const store = new GovernanceStore(db.pool, { secret: 's'.repeat(40) });
      const failure = await store.transaction(async client => { await client.query('UPDATE nv_governance_policies SET x=1'); }).then(() => null, error => error);
      assert.deepEqual([failure.code, failure.status], ['GOVERNANCE_OUTCOME_UNKNOWN', 500]);
      assert.match(failure.message, /may or may not have been saved/);
      const res = answered();
      const warned = [];
      const error = console.error;
      console.error = (...args) => warned.push(args.join(' '));
      try { governanceFailure(res, failure); } finally { console.error = error; }
      assert.equal(res.statusCode, 500);
      assert.deepEqual(res.body, { error: failure.message, code: 'GOVERNANCE_OUTCOME_UNKNOWN' }, 'the reader is told the change may have been saved, never only "failed"');
      assert.deepEqual(warned, [], 'a known answer, not an unexplained failure');
      assert.deepEqual(db.sent.slice(-1), ['COMMIT'], 'nothing is sent after it, and nothing is repeated');
    }
    /* Governance: a deferred constraint at COMMIT rolled back: still a definite conflict. */
    {
      const db = scriptedPool(() => Object.assign(serverError('23505'), { constraint: 'nv_governance_policies_scope_key_policy_key_key' }));
      const store = new GovernanceStore(db.pool, { secret: 's'.repeat(40) });
      const failure = await store.transaction(async () => 'written').then(() => null, error => error);
      assert.deepEqual([failure.code, failure.status], ['GOVERNANCE_POLICY_EXISTS', 409]);
    }

    /* Corona's safety controls. */
    {
      const make = pool => createSafetyState({
        databaseConfigured: true, ready: async () => true, pool: () => pool,
        identityKey: account => `github:${account.login}`, setSession: async () => {}
      });
      const request = () => ({ gh: { login: 'alice' }, session: { safety: { readOnly: false, freezeSync: false, protected: {} }, user: 'u' } });
      const lost = scriptedPool(() => new Error('Query read timeout'));
      const req = request();
      const failure = await make(lost.pool).savePersistentSafety(req, { readOnly: false }).then(() => null, error => error);
      assert.deepEqual([failure.status, failure.code, failure.providerChanged], [500, 'SAFETY_STATE_UNCONFIRMED', false]);
      assert.equal(req.session.safety.readOnly, false, 'the session\'s copy is not changed as if the change were known');
      const body = publicErrorBody(failure, {});
      assert.equal(body.code, 'SAFETY_STATE_UNCONFIRMED');
      assert.match(body.error, /may or may not have been saved/);
      assert.equal(body.safeState, 'Whether the safety change was saved is not confirmed.');
      assert.equal(body.nextAction, 'Reload the safety controls to see their current state before changing them again.', 'never the generic "Retry once"');
      /* Nothing was sent at all: the store was unavailable, and that is all that is said. */
      const unreachable = { query: async () => { throw new Error('x'); }, connect: async () => { throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }); } };
      const down = await make(unreachable).savePersistentSafety(request(), { readOnly: true }).then(() => null, error => error);
      assert.deepEqual([down.status, down.code], [503, 'SAFETY_STATE_UNAVAILABLE']);
      /* A COMMIT that proves it rolled back: unavailable, not unconfirmed. */
      const refused = await make(scriptedPool(() => serverError('40001')).pool).savePersistentSafety(request(), { readOnly: true }).then(() => null, error => error);
      assert.deepEqual([refused.status, refused.code], [503, 'SAFETY_STATE_UNAVAILABLE']);
    }

    /* Exposure storage: clearing a repository's findings, whose COMMIT goes unanswered. */
    {
      const db = scriptedPool(() => new Error('Query read timeout'));
      const store = new ExposureStore({ pool: db.pool });
      const scope = { provider: 'github', authority: 'github.com', owner: 'Acme', repo: 'Demo' };
      const failure = await store.clearHistory({ scope, identityKey: 'a'.repeat(64) }).then(() => null, error => error);
      assert.deepEqual([failure.code, failure.status], ['EXPOSURE_OUTCOME_UNKNOWN', 500]);
      assert.match(failure.message, /could not confirm the outcome/);
      const refused = await new ExposureStore({ pool: scriptedPool(() => serverError('40P01')).pool })
        .clearHistory({ scope, identityKey: 'a'.repeat(64) }).then(() => null, error => error);
      assert.deepEqual([refused.code, refused.status], ['EXPOSURE_STORE_UNAVAILABLE', 503], 'a COMMIT that rolled back is not reported unconfirmed');
    }
  } finally {
    console.log = quiet;
  }
  finished = true;
  console.log('commit outcome answer tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
